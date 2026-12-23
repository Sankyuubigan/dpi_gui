//! Изолированный запуск долгоживущих процессов каналов (mihomo, winws/winws2).
//!
//! Проблема, которую закрывает модуль (инцидент 23.12.26, stale UDP 58001):
//! `std::process::Command::spawn` на Windows вызывает `CreateProcessW` с
//! `bInheritHandles = TRUE`, поэтому дочерний процесс наследует ВСЕ
//! inheritable-хэндлы родителя. std-клоны сокетов (`TcpStream/UdpSocket::
//! try_clone`) на Windows делают хэндл inheritable (rust-lang/rust#70719), и
//! переживший GUI mihomo/winws2 держал relay-сокет 0.0.0.0:58001 после смерти
//! dpi_gui — следующий запуск падал на bind 10048.
//!
//! Здесь спавн идёт через `CreateProcessW` + `STARTUPINFOEXW` +
//! `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`: в дочерний процесс попадают ТОЛЬКО
//! явно перечисленные stdio-хэндлы (Null — вообще без наследования,
//! `bInheritHandles = FALSE`). Сокеты релея и любые другие inheritable-хэндлы
//! родителя ребёнку недоступны.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use std::ffi::OsString;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, SetHandleInformation, FALSE, GENERIC_READ, GENERIC_WRITE, HANDLE,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, TRUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject, CREATE_NO_WINDOW, EXTENDED_STARTUPINFO_PRESENT, INFINITE,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

/// Как распорядиться stdio дочернего процесса.
#[derive(Clone, Copy, Debug)]
pub enum StdioPolicy {
    /// Консоль отключена, stdin/stdout/stderr = NUL, наследование хэндлов
    /// выключено полностью (`bInheritHandles = FALSE`).
    Null,
    /// Пайпы для выбранных потоков; прочие потоки получают NUL. В дочерний
    /// процесс наследуются только три stdio-хэндла из белого списка.
    Piped {
        capture_stdout: bool,
        capture_stderr: bool,
    },
}

/// Код завершения процесса (совместим с `std::process::ExitStatus::code`).
#[derive(Clone, Copy, Debug)]
pub struct ExitStatus {
    code: u32,
}

impl ExitStatus {
    pub fn code(&self) -> Option<i32> {
        Some(self.code as i32)
    }
}

/// Запущенный изолированный процесс. Владеет хэндлом процесса и (если
/// запрошены пайпы) читающими концами stdout/stderr.
pub struct SpawnedProcess {
    process: OwnedHandle,
    pid: u32,
    stdout: Option<File>,
    stderr: Option<File>,
}

impl SpawnedProcess {
    pub fn id(&self) -> u32 {
        self.pid
    }

    /// Сырой хэндл процесса (для AssignProcessToJobObject/диагностики).
    pub fn process_handle(&self) -> isize {
        self.process.as_raw_handle() as isize
    }

    pub fn take_stdout(&mut self) -> Option<File> {
        self.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<File> {
        self.stderr.take()
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let handle = self.process.as_raw_handle() as HANDLE;
        let rc = unsafe { WaitForSingleObject(handle, 0) };
        match rc {
            WAIT_OBJECT_0 => {
                let mut code: u32 = 0;
                if unsafe { GetExitCodeProcess(handle, &mut code) } == FALSE {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(ExitStatus { code }))
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        let handle = self.process.as_raw_handle() as HANDLE;
        let rc = unsafe { WaitForSingleObject(handle, INFINITE) };
        if rc != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut code: u32 = 0;
        if unsafe { GetExitCodeProcess(handle, &mut code) } == FALSE {
            return Err(io::Error::last_os_error());
        }
        Ok(ExitStatus { code })
    }

    pub fn kill(&mut self) -> io::Result<()> {
        let handle = self.process.as_raw_handle() as HANDLE;
        if unsafe { TerminateProcess(handle, 1) } == FALSE {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

struct AttrListGuard {
    buf: Vec<u8>,
}

impl Drop for AttrListGuard {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            unsafe {
                DeleteProcThreadAttributeList(self.buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST);
            }
        }
    }
}

fn last_err() -> io::Error {
    io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}

fn wide_null(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Квотирование аргумента по правилам CommandLineToArgvW (как в std Rust).
fn append_quoted(arg: &std::ffi::OsStr, out: &mut Vec<u16>) {
    let units: Vec<u16> = arg.encode_wide().collect();
    let need_quotes = units.is_empty()
        || units
            .iter()
            .any(|&c| c == ' ' as u16 || c == '\t' as u16 || c == '"' as u16);
    if !need_quotes {
        out.extend_from_slice(&units);
        return;
    }
    out.push('"' as u16);
    let mut backslashes = 0usize;
    for &c in &units {
        if c == '\\' as u16 {
            backslashes += 1;
        } else if c == '"' as u16 {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\' as u16);
            }
            out.push('"' as u16);
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\' as u16);
            }
            backslashes = 0;
            out.push(c);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\' as u16);
    }
    out.push('"' as u16);
}

fn build_command_line(program: &Path, args: &[OsString]) -> Vec<u16> {
    let mut out = Vec::new();
    append_quoted(program.as_os_str(), &mut out);
    for arg in args {
        out.push(' ' as u16);
        append_quoted(arg.as_os_str(), &mut out);
    }
    out.push(0);
    out
}

fn make_inheritable(handle: HANDLE) -> io::Result<()> {
    if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == FALSE {
        return Err(last_err());
    }
    Ok(())
}

fn open_nul(for_read: bool) -> io::Result<OwnedHandle> {
    let name = wide_null(std::ffi::OsStr::new("NUL"));
    let access = if for_read { GENERIC_READ } else { GENERIC_WRITE };
    let h = unsafe {
        CreateFileW(
            name.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            0,
        )
    };
    if h == INVALID_HANDLE_VALUE || h == 0 {
        return Err(last_err());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(h as RawHandle) })
}

struct PipeEnds {
    parent_read: File,
    child_write: OwnedHandle,
}

fn create_pipe() -> io::Result<PipeEnds> {
    let mut read: HANDLE = 0;
    let mut write: HANDLE = 0;
    if unsafe { CreatePipe(&mut read, &mut write, null(), 0) } == FALSE {
        return Err(last_err());
    }
    let parent_read = unsafe { File::from_raw_handle(read as RawHandle) };
    let child_write = unsafe { OwnedHandle::from_raw_handle(write as RawHandle) };
    Ok(PipeEnds {
        parent_read,
        child_write,
    })
}

fn raw(handle: &OwnedHandle) -> HANDLE {
    handle.as_raw_handle() as HANDLE
}

/// Запуск процесса без наследования чужих хэндлов.
///
/// `creation_flags` — дополнительные флаги CreateProcessW (например,
/// `CREATE_NO_WINDOW`); `CREATE_NO_WINDOW` добавляется всегда.
pub fn spawn_isolated(
    program: &Path,
    args: &[OsString],
    cwd: Option<&Path>,
    creation_flags: u32,
    stdio: StdioPolicy,
) -> Result<SpawnedProcess, String> {
    if program.as_os_str().is_empty() {
        return Err("пустой путь программы".to_string());
    }
    let program_w = wide_null(program.as_os_str());
    let mut cmdline = build_command_line(program, args);
    let cwd_w = cwd.map(|p| wide_null(p.as_os_str()));

    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;

    let inherit_handles = match stdio {
        StdioPolicy::Null => FALSE,
        StdioPolicy::Piped { .. } => TRUE,
    };
    let mut attr_guard: Option<AttrListGuard> = None;
    // Держим дочерние хэндлы (stdin/stdout/stderr) живыми до CreateProcessW и
    // закрываем сразу после — родительские копии не должны висеть.
    let mut child_handles: Vec<OwnedHandle> = Vec::new();
    let child_stdin: OwnedHandle;
    let mut stdout_pipe: Option<PipeEnds> = None;
    let mut stderr_pipe: Option<PipeEnds> = None;

    match stdio {
        StdioPolicy::Null => {
            si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        }
        StdioPolicy::Piped {
            capture_stdout,
            capture_stderr,
        } => {
            let stdin = open_nul(true).map_err(|e| format!("NUL stdin: {}", e))?;
            make_inheritable(raw(&stdin)).map_err(|e| format!("stdin inherit: {}", e))?;
            child_stdin = stdin;

            let stdout_handle = if capture_stdout {
                let p = create_pipe().map_err(|e| format!("pipe stdout: {}", e))?;
                make_inheritable(raw(&p.child_write))
                    .map_err(|e| format!("stdout inherit: {}", e))?;
                let h = raw(&p.child_write);
                stdout_pipe = Some(p);
                h
            } else {
                let h = open_nul(false).map_err(|e| format!("NUL stdout: {}", e))?;
                make_inheritable(raw(&h)).map_err(|e| format!("stdout NUL inherit: {}", e))?;
                let raw_h = raw(&h);
                child_handles.push(h);
                raw_h
            };

            let stderr_handle = if capture_stderr {
                let p = create_pipe().map_err(|e| format!("pipe stderr: {}", e))?;
                make_inheritable(raw(&p.child_write))
                    .map_err(|e| format!("stderr inherit: {}", e))?;
                let h = raw(&p.child_write);
                stderr_pipe = Some(p);
                h
            } else {
                let h = open_nul(false).map_err(|e| format!("NUL stderr: {}", e))?;
                make_inheritable(raw(&h)).map_err(|e| format!("stderr NUL inherit: {}", e))?;
                let raw_h = raw(&h);
                child_handles.push(h);
                raw_h
            };

            // stdin always in child_handles; stdout/stderr pipe write ends are in
            // stdout_pipe/stderr_pipe and must stay alive until CreateProcessW.
            let stdin_handle = raw(&child_stdin);
            child_handles.push(child_stdin);

            let mut handles_for_list: Vec<HANDLE> = Vec::with_capacity(3);
            handlers_push_unique(&mut handles_for_list, stdin_handle);
            if let Some(p) = stdout_pipe.as_ref() {
                handlers_push_unique(&mut handles_for_list, raw(&p.child_write));
            } else {
                handlers_push_unique(&mut handles_for_list, stdout_handle);
            }
            if let Some(p) = stderr_pipe.as_ref() {
                handlers_push_unique(&mut handles_for_list, raw(&p.child_write));
            } else {
                handlers_push_unique(&mut handles_for_list, stderr_handle);
            }

            let mut size: usize = 0;
            unsafe {
                InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size);
            }
            if size == 0 {
                return Err("InitializeProcThreadAttributeList: нулевой размер".to_string());
            }
            let mut buf = vec![0u8; size];
            let list_ptr = buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
            if unsafe { InitializeProcThreadAttributeList(list_ptr, 1, 0, &mut size) } == FALSE {
                return Err(format!(
                    "InitializeProcThreadAttributeList: {}",
                    io::Error::last_os_error()
                ));
            }
            let mut guard = AttrListGuard { buf };
            let attr_ok = unsafe {
                UpdateProcThreadAttribute(
                    guard.buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    handles_for_list.as_ptr() as *const c_void,
                    handles_for_list.len() * std::mem::size_of::<HANDLE>(),
                    null_mut(),
                    null(),
                )
            };
            if attr_ok == FALSE {
                return Err(format!(
                    "UpdateProcThreadAttribute: {}",
                    io::Error::last_os_error()
                ));
            }
            si.lpAttributeList = guard.buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = stdin_handle;
            si.StartupInfo.hStdOutput = stdout_handle;
            si.StartupInfo.hStdError = stderr_handle;
            attr_guard = Some(guard);
        }
    }

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let flags = creation_flags
        | CREATE_NO_WINDOW
        | if matches!(stdio, StdioPolicy::Piped { .. }) {
            EXTENDED_STARTUPINFO_PRESENT
        } else {
            0
        };
    let cwd_ptr = cwd_w
        .as_ref()
        .map(|w| w.as_ptr())
        .unwrap_or(null());
    let ok = unsafe {
        CreateProcessW(
            program_w.as_ptr(),
            cmdline.as_mut_ptr(),
            null(),
            null(),
            inherit_handles,
            flags,
            null(),
            cwd_ptr,
            &si.StartupInfo,
            &mut pi,
        )
    };
    // Дочерние копии хэндлов и атрибутный список больше не нужны.
    drop(attr_guard);
    drop(child_handles);
    let stdout_file = stdout_pipe.map(|p| p.parent_read);
    let stderr_file = stderr_pipe.map(|p| p.parent_read);
    if ok == FALSE {
        return Err(format!(
            "{}: CreateProcessW: {}",
            program.display(),
            io::Error::last_os_error()
        ));
    }
    if pi.hThread != 0 {
        unsafe {
            CloseHandle(pi.hThread);
        }
    }
    let process = unsafe { OwnedHandle::from_raw_handle(pi.hProcess as RawHandle) };
    Ok(SpawnedProcess {
        process,
        pid: pi.dwProcessId,
        stdout: stdout_file,
        stderr: stderr_file,
    })
}

fn handlers_push_unique(list: &mut Vec<HANDLE>, h: HANDLE) {
    if !list.contains(&h) {
        list.push(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::os::windows::io::AsRawSocket;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    fn comspec() -> std::path::PathBuf {
        std::env::var_os("ComSpec")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows\System32\cmd.exe"))
    }

    fn sleeper_args() -> Vec<OsString> {
        vec![
            OsString::from("/C"),
            OsString::from("echo OUT & echo ERR 1>&2 & ping -n 10 127.0.0.1 >nul"),
        ]
    }

    fn bind_exclusive(port: u16) -> io::Result<()> {
        let s = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        s.set_reuse_address(false)?;
        s.bind(&std::net::SocketAddr::from(([0, 0, 0, 0], port)).into())?;
        Ok(())
    }

    struct ChildGuard(SpawnedProcess);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn inherited_udp() -> (UdpSocket, u16) {
        let socket = UdpSocket::bind("0.0.0.0:0").expect("udp bind");
        let port = socket.local_addr().unwrap().port();
        // Принудительно делаем хэндл inheritable — ровно так его делал старый
        // `try_clone` сокетов на Windows (rust-lang/rust#70719).
        let rc = unsafe {
            SetHandleInformation(
                socket.as_raw_socket() as HANDLE,
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            )
        };
        assert_ne!(rc, FALSE);
        (socket, port)
    }

    #[test]
    fn null_spawn_does_not_inherit_inheritable_udp() {
        let (socket, port) = inherited_udp();
        let mut guard = ChildGuard(
            spawn_isolated(
                &comspec(),
                &sleeper_args(),
                None,
                CREATE_NO_WINDOW,
                StdioPolicy::Null,
            )
            .expect("spawn isolated null"),
        );
        drop(socket);
        assert!(guard.0.try_wait().unwrap().is_none(), "ребёнок должен быть жив");
        let res = bind_exclusive(port);
        assert!(
            res.is_ok(),
            "порт {} занят после закрытия родителя — хэндл унаследован: {:?}",
            port,
            res.err()
        );
    }

    #[test]
    fn piped_spawn_whitelists_only_stdio_and_captures_output() {
        use std::io::{BufRead, BufReader};
        let (socket, port) = inherited_udp();
        let mut guard = ChildGuard(
            spawn_isolated(
                &comspec(),
                &sleeper_args(),
                None,
                CREATE_NO_WINDOW,
                StdioPolicy::Piped {
                    capture_stdout: true,
                    capture_stderr: true,
                },
            )
            .expect("spawn isolated piped"),
        );
        drop(socket);
        assert!(guard.0.try_wait().unwrap().is_none(), "ребёнок должен быть жив");
        let res = bind_exclusive(port);
        assert!(
            res.is_ok(),
            "порт {} занят после закрытия родителя — хэндл унаследован: {:?}",
            port,
            res.err()
        );

        let out = guard.0.take_stdout().expect("stdout pipe");
        let err = guard.0.take_stderr().expect("stderr pipe");
        let mut out_line = String::new();
        BufReader::new(out).read_line(&mut out_line).unwrap();
        let mut err_line = String::new();
        BufReader::new(err).read_line(&mut err_line).unwrap();
        assert_eq!(out_line.trim(), "OUT");
        assert_eq!(err_line.trim(), "ERR");
    }

    #[test]
    fn control_ordinary_command_spawn_does_inherit_udp() {
        let (socket, port) = inherited_udp();
        let mut child = Command::new(comspec())
            .args(sleeper_args())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .expect("spawn std child");
        drop(socket);
        let res = bind_exclusive(port);
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            res.is_err(),
            "контроль сломан: обычный Command::spawn не унаследовал inheritable-сокет"
        );
    }
}
