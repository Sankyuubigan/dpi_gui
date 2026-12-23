//! Владение внешними процессами каналов (09-ответ, Блок 1): mihomo-ядра и
//! winws переживают закрытие GUI и усыновляются при следующем запуске.
//!
//! `OwnedProcess` — единый тип владения процессом канала:
//! - `Spawned(Child)` — мы подняли процесс в этой сессии (mihomo из
//!   `proxy_core::start_mihomo`; у Child снимается creation_time, чтобы
//!   усыновление после рестарта GUI сверялось по нему же);
//! - `Adopted { pid, creation_time }` — процесс подняла прошлая GUI, мы
//!   только узнали его PID при старте (усыновление по точному пути
//!   runtime-exe + командной строке; creation_time защищает от
//!   переиспользования PID через часы).
//!
//! Живость и завершение — Win32 (`OpenProcess`/`GetProcessTimes`/
//! `GetExitCodeProcess`/`TerminateProcess`/`WaitForSingleObject`) для ОБОИХ
//! вариантов: `is_alive(&self)` не требует `&mut`, поэтому `status()` в
//! proxy_core читает живность без мутабельного доступа к карте. Для
//! `Spawned` это эквивалентно `try_wait`, плюс сверка creation_time там,
//! где она известна.
//!
//! НИКОГДА не оборачивать mihomo/winws в Job Object kill-on-close: при
//! закрытии GUI процессы каналов ОБЯЗАНЫ выжить (09-ответ Блок 1.1).
//! Исключение — psiphon/aether (TreeChild в win_job.rs): kill-on-close там
//! оставлен ОСОЗНАННО, усыновление aether не делаем (см. psiphon.rs).

use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, FALSE};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, TerminateProcess, WaitForSingleObject,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};

/// Код выхода живого процесса (winerror.h STILL_ACTIVE = 259).
#[cfg(windows)]
const STILL_ACTIVE_CODE: u32 = 259;

pub fn filetime_to_u64(hi: u32, lo: u32) -> u64 {
    ((hi as u64) << 32) | lo as u64
}

/// FILETIME создания процесса (100-нс интервалы с 1601-01-01), склеенные в
/// u64. None — не удалось открыть процесс или прочитать времена.
#[cfg(windows)]
pub fn proc_creation_time(pid: u32) -> Option<u64> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if handle == 0 {
            return None;
        }
        let mut creation = std::mem::zeroed();
        let mut exit = std::mem::zeroed();
        let mut kernel = std::mem::zeroed();
        let mut user = std::mem::zeroed();
        let ok = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
        CloseHandle(handle);
        if ok == FALSE {
            return None;
        }
        Some(filetime_to_u64(creation.dwHighDateTime, creation.dwLowDateTime))
    }
}

/// Код выхода завершившегося процесса (None — процесс жив, недоступен или
/// уже исчез из таблицы ОС).
#[cfg(windows)]
pub fn proc_exit_code(pid: u32) -> Option<u32> {
    if pid == 0 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if handle == 0 {
            return None;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut code);
        CloseHandle(handle);
        if ok == FALSE || code == STILL_ACTIVE_CODE {
            None
        } else {
            Some(code)
        }
    }
}

/// Жив ли процесс И совпадает ли его creation_time с ожидаемым (защита от
/// переиспользования PID другим процессом за время жизни adopted-хендла).
/// `expected_ct == 0` — сверка времени не выполняется (Spawned без ct).
#[cfg(windows)]
pub fn proc_alive(pid: u32, expected_ct: u64) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe {
        let handle = OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            FALSE,
            pid,
        );
        if handle == 0 {
            return false;
        }
        let mut code: u32 = 0;
        let rc = GetExitCodeProcess(handle, &mut code);
        if rc == FALSE || code != STILL_ACTIVE_CODE {
            CloseHandle(handle);
            return false;
        }
        if expected_ct != 0 {
            let mut creation = std::mem::zeroed();
            let mut exit = std::mem::zeroed();
            let mut kernel = std::mem::zeroed();
            let mut user = std::mem::zeroed();
            let ok = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
            CloseHandle(handle);
            return ok != FALSE
                && filetime_to_u64(creation.dwHighDateTime, creation.dwLowDateTime) == expected_ct;
        }
        CloseHandle(handle);
        true
    }
}

/// Завершение процесса по (pid, creation_time): ПЕРЕПРОВЕРКА времени перед
/// убийством обязательна (между усыновлением и terminate PID мог
/// переиспользоваться). Ждём до 2с завершения.
#[cfg(windows)]
pub fn terminate_by_pid(pid: u32, expected_ct: u64) {
    if pid == 0 {
        return;
    }
    unsafe {
        let handle = OpenProcess(
            PROCESS_TERMINATE | PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            FALSE,
            pid,
        );
        if handle == 0 {
            return;
        }
        if expected_ct != 0 {
            let mut creation = std::mem::zeroed();
            let mut exit = std::mem::zeroed();
            let mut kernel = std::mem::zeroed();
            let mut user = std::mem::zeroed();
            let ok = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
            if ok == FALSE
                || filetime_to_u64(creation.dwHighDateTime, creation.dwLowDateTime)
                    != expected_ct
            {
                CloseHandle(handle);
                return;
            }
        }
        let _ = TerminateProcess(handle, 1);
        let _ = WaitForSingleObject(handle, 2000);
        CloseHandle(handle);
    }
}

// Не-Windows заглушки (проект Windows-only, но компиляция без cfg(windows)
// не должна падать в тестах на других платформах).
#[cfg(not(windows))]
pub fn proc_creation_time(_pid: u32) -> Option<u64> {
    None
}
#[cfg(not(windows))]
pub fn proc_exit_code(_pid: u32) -> Option<u32> {
    None
}
#[cfg(not(windows))]
pub fn proc_alive(_pid: u32, _expected_ct: u64) -> bool {
    false
}
#[cfg(not(windows))]
pub fn terminate_by_pid(_pid: u32, _expected_ct: u64) {}

/// Владение процессом канала (см. шапку модуля).
pub enum OwnedProcess {
    Spawned(crate::win_spawn::SpawnedProcess),
    Adopted { pid: u32, creation_time: u64 },
}

impl OwnedProcess {
    pub fn pid(&self) -> u32 {
        match self {
            OwnedProcess::Spawned(child) => child.id(),
            OwnedProcess::Adopted { pid, .. } => *pid,
        }
    }

    /// FILETIME создания; для Adopted известен из усыновления, для Spawned
    /// снимается Win32-вызовом по PID живого ребёнка.
    pub fn creation_time(&self) -> u64 {
        match self {
            OwnedProcess::Spawned(child) => proc_creation_time(child.id()).unwrap_or(0),
            OwnedProcess::Adopted { creation_time, .. } => *creation_time,
        }
    }

    /// Жив ли процесс. Единый Win32 путь для обоих вариантов (см. шапку):
    /// для Spawned без сверки времени — как `try_wait == Ok(None)`.
    pub fn is_alive(&self) -> bool {
        match self {
            OwnedProcess::Spawned(child) => proc_alive(child.id(), 0),
            OwnedProcess::Adopted {
                pid,
                creation_time,
            } => proc_alive(*pid, *creation_time),
        }
    }

    /// Код выхода завершившегося процесса для диагностики внешнего
    /// завершения канала. None — процесс ещё жив или ОС уже не отдаёт код.
    pub fn exit_code(&mut self) -> Option<u32> {
        match self {
            OwnedProcess::Spawned(child) => match child.try_wait() {
                Ok(Some(status)) => status.code().map(|c| c as u32),
                Ok(None) => None,
                Err(_) => proc_exit_code(child.id()),
            },
            OwnedProcess::Adopted { pid, .. } => proc_exit_code(*pid),
        }
    }

    /// Завершить процесс. Spawned — kill+wait ребёнка; Adopted —
    /// `terminate_by_pid` с перепро­веркой creation_time (защита от
    /// переиспользования PID).
    pub fn terminate(&mut self) {
        let pid = self.pid();
        let ct = self.creation_time();
        if pid == 0 || !proc_alive(pid, ct) {
            return;
        }
        if let OwnedProcess::Spawned(child) = self {
            let _ = child.kill();
            let _ = child.wait();
        } else {
            terminate_by_pid(pid, ct);
        }
    }
}

// ---------------------------------------------------------------------------
// live_state.json (runtime_dir): метаданные живых каналов между сессиями GUI
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct LiveInstance {
    pub id: String,
    pub mode: String,
    pub port: u16,
    pub api_port: u16,
    pub pid: u32,
    pub creation_time: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct LiveWinws {
    /// "hostlist" | "all_traffic" | "bounded_direct_ports" (serde-имена
    /// WinwsScope в process.rs).
    pub scope: String,
    pub profile: String,
    /// Движок обхода ("zapret1" | "zapret2"); старый live_state.json без поля
    /// читается как None → zapret1.
    #[serde(default)]
    pub engine: Option<String>,
    pub pid: u32,
    pub creation_time: u64,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct LiveState {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instances: Vec<LiveInstance>,
    #[serde(default)]
    pub winws: Option<LiveWinws>,
}

pub fn live_state_path() -> PathBuf {
    crate::process::runtime_dir().join("live_state.json")
}

/// Чтение реестра; отсутствующий/битый файл = пустой реестр (усыновление
/// тогда идёт только по cmdline/instance.yaml).
pub fn load_live_state() -> LiveState {
    let Ok(text) = std::fs::read_to_string(live_state_path()) else {
        return LiveState::default();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

/// Атомарная запись реестра (temp + rename через atomic_file).
pub fn save_live_state(state: &LiveState) {
    let path = live_state_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let Ok(text) = serde_json::to_string_pretty(state) else {
        return;
    };
    let temp = path.with_extension("json.tmp");
    if std::fs::write(&temp, text).is_ok() {
        let _ = crate::atomic_file::replace(&temp, &path);
    }
}

/// Запись/обновление инстанса mihomo-канала (вызывается при успешном старте
/// ядра и при усыновлении). Чужие записи не трогает.
pub fn record_instance(inst: LiveInstance) {
    let mut st = load_live_state();
    st.instances.retain(|i| i.id != inst.id);
    st.instances.push(inst);
    save_live_state(&st);
}

/// Снятие записи инстанса (канал выключен) — усыновление не воскресит мёртвое.
pub fn remove_instance(id: &str) {
    let mut st = load_live_state();
    let before = st.instances.len();
    st.instances.retain(|i| i.id != id);
    if st.instances.len() != before {
        save_live_state(&st);
    }
}

/// Запись winws (успешный spawn/усыновление). `scope_name` — serde-имя
/// WinwsScope, `engine` — ССОТ движка (пишется в live_state для усыновления
/// и решения о переиспользовании процесса DPI-каналом).
pub fn record_winws(
    scope_name: &str,
    profile: &str,
    engine: crate::winws_engine::WinwsEngine,
    pid: u32,
    creation_time: u64,
) {
    let mut st = load_live_state();
    st.winws = Some(LiveWinws {
        scope: scope_name.to_string(),
        profile: profile.to_string(),
        engine: Some(engine.as_str().to_string()),
        pid,
        creation_time,
    });
    save_live_state(&st);
}

/// Снятие записи winws (остановка обхода).
pub fn remove_winws() {
    let mut st = load_live_state();
    if st.winws.take().is_some() {
        save_live_state(&st);
    }
}

// ---------------------------------------------------------------------------
// Парсинг усыновляемой cmdline
// ---------------------------------------------------------------------------

/// id канала из аргументов mihomo: `-d <dir>/instances/<id>` (start_mihomo
/// всегда кладёт так). Каталог инстанции может заканчиваться разделителем;
/// сравниваем сегменты пути, а не подстроку (ложное совпадение в хвосте).
pub fn parse_instance_id_from_args(args: &[String]) -> Option<String> {
    let pos = args.iter().position(|a| a == "-d")?;
    let dir = args.get(pos + 1)?;
    let mut segments = dir
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();
    // Хвостовой сегмент может оказаться пустым из-за завершающего слэша.
    while segments.last().is_some_and(|s| s.is_empty()) {
        segments.pop();
    }
    let instances_pos = segments.iter().rposition(|s| *s == "instances")?;
    segments.get(instances_pos + 1).map(|s| s.to_string())
}

/// Scoped-диапазон пула в cmdline winws: `--wf-raw=...38100...38355...`
/// (или прямым указанием границ). Проверяем оба числа в одном токене ИЛИ
/// наличие записи live_state (вызывающая сторона решает приоритет).
pub fn cmdline_has_scoped_pool(args: &[String]) -> bool {
    cmdline_has_dpi_pool(args)
}

/// DPI-пул канала `38100..=38355` в cmdline winws (SSOT диапазона — dpi_direct).
pub fn cmdline_has_dpi_pool(args: &[String]) -> bool {
    let (start, end) = (
        crate::dpi_direct::SRC_PORT_START.to_string(),
        crate::dpi_direct::SRC_PORT_END.to_string(),
    );
    args.iter().any(|a| a.contains(&start) && a.contains(&end))
}

/// Тест-пул голосового стенда `38400..=38415` в cmdline winws (SSOT — dpi_direct).
pub fn cmdline_has_test_pool(args: &[String]) -> bool {
    let (start, end) = (
        crate::dpi_direct::TEST_POOL_START.to_string(),
        crate::dpi_direct::TEST_POOL_END.to_string(),
    );
    args.iter().any(|a| a.contains(&start) && a.contains(&end))
}

/// Нормализация пути для строгого равенства exe при усыновлении: Windows
/// регистронезависима, разделители — нет, `\\?\` префикс и `.`/`..` рушим.
pub fn normalize_exe_path(path: &Path) -> String {
    let text = path.to_string_lossy().replace('/', "\\");
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let mut out: Vec<String> = Vec::new();
    for seg in text.split('\\') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other.to_string()),
        }
    }
    // Первая компонента `C:` — регистр не важен на Windows; приводим всё.
    out.join("\\").to_lowercase()
}

pub fn exe_path_matches(actual: Option<&Path>, expected: &Path) -> bool {
    match actual {
        Some(p) => normalize_exe_path(p) == normalize_exe_path(expected),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_glues_hi_lo() {
        assert_eq!(filetime_to_u64(1, 2), (1u64 << 32) | 2);
        assert_eq!(filetime_to_u64(0, 0), 0);
        assert_eq!(filetime_to_u64(0xFFFF_FFFF, 0xFFFF_FFFF), u64::MAX);
    }

    #[test]
    fn parse_instance_id_from_d_arg() {
        let args: Vec<String> = [
            r"C:\x\runtime\mihomo.exe",
            "-d",
            r"C:\Users\u\AppData\Local\DPI_GUI\proxy\instances\pawg",
            "-f",
            r"C:\Users\u\AppData\Local\DPI_GUI\proxy\instances\pawg\instance.yaml",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(parse_instance_id_from_args(&args).as_deref(), Some("pawg"));

        // Forward slashes + завершающий разделитель.
        let args2: Vec<String> = vec![
            "-d".into(),
            "C:/data/DPI_GUI/proxy/instances/paid/".into(),
        ];
        assert_eq!(parse_instance_id_from_args(&args2).as_deref(), Some("paid"));

        // Нет -d / нет instances.
        assert_eq!(parse_instance_id_from_args(&["-f".into()]), None);
        assert_eq!(
            parse_instance_id_from_args(&["-d".into(), r"C:\other\place".into()]),
            None
        );
    }

    #[test]
    fn scoped_pool_detected_in_wf_raw() {
        let args: Vec<String> = vec![
            "--wf-raw=(tcp and srcport 38100-38355)".into(),
            "--filter-tcp=443".into(),
        ];
        assert!(cmdline_has_scoped_pool(&args));
        // zapret2: тот же пул приходит через --wf-raw-part=.
        let args2: Vec<String> = vec![
            "--wf-raw-part=(tcp and srcport 38100-38355)".into(),
            "--filter-tcp=443".into(),
        ];
        assert!(cmdline_has_scoped_pool(&args2));
        let legacy: Vec<String> = vec!["--hostlist=auto".into(), "--filter-tcp=80,443".into()];
        assert!(!cmdline_has_scoped_pool(&legacy));
    }

    /// Спец 22.12.26 Этап 6: пулы DPI-канала и тест-стенда не пересекаются и
    /// не путаются предикатами — иначе adopt примет стенд за primary/наоборот.
    #[test]
    fn dpi_and_test_pools_are_disjoint_and_predicates_separate() {
        use crate::dpi_direct::{SRC_PORT_END, SRC_PORT_START, TEST_POOL_END, TEST_POOL_START};
        assert!(
            SRC_PORT_END < TEST_POOL_START || TEST_POOL_END < SRC_PORT_START,
            "диапазоны пулов пересекаются: dpi {}..={} test {}..={}",
            SRC_PORT_START, SRC_PORT_END, TEST_POOL_START, TEST_POOL_END
        );
        let dpi: Vec<String> =
            vec![format!("--wf-raw=(tcp and srcport {}-{})", SRC_PORT_START, SRC_PORT_END)];
        let test: Vec<String> =
            vec![format!("--wf-raw=(tcp and srcport {}-{})", TEST_POOL_START, TEST_POOL_END)];
        let legacy: Vec<String> = vec!["--filter-tcp=80,443".into(), "--hostlist=auto".into()];

        assert!(cmdline_has_dpi_pool(&dpi));
        assert!(!cmdline_has_test_pool(&dpi));
        assert!(cmdline_has_test_pool(&test));
        assert!(!cmdline_has_dpi_pool(&test));
        assert!(!cmdline_has_dpi_pool(&legacy));
        assert!(!cmdline_has_test_pool(&legacy));
    }

    #[test]
    fn exe_paths_compare_windows_style() {
        let a = Path::new(r"C:\Users\u\AppData\Local\DPI_GUI\runtime\mihomo.exe");
        let b = Path::new(r"c:\users\u\appdata\local\dpi_gui\runtime\.\mihomo.exe");
        assert!(exe_path_matches(Some(a), b));
        let c = Path::new(r"D:\Programs\cargo-target\release\bin\mihomo.exe");
        assert!(!exe_path_matches(Some(a), c));
    }

    #[test]
    fn live_state_roundtrip() {
        let st = LiveState {
            instances: vec![LiveInstance {
                id: "pawg".into(),
                mode: "__pawg__".into(),
                port: 7897,
                api_port: 9097,
                pid: 24804,
                creation_time: 12345,
            }],
            winws: Some(LiveWinws {
                scope: "bounded_direct_ports".into(),
                profile: "1.9.1 - General (ALT11)".into(),
                engine: Some("zapret1".into()),
                pid: 35960,
                creation_time: 999,
            }),
        };
        let text = serde_json::to_string_pretty(&st).unwrap();
        let back: LiveState = serde_json::from_str(&text).unwrap();
        assert_eq!(back, st);

        // Старый live_state.json без поля engine читается как None (→ zapret1).
        let legacy: LiveWinws = serde_json::from_str(
            r#"{"scope":"bounded_direct_ports","profile":"1.9.1 - General","pid":1,"creation_time":2}"#,
        )
        .expect("старый формат без engine");
        assert_eq!(legacy.engine, None);
        // Новый формат с движком zapret2 сохраняет значение.
        let with_engine: LiveWinws = serde_json::from_str(
            r#"{"scope":"bounded_direct_ports","profile":"2.0.0 - General","engine":"zapret2","pid":1,"creation_time":2}"#,
        )
        .expect("формат с engine");
        assert_eq!(with_engine.engine.as_deref(), Some("zapret2"));

        // Отсутствующий winws сериализуется в null, битый JSON — пустой реестр.
        let empty = LiveState::default();
        let text = serde_json::to_string(&empty).unwrap();
        let back: LiveState = serde_json::from_str(&text).unwrap();
        assert_eq!(back, empty);
        assert_eq!(
            serde_json::from_str::<LiveState>("{broken").unwrap_or_default(),
            LiveState::default()
        );
    }

    #[cfg(windows)]
    #[test]
    fn self_process_is_alive_with_its_ct() {
        let pid = std::process::id();
        assert!(proc_alive(pid, 0));
        let ct = proc_creation_time(pid).expect("ct собственного процесса");
        assert!(ct != 0);
        assert!(proc_alive(pid, ct));
        assert!(!proc_alive(pid, ct + 1), "чужой ct = другой процесс");
        assert!(!proc_alive(0, 0));
    }
}

/// Держатель для Duration-ожидания порта при смене mode (channel_enable_id):
/// усыновлённый/прежний процесс должен отпустить порт.
pub fn wait_port_free(port: u16, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        // port_alive живёт в proxy_core; здесь — голый TCP-connect пробой.
        let addr = format!("127.0.0.1:{}", port);
        let free = std::net::TcpStream::connect_timeout(
            &addr.parse().expect("localhost addr"),
            Duration::from_millis(80),
        )
        .is_err();
        if free {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}
