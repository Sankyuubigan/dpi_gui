//! Владелец сокета (PRP ревизия 4 §7.6, ШАГ E «кто стучался»).
//!
//! Отвечает на вопрос юзера «что за процесс пытался делать запрос и обломался»:
//! детектор (`domain_monitor`) кэширует владельца на ИСХОДЯЩЕМ пакете живого
//! соединения (в этот момент row ещё есть в таблице Windows), а не на RST —
//! к моменту RST стек уже удалил соединение из таблицы.
//!
//! Две таблицы: TCP-сокеты ищутся по 4-tuple (локальный порт + удалённая пара),
//! UDP-сокеты (QUIC-ветка детектора) — только по локальному порту: у UDP нет
//! удалённой пары, и до 27.10.26 QUIC-события честно писали «процесс не определён».
//!
//! IPv4-first; при отсутствии строки ищет IPv4-mapped/dual-stack сокеты в
//! AF_INET6-таблицах (Chromium/WebRTC). Имя процесса — через уже имеющуюся
//! зависимость `sysinfo` (без новых крейтов).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use sysinfo::{Pid, ProcessesToUpdate, System};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    MIB_TCP_STATE_LISTEN, TCP_TABLE_OWNER_PID_ALL, TCP_TABLE_OWNER_PID_LISTENER,
    UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// PID владельца сокета или None (нет данных / таблица не читается / не найдено).
pub fn find_pid(local_port: u16, remote_ip: IpAddr, remote_port: u16) -> Option<u32> {
    // v1-детектор смотрит только IPv4: IPv6-запрос тут не должен паниковать.
    if !matches!(remote_ip, IpAddr::V4(_)) {
        return None;
    }
    let remote_v4 = match remote_ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => unreachable!("проверено выше"),
    };
    // Remote IP в таблице: 4 байта прямо из структуры Ipv4Addr (octets).
    let remote_bytes = remote_v4.octets();

    unsafe {
        // 1-й проход: запрашиваем размер таблицы.
        let mut size: u32 = 0;
        let status = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            (AF_INET) as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if status != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }

        // 2-й проход: читаем таблицу целиком.
        let mut buf = vec![0u8; size as usize];
        let table = buf.as_mut_ptr() as *mut MIB_TCPTABLE_OWNER_PID;
        let status = GetExtendedTcpTable(
            table as *mut _,
            &mut size,
            0,
            (AF_INET) as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if status != 0 {
            return None;
        }

        // Байтовые правила (стандартные «ловушки» iphlpapi):
        //  - порты: network byte order в МЛАДШИХ 2 байтах DWORD → u16::from_be(dw & 0xFFFF);
        //  - IP: байты в памяти в network byte order → берём little-endian развёртку u32.
        let count = (*table).dwNumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), count);
        for row in rows {
            if row.dwOwningPid == 0 {
                continue; // безвладелецные служебные строки — не процессы пользователей
            }
            let lport = u16::from_be((row.dwLocalPort & 0x0000FFFF) as u16);
            let rport = u16::from_be((row.dwRemotePort & 0x0000FFFF) as u16);
            if lport != local_port || rport != remote_port {
                continue;
            }
            let rip = Ipv4Addr::from(row.dwRemoteAddr.to_le_bytes());
            if rip.octets() == remote_bytes {
                return Some(row.dwOwningPid);
            }
        }
    }
    find_pid_v6_fallback(local_port, remote_v4, remote_port)
}

/// IPv4-mapped сокеты Chromium/WebRTC часто видны только в AF_INET6-таблице.
/// Для dual-stack слушателей допускаем [::]/::ffff:a.b.c.d по локальному порту.
fn find_pid_v6_fallback(local_port: u16, remote: Ipv4Addr, remote_port: u16) -> Option<u32> {
    tcp6_lookup(local_port, remote_port, |row| {
        (ipv4_mapped_or_unspecified(&row.ucRemoteAddr).is_some_and(|ip| ip == remote)
            && ipv4_mapped_or_unspecified(&row.ucLocalAddr).is_some()).then_some(())
    })
}

/// Единый проход по AF_INET6 TCP-таблице с предикатом адресов: исключает
/// дублирование двух GetExtendedTcpTable-проходов (11-ответ Q3).
/// pred получает row и возвращает Some(()) при совпадении адреса.
fn tcp6_lookup(
    local_port: u16, remote_port: u16,
    pred: impl Fn(&windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCP6ROW_OWNER_PID) -> Option<()>,
) -> Option<u32> {
    unsafe {
        let mut size: u32 = 0;
        if GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
            != ERROR_INSUFFICIENT_BUFFER || size == 0
        {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let table = buf.as_mut_ptr() as *mut MIB_TCP6TABLE_OWNER_PID;
        if GetExtendedTcpTable(table as *mut _, &mut size, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0) != 0 {
            return None;
        }
        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize);
        for row in rows {
            let lport = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
            let rport = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
            if lport == local_port && rport == remote_port && row.dwOwningPid != 0
                && pred(row).is_some()
            {
                return Some(row.dwOwningPid);
            }
        }
    }
    None
}

/// Истинный IPv6 4-tuple (11-ответ Q3): для IPv6-пакетов per-app атрибуция,
/// чтобы Happy Eyeballs-ветка Vesktop/Chromium не была слепой. Точные порты,
/// local IPv6 сверять не требуем: одному эфемерному local port на машине
/// соответствует один TCP6-row с этой удалённой парой; unmatched отсекается
/// по удалённому адресу.
pub fn find_ipv6_pid(
    local_port: u16, _local: [u8; 16], remote: [u8; 16], remote_port: u16,
) -> Option<u32> {
    tcp6_lookup(local_port, remote_port, |row| (row.ucRemoteAddr == remote).then_some(()))
}

/// [::] для dual-stack и ::ffff:a.b.c.d; обычный IPv6 не IPv4-маршрутизируется.
fn ipv4_mapped_or_unspecified(addr: &[u8; 16]) -> Option<Ipv4Addr> {
    if addr.iter().all(|b| *b == 0) {
        return Some(Ipv4Addr::UNSPECIFIED);
    }
    if addr[..10].iter().all(|b| *b == 0) && addr[10] == 0xff && addr[11] == 0xff {
        return Some(Ipv4Addr::from([addr[12], addr[13], addr[14], addr[15]]));
    }
    None
}
/// PID владельца UDP-сокета по локальному порту или None (нет данных / не найдено).
/// У UDP-сокета нет удалённой пары — совпадение только по порту. При нескольких
/// владельцах одного порта (SO_REUSEADDR) берётся первый: для эфемерного
/// QUIC-порта браузера владелец один.
pub fn find_udp_pid(local_port: u16) -> Option<u32> {
    unsafe {
        // 1-й проход: запрашиваем размер таблицы.
        let mut size: u32 = 0;
        let status = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            (AF_INET) as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if status != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }

        // 2-й проход: читаем таблицу целиком.
        let mut buf = vec![0u8; size as usize];
        let table = buf.as_mut_ptr() as *mut MIB_UDPTABLE_OWNER_PID;
        let status = GetExtendedUdpTable(
            table as *mut _,
            &mut size,
            0,
            (AF_INET) as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if status != 0 {
            return None;
        }

        // Порты — та же ловушка, что у TCP: network byte order в младших
        // 2 байтах DWORD.
        let count = (*table).dwNumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), count);
        for row in rows {
            if row.dwOwningPid == 0 {
                continue; // безвладелецные служебные строки — не процессы пользователей
            }
            if u16::from_be((row.dwLocalPort & 0x0000FFFF) as u16) == local_port {
                return Some(row.dwOwningPid);
            }
        }
    }
    find_udp_pid_v6_fallback(local_port)
}

fn find_udp_pid_v6_fallback(local_port: u16) -> Option<u32> {
    udp6_lookup(local_port, |row| ipv4_mapped_or_unspecified(&row.ucLocalAddr).is_some())
}

/// UDP6-владелец по локальному порту БЕЗ mapped-ограничения (11-ответ Q3):
/// для исходящего IPv6-пакета атрибутируем процесс по эфемерному порту.
pub fn find_udp_ipv6_pid(local_port: u16) -> Option<u32> {
    udp6_lookup(local_port, |_| true)
}

fn udp6_lookup(
    local_port: u16,
    accept_local: impl Fn(&windows_sys::Win32::NetworkManagement::IpHelper::MIB_UDP6ROW_OWNER_PID) -> bool,
) -> Option<u32> {
    unsafe {
        let mut size: u32 = 0;
        if GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)
            != ERROR_INSUFFICIENT_BUFFER || size == 0
        {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let table = buf.as_mut_ptr() as *mut MIB_UDP6TABLE_OWNER_PID;
        if GetExtendedUdpTable(table as *mut _, &mut size, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0) != 0 {
            return None;
        }
        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize);
        rows.iter().find(|row| {
            row.dwOwningPid != 0
                && u16::from_be((row.dwLocalPort & 0xFFFF) as u16) == local_port
                && accept_local(row)
        }).map(|row| row.dwOwningPid)
    }
}

/// PID и имя процесса-владельца LISTEN-сокета (диагностика 10048, без kill).
pub fn find_tcp_listen_owner(port: u16) -> Option<(u32, String)> {
    unsafe {
        let mut size: u32 = 0;
        if GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_LISTENER, 0)
            == ERROR_INSUFFICIENT_BUFFER && size != 0
        {
            let mut buf = vec![0u8; size as usize];
            let table = buf.as_mut_ptr() as *mut MIB_TCPTABLE_OWNER_PID;
            if GetExtendedTcpTable(table as *mut _, &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_LISTENER, 0) == 0 {
                let rows = std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize);
                if let Some(row) = rows.iter().find(|row| {
                    row.dwState == MIB_TCP_STATE_LISTEN as u32
                        && u16::from_be((row.dwLocalPort & 0xFFFF) as u16) == port && row.dwOwningPid != 0
                }) {
                    return pid_name_and_exe(row.dwOwningPid)
                        .map(|(name, _)| (row.dwOwningPid, name));
                }
            }
        }
        let mut size: u32 = 0;
        if GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_LISTENER, 0)
            != ERROR_INSUFFICIENT_BUFFER || size == 0
        {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let table = buf.as_mut_ptr() as *mut MIB_TCP6TABLE_OWNER_PID;
        if GetExtendedTcpTable(table as *mut _, &mut size, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_LISTENER, 0) != 0 {
            return None;
        }
        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize);
        rows.iter().find(|row| {
            row.dwState == MIB_TCP_STATE_LISTEN as u32
                && u16::from_be((row.dwLocalPort & 0xFFFF) as u16) == port && row.dwOwningPid != 0
        }).and_then(|row| pid_name_and_exe(row.dwOwningPid).map(|(name, _)| (row.dwOwningPid, name)))
    }
}

/// Полный путь exe по PID (для вкладки «Программы»). Пустой путь — None:
/// сопоставление правил требует реального пути, а не только имени процесса.
pub fn exe_path_by_pid(pid: u32) -> Option<String> {
    pid_name_and_exe(pid).and_then(|(_, exe)| if exe.is_empty() { None } else { Some(exe) })
}

static PID_EXE_CACHE: LazyLock<Mutex<HashMap<u32, (Instant, (String, String))>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Имя (executable) и полный путь exe по PID; None = процесс не найден / имя пустое.
/// PID-таблица раз в 8 секунд, а не на каждый сетевой flow. Неудачные/пустые
/// ответы ОС не кэшируются — первый пакет может опередить регистрацию процесса.
fn pid_name_and_exe(pid: u32) -> Option<(String, String)> {
    if let Ok(cache) = PID_EXE_CACHE.lock() {
        if let Some((read_at, value)) = cache.get(&pid) {
            if read_at.elapsed() < Duration::from_secs(8) {
                return Some(value.clone());
            }
        }
    }
    let pid = Pid::from_u32(pid);
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
    let proc = sys.process(pid)?;
    let name = proc.name().to_string_lossy().trim().to_string();
    if name.is_empty() {
        return None;
    }
    let exe = proc
        .exe()
        .map(|p| p.to_string_lossy().trim().to_string())
        .unwrap_or_default();
    let value = (name, exe);
    if let Ok(mut cache) = PID_EXE_CACHE.lock() {
        cache.insert(pid.as_u32(), (Instant::now(), value.clone()));
    }
    Some(value)
}

/// Имя процесса (executable), владеющего TCP-соединением; пустое имя/не найдено → None.
/// Путь — `Process::exe()` из sysinfo (образ, запустивший процесс). Пустой путь
/// возвращается как `Some((name, ""))` — отдельная честная форма «имя есть,
/// путь не отдала СВ».
pub fn owner_name_and_exe(
    local_port: u16,
    remote_ip: IpAddr,
    remote_port: u16,
) -> Option<(String, String)> {
    let pid = find_pid(local_port, remote_ip, remote_port)?;
    pid_name_and_exe(pid)
}

/// Имя процесса, владеющего UDP-сокетом (для QUIC-событий домен-детектора).
/// Форма результата та же, что у [`owner_name_and_exe`].
pub fn udp_owner_name_and_exe(local_port: u16) -> Option<(String, String)> {
    let pid = find_udp_pid(local_port)?;
    pid_name_and_exe(pid)
}

// ---------------------------------------------------------------------------
// Тесты (unit): реальная таблица Windows, без драйвера.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::time::Duration;

    #[test]
    fn owner_of_self_connection_is_self_pid() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind temp-порт");
        let port = listener.local_addr().expect("local_addr").port();

        // Держим принимающий сокет живым на фоне.
        let accept_thread = std::thread::spawn(move || {
            let _conn = listener.accept().expect("accept");
            std::thread::sleep(Duration::from_millis(600));
        });

        // Соединяемся сами с собой: local_port → remote(ip:port) — однозначно найдётся.
        let stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
        let local_port = stream.local_addr().expect("local_addr").port();

        // Небольшой сон: row ESTABLISHED обязан уже быть в таблице.
        std::thread::sleep(Duration::from_millis(100));

        let (name, _exe) =
            owner_name_and_exe(local_port, IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port)
                .expect("владелец собственного соединения обязан найтись");
        assert!(
            !name.trim().is_empty(),
            "имя процесса не пустое: {name}"
        );

        // IPv6-запрос не паникует и честно отвечает None вне v6-детекции.
        assert!(owner_name_and_exe(
            local_port,
            "2001:db8::1".parse().expect("v6-литерал"),
            port
        )
        .is_none());

        drop(stream);
        accept_thread.join().expect("keepalive поток");
    }

    #[test]
    fn ipv4_mapped_and_unspecified_lookup_addresses_are_supported() {
        let mut mapped = [0_u8; 16];
        mapped[10..12].fill(0xff);
        mapped[12..16].copy_from_slice(&[142, 250, 75, 14]);
        assert_eq!(ipv4_mapped_or_unspecified(&mapped), Some(Ipv4Addr::new(142, 250, 75, 14)));
        assert_eq!(ipv4_mapped_or_unspecified(&[0; 16]), Some(Ipv4Addr::UNSPECIFIED));
        mapped[0] = 1;
        assert_eq!(ipv4_mapped_or_unspecified(&mapped), None);
    }

    #[test]
    fn listener_owner_and_dual_stack_udp_fallback_find_self() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener fixture");
        let port = listener.local_addr().expect("listener port").port();
        let (pid, name) = find_tcp_listen_owner(port).expect("self listener");
        assert_eq!(pid, std::process::id());
        assert!(!name.is_empty());
        drop(listener);

        let sock = std::net::UdpSocket::bind("[::]:0").expect("dual-stack UDP fixture");
        let port = sock.local_addr().expect("UDP port").port();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(find_udp_pid(port), Some(std::process::id()), "AF_INET6 UDP row");
        drop(sock);
    }

    #[test]
    fn udp_owner_of_self_socket_is_self() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind temp-порт");
        let port = sock.local_addr().expect("local_addr").port();

        // Небольшой сон: row UDP-таблицы обязана уже быть.
        std::thread::sleep(Duration::from_millis(100));

        let (name, _exe) = udp_owner_name_and_exe(port)
            .expect("владелец собственного UDP-сокета обязан найтись");
        assert!(!name.trim().is_empty(), "имя процесса не пустое: {name}");

        // Сокет держим живым до конца проверки.
        drop(sock);
    }
}
