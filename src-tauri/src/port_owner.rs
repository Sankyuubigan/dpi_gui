//! Диагностика владельца relay-порта при bind 10048 (23.12.26).
//!
//! `std::net` `try_clone` на Windows создаёт наследуемый хэндл; переживший GUI
//! mihomo/winws2 уносил relay-сокет с собой, и после внешнего kill GUI порт
//! 5800x оставался занят хэндлом МЁРТВОГО PID (инцидент с PID 12488). Здесь
//! читаем системные таблицы IP Helper и честно называем владельца, не убивая
//! чужие процессы.

use std::net::Ipv4Addr;

use sysinfo::{Pid, ProcessesToUpdate, System};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPTABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    MIB_TCP_STATE_LISTEN, TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

#[derive(Clone, Debug, serde::Serialize)]
pub struct PortOwner {
    pub proto: &'static str,
    pub port: u16,
    pub pid: u32,
    pub pid_alive: bool,
    pub exe_name: Option<String>,
    pub is_self: bool,
}

impl PortOwner {
    /// Человеческая причина конфликта для лога/UI. Мёртвый PID — отдельный
    /// диагноз: порт держит унаследованный хэндл пережившего запуск процесса.
    pub fn bind_conflict_message(&self) -> String {
        if !self.pid_alive {
            format!(
                "порт {} {} занят унаследованным хэндлом мёртвого PID {} — вероятно, его держат пережившие прошлый запуск mihomo/winws2. Перезапусти каналы или ПК.",
                self.proto, self.port, self.pid
            )
        } else {
            let exe = self.exe_name.as_deref().unwrap_or("?");
            format!(
                "порт {} {} занят процессом {} (PID {})",
                self.proto, self.port, exe, self.pid
            )
        }
    }
}

/// Владелец IPv4 UDP-сокета, слушающего `port` (0.0.0.0/localhost).
pub fn inspect_udp_v4(port: u16) -> Option<PortOwner> {
    let pids = unsafe {
        let mut size: u32 = 0;
        if GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        ) != ERROR_INSUFFICIENT_BUFFER
            || size == 0
        {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let table = buf.as_mut_ptr() as *mut MIB_UDPTABLE_OWNER_PID;
        if GetExtendedUdpTable(
            table as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        ) != 0
        {
            return None;
        }
        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize);
        rows.iter()
            .filter(|row| {
                row.dwOwningPid != 0
                    && u16::from_be((row.dwLocalPort & 0xFFFF) as u16) == port
            })
            .map(|row| row.dwOwningPid)
            .collect::<Vec<_>>()
    };
    pick_owner("UDP", port, pids)
}

/// Владелец IPv4 TCP-listener'а на `port`.
pub fn inspect_tcp_v4(port: u16) -> Option<PortOwner> {
    let pids = unsafe {
        let mut size: u32 = 0;
        if GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        ) != ERROR_INSUFFICIENT_BUFFER
            || size == 0
        {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let table = buf.as_mut_ptr() as *mut MIB_TCPTABLE_OWNER_PID;
        if GetExtendedTcpTable(
            table as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        ) != 0
        {
            return None;
        }
        let rows = std::slice::from_raw_parts((*table).table.as_ptr(), (*table).dwNumEntries as usize);
        rows.iter()
            .filter(|row| {
                row.dwOwningPid != 0
                    && row.dwState == MIB_TCP_STATE_LISTEN as u32
                    && u16::from_be((row.dwLocalPort & 0xFFFF) as u16) == port
            })
            .map(|row| row.dwOwningPid)
            .collect::<Vec<_>>()
    };
    pick_owner("TCP", port, pids)
}

fn pick_owner(proto: &'static str, port: u16, mut pids: Vec<u32>) -> Option<PortOwner> {
    pids.sort_unstable();
    pids.dedup();
    let mut owners: Vec<PortOwner> = pids
        .into_iter()
        .map(|pid| owner_from_pid(proto, port, pid))
        .collect();
    // Приоритет: чужой мёртвый PID (унаследованный хэндл), затем любой чужой,
    // затем свой. Живой/мёртвый статус — по факту на момент диагностики.
    owners.sort_by_key(|o| {
        let rank = if !o.is_self && !o.pid_alive {
            0
        } else if !o.is_self {
            1
        } else {
            2
        };
        (rank, o.pid)
    });
    owners.into_iter().next()
}

fn owner_from_pid(proto: &'static str, port: u16, pid: u32) -> PortOwner {
    let self_pid = std::process::id();
    let is_self = pid == self_pid;
    let mut sys = System::new();
    let target = Pid::from_u32(pid);
    sys.refresh_processes(ProcessesToUpdate::Some(&[target]), true);
    let process = sys.process(target);
    let pid_alive = process.is_some();
    let exe_name = process.and_then(|p| {
        let name = p.name().to_string_lossy().trim().to_string();
        if name.is_empty() { None } else { Some(name) }
    });
    PortOwner { proto, port, pid, pid_alive, exe_name, is_self }
}

/// Похоже ли сообщение об ошибке bind на WSAEADDRINUSE (10048). Текст
/// `socket2`/std на Windows содержит `os error 10048`.
pub fn is_addr_in_use(error: &str) -> bool {
    error.contains("10048")
}

/// Диагноз bind-конфликта: владелец из таблицы (если найден), иначе исходная
/// ошибка. Для UDP/TCP выбирает соответствующую таблицу.
pub fn describe_bind_conflict(proto: &'static str, port: u16, raw_error: &str) -> (String, Option<PortOwner>) {
    if !is_addr_in_use(raw_error) {
        return (raw_error.to_string(), None);
    }
    let owner = match proto {
        "UDP" => inspect_udp_v4(port),
        _ => inspect_tcp_v4(port),
    };
    match &owner {
        Some(o) => (format!("{} ({})", o.bind_conflict_message(), raw_error), owner),
        None => (raw_error.to_string(), None),
    }
}

/// Проверка, что IPv4-адрес относится к локальному 0.0.0.0/127.0.0.1 (для тестов).
#[allow(dead_code)]
pub(crate) fn is_loopback_or_unspecified(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, UdpSocket};

    #[test]
    fn inspect_udp_finds_self_listener() {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("UDP bind");
        let port = socket.local_addr().expect("addr").port();
        let owner = inspect_udp_v4(port).expect("UDP owner найден");
        assert_eq!(owner.proto, "UDP");
        assert_eq!(owner.port, port);
        assert_eq!(owner.pid, std::process::id());
        assert!(owner.pid_alive);
        assert!(owner.is_self);
        drop(socket);
    }

    #[test]
    fn inspect_tcp_finds_self_listener() {
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("TCP bind");
        let port = listener.local_addr().expect("addr").port();
        let owner = inspect_tcp_v4(port).expect("TCP owner найден");
        assert_eq!(owner.proto, "TCP");
        assert_eq!(owner.port, port);
        assert_eq!(owner.pid, std::process::id());
        assert!(owner.pid_alive);
        assert!(owner.is_self);
    }

    #[test]
    fn dead_pid_message_names_inherited_handle() {
        let owner = PortOwner {
            proto: "UDP",
            port: 58001,
            pid: 12488,
            pid_alive: false,
            exe_name: None,
            is_self: false,
        };
        let message = owner.bind_conflict_message();
        assert!(message.contains("унаследованным хэндлом мёртвого PID 12488"), "{}", message);
        assert!(message.contains("mihomo/winws2"), "{}", message);
        assert!(message.contains("порт UDP 58001"), "{}", message);
    }

    #[test]
    fn describe_non_conflict_error_is_passthrough() {
        let (message, owner) = describe_bind_conflict("UDP", 58001, "bind: access denied");
        assert_eq!(message, "bind: access denied");
        assert!(owner.is_none());
    }
}
