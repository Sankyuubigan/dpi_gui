//! Локальный TCP-релей вкладки «Программы»:
//!   WinDivert NETWORK → dst-rewrite на 127.0.0.1:RELAY_PORT →
//!   → TcpListener → SOCKS5 CONNECT 127.0.0.1:7897 → mihomo.
//!
//! Каждое новое соединение роутится в активный канал; `Direct`-правила и
//! не-совпавшие пакеты реинжектируются capture-циклом без изменений.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use crate::app_capture::CaptureState;
use crate::app_socks;

/// Поднять слушатель релея и блокирующе принимать соединения, пока
/// `state.stop` не выставлен. Каждое соединение обрабатывается в своём треде.
pub fn serve(state: Arc<CaptureState>) -> Result<(), String> {
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, state.relay_port));
    let listener = TcpListener::bind(bind)
        .map_err(|e| format!("TCP-релей {}: {}", bind, e))?;
    let udp_state = Arc::clone(&state);
    let udp = std::thread::Builder::new()
        .name("dpi-app-udp-relay".into())
        .spawn(move || {
            if let Err(e) = crate::app_udp_relay::serve(udp_state) {
                log::warn!("[AppRouting] UDP-релей остановлен: {}", e);
            }
        })
        .map_err(|e| format!("UDP-релей тред: {}", e))?;
    listener.set_nonblocking(true).ok();
    log::info!("[AppRouting] TCP-релей слушает {}", bind);

    while !state.stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let st = Arc::clone(&state);
                std::thread::Builder::new()
                    .name("dpi-app-relay".into())
                    .spawn(move || handle_connection(stream, peer, st))
                    .ok();
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                log::warn!("[AppRouting] accept: {}", e);
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    if udp.join().is_err() {
        return Err("UDP-релей завершился с паникой".into());
    }
    Ok(())
}

enum RelayUpstream {
    Socks(TcpStream),
    Dpi(crate::dpi_direct::DpiTcpStream),
}

impl Read for RelayUpstream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self { Self::Socks(s) => s.read(buf), Self::Dpi(s) => s.read(buf) }
    }
}

impl Write for RelayUpstream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self { Self::Socks(s) => s.write(buf), Self::Dpi(s) => s.write(buf) }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self { Self::Socks(s) => s.flush(), Self::Dpi(s) => s.flush() }
    }
}

impl crate::app_socks::RelayStream for RelayUpstream {
    fn try_clone_stream(&self) -> io::Result<Self> {
        match self {
            Self::Socks(s) => Ok(Self::Socks(s.try_clone()?)),
            Self::Dpi(s) => Ok(Self::Dpi(s.try_clone_stream()?)),
        }
    }
    fn shutdown_write(&self) -> io::Result<()> {
        match self {
            Self::Socks(s) => s.shutdown(std::net::Shutdown::Write),
            Self::Dpi(s) => s.shutdown_write(),
        }
    }
}


/// Обработать одно соединение от перехваченного процесса.
fn handle_connection(local: TcpStream, peer: SocketAddr, state: Arc<CaptureState>) {
    let client = match peer {
        SocketAddr::V4(client) => client,
        SocketAddr::V6(_) => {
            log::warn!("[AppRouting] IPv6-клиент не поддерживается: {}", peer);
            return;
        }
    };
    // peer сохранил адрес/порт исходного процесса; local_addr() здесь —
    // общий relay-listener и не различает одновременные соединения.
    let remote = wait_for_remote(&state, client);
    let flow = match remote {
        Some(v) => v,
        None => {
            log::warn!(
                "[AppRouting] релей клиента {}: нет записи о назначении — соединение закрыто (честно, без утечки в обход)",
                client
            );
            return;
        }
    };
    let target = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::from(flow.remote_ip)),
        flow.remote_port,
    );
    // DPI идёт напрямую через выделенный source-port. Нельзя сделать DIRECT
    // через :0: такой socket не совпадёт с wf-raw и не попадёт в DPI-профиль.
    let upstream = if flow.channel == crate::channels::DPI {
        match crate::dpi_direct::connect_tcp(target) {
            Ok(s) => RelayUpstream::Dpi(s),
            Err(e) => {
                log::warn!("[AppRouting] DPI direct CONNECT {}: {}", target, e);
                state.bump_stat(|s| s.errors += 1);
                return;
            }
        }
    } else {
        let upstream_port = crate::proxy_core::port_for_channel_id(&flow.channel);
        match app_socks::connect_with_port(target, upstream_port) {
            Ok(s) => RelayUpstream::Socks(s),
            Err(e) => {
                log::warn!("[AppRouting] SOCKS5 CONNECT {}: {}", target, e);
                state.bump_stat(|s| s.errors += 1);
                return;
            }
        }
    };
    state.bump_stat(|s| s.redirected += 1);
    app_socks::pump(local, upstream);
}

/// Дождаться появления записи об исходном назначении в таблице флоу.
fn wait_for_remote(
    state: &CaptureState,
    client: std::net::SocketAddrV4,
) -> Option<crate::app_capture::RelayFlow> {
    for _ in 0..40 {
        if let Some(flow) = state.find_by_client(6, client.ip().octets(), client.port()) {
            return Some(flow);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_ports_do_not_overlap_direct_pool() {
        assert_eq!(crate::app_capture::RELAY_PORT, 58000);
        assert_eq!(crate::app_capture::relay_port_for(crate::channels::DPI), 58001);
        assert!(!(crate::dpi_direct::SRC_PORT_START..=crate::dpi_direct::SRC_PORT_END)
            .contains(&crate::app_capture::relay_port_for(crate::channels::DPI)));
    }

    #[test]
    fn tcp_flow_lookup_distinguishes_clients_on_shared_listener() {
        let state = CaptureState::new_with_port(58001);
        for (port, destination) in [(51000, [8, 8, 8, 8]), (51001, [1, 1, 1, 1])] {
            state.remember_flow_ch(
                (6, [192, 168, 1, 5], port, destination, 443),
                58001,
                (IpAddr::V4(Ipv4Addr::from(destination)), 443),
                crate::channels::DPI.into(),
            );
        }
        let first = wait_for_remote(&state, "192.168.1.5:51000".parse().expect("client 1"));
        let second = wait_for_remote(&state, "192.168.1.5:51001".parse().expect("client 2"));
        assert_eq!(first.expect("first flow").remote_ip, [8, 8, 8, 8]);
        assert_eq!(second.expect("second flow").remote_ip, [1, 1, 1, 1]);
    }

}
