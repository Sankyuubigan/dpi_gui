//! Локальный TCP-релей вкладки «Программы»:
//!   WinDivert NETWORK → dst-rewrite на 127.0.0.1:RELAY_PORT →
//!   → TcpListener → SOCKS5 CONNECT 127.0.0.1:7897 → mihomo.
//!
//! Каждое новое соединение роутится в активный канал; `Direct`-правила и
//! не-совпавшие пакеты реинжектируются capture-циклом без изменений.

use std::io;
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
        .map_err(|e| format!("релей {}: не слушать: {}", bind, e))?;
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
    Ok(())
}

/// Обработать одно соединение от перехваченного процесса.
fn handle_connection(local: TcpStream, _peer: SocketAddr, state: Arc<CaptureState>) {
    let local_port = match local.local_addr() {
        Ok(a) => a.port(),
        Err(e) => {
            log::warn!("[AppRouting] local_addr: {}", e);
            return;
        }
    };
    // Original destination был сохранён capture-циклом при SYN-рединжекте.
    // Ждём запись (FLOW-attribute может прийти асинхронно), до 2 секунд.
    let remote = wait_for_remote(&state, local_port);
    let (remote_ip, remote_port) = match remote {
        Some(v) => v,
        None => {
            log::warn!(
                "[AppRouting] релей порт {}: нет записи о назначении — соединение закрыто (честно, без утечки в обход)",
                local_port
            );
            return;
        }
    };
    let target = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::from(remote_ip)),
        remote_port,
    );
    // Порт канала правила (мульти-инстанс): флоу хранит channel.
    let upstream_port = crate::proxy_core::port_for_channel_id(
        remote_channel(&state, local_port).as_deref().unwrap_or(""),
    );
    let upstream = match app_socks::connect_with_port(target, upstream_port) {
        Ok(s) => s,
        Err(e) => {
            log::warn!("[AppRouting] SOCKS5 CONNECT {}: {}", target, e);
            return;
        }
    };
    state.bump_stat(|s| s.redirected += 1);
    app_socks::pump(local, upstream);
}

/// Дождаться появления записи об исходном назначении в таблице флоу.
fn wait_for_remote(
    state: &Arc<CaptureState>,
    local_port: u16,
) -> Option<([u8; 4], u16)> {
    for _ in 0..40 {
        if let Some((_, flow)) = state.find_by_local_port(local_port) {
            return Some((flow.remote_ip, flow.remote_port));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

fn remote_channel(state: &Arc<CaptureState>, local_port: u16) -> Option<String> {
    state.find_by_local_port(local_port).map(|(_, f)| f.channel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_port_is_reserved_range() {
        assert_eq!(crate::app_capture::RELAY_PORT, 58000);
        assert!((58000..=58999).contains(&crate::app_capture::RELAY_PORT));
    }
}
