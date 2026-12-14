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

/// Единственный владелец relay-порта (07-Q6): reuse выключен (= SO_EXCLUSIVEADDRUSE
/// на Windows, паттерн dpi_direct), чтобы чужой процесс не перехватил 5800x.
fn bind_exclusive_tcp(port: u16) -> Result<TcpListener, String> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP),
    ).map_err(|e| format!("TCP-релей {} socket: {}", port, e))?;
    socket.set_reuse_address(false)
        .map_err(|e| format!("TCP-релей {} reuse off: {}", port, e))?;
    socket.set_nonblocking(true)
        .map_err(|e| format!("TCP-релей {} nonblocking: {}", port, e))?;
    socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())
        .map_err(|e| format!("TCP-релей {} bind: {}", port, e))?;
    socket.listen(128)
        .map_err(|e| format!("TCP-релей {} listen: {}", port, e))?;
    Ok(socket.into())
}

/// Поднять слушатель релея и блокирующе принимать соединения, пока
/// `state.stop` не выставлен. Каждое соединение обрабатывается в своём треде.
pub fn serve(state: Arc<CaptureState>) -> Result<(), String> {
    let bind = SocketAddr::from((Ipv4Addr::UNSPECIFIED, state.relay_port));
    let listener = bind_exclusive_tcp(state.relay_port)?;
    let udp_state = Arc::clone(&state);
    let udp = std::thread::Builder::new()
        .name("dpi-app-udp-relay".into())
        .spawn(move || {
            if let Err(e) = crate::app_udp_relay::serve(udp_state) {
                log::warn!("[AppRouting] UDP-релей остановлен: {}", e);
            }
        })
        .map_err(|e| format!("UDP-релей тред: {}", e))?;
    log::info!("[AppRouting] TCP-релей слушает {}", bind);

    while !state.stop.load(Ordering::Relaxed) {
        // Чистка завершённых воркеров (07-Q7): иначе JoinHandle'ы копятся
        // до остановки канала (guard в Drop не может удалить себя сам).
        state.cleanup_finished_relays();
        match listener.accept() {
            Ok((stream, peer)) => {
                // 11-ответ Q1 (БЛОКЕР №1): на Windows принятый сокет наследует
                // FIONBIO=1 от nonblocking-listener; без этого сброса pump
                // получал WouldBlock на первом ожидании ответа сервера,
                // считал его обрывом и слал FIN — каждое TCP-соединение Vesktop
                // умирало за ~1 мс после handshake (0 Established).
                // Делаем ДО try_clone/spawn (клоны разделяют state сокета).
                if let Err(e) = stream.set_nonblocking(false) {
                    log::debug!("[AppRouting] stream set_nonblocking(false): {}", e);
                    continue;
                }
                let Ok(local_addr) = stream.local_addr() else { continue; };
                let SocketAddr::V4(local_addr) = local_addr else { continue; };
                if local_addr.port() != state.relay_port { continue; }
                let id = state.allocate_relay_id();
                let Ok(control) = stream.try_clone() else { continue; };
                let Ok(entry_control) = stream.try_clone() else { continue; };
                let handle_state = Arc::clone(&state);
                let job = std::thread::Builder::new()
                    .name("dpi-app-relay".into())
                    .spawn(move || {
                        let guard = crate::app_capture::RelayConnectionGuard::new(
                            handle_state, control,
                        );
                        let Some(worker_state) = guard.state_for_worker() else { return; };
                        handle_connection(stream, peer, worker_state, guard);
                    });
                match job {
                    Ok(job) => {
                        if let Ok(mut jobs) = state.relay_connections.lock() {
                            jobs.insert(id, (entry_control, job));
                        } else {
                            let _ = job.join();
                        }
                    }
                    Err(e) => {
                        state.finish_failed_relay_spawn(id);
                        log::debug!("[AppRouting] TCP relay spawn: {}", e);
                    }
                }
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


/// Отражённый SYN имеет peer=(remote_ip,client_port), а local=(client_ip,relay).
fn find_exact_stream_flow(
    state: &CaptureState, peer: SocketAddr, local_addr: SocketAddr,
) -> Option<crate::app_capture::RelayFlow> {
    let (SocketAddr::V4(peer), SocketAddr::V4(local)) = (peer, local_addr) else { return None; };
    if local.port() != state.relay_port { return None; }
    state.find_exact_flow(6, local.ip().octets(), peer.port(), peer.ip().octets())
}

/// Обработать одно соединение от перехваченного процесса.
fn handle_connection(
    local: TcpStream, peer: SocketAddr, state: Arc<CaptureState>,
    guard: crate::app_capture::RelayConnectionGuard,
) {
    let local_addr = match local.local_addr() {
        Ok(v) => v,
        Err(_) => { guard.close_stream(); return; }
    };
    let flow = match find_exact_stream_flow(&state, peer, local_addr) {
        Some(v) => v,
        None => {
            state.bump_stat(|s| s.relay_unknown = s.relay_unknown.saturating_add(1));
            guard.close_stream();
            return;
        }
    };
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(flow.remote_ip)), flow.remote_port);
    let upstream = if flow.channel == crate::channels::DPI {
        match crate::dpi_direct::connect_tcp(target) {
            Ok(s) => RelayUpstream::Dpi(s),
            Err(e) => {
                log::warn!("[AppRouting] DPI direct CONNECT {}: {}", target, e);
                state.bump_stat(|s| { s.errors += 1; s.upstream_errors += 1; });
                guard.close_stream();
                return;
            }
        }
    } else {
        let upstream_port = crate::proxy_core::port_for_channel_id(&flow.channel);
        match app_socks::connect_with_port(target, upstream_port) {
            Ok(s) => RelayUpstream::Socks(s),
            Err(e) => {
                log::warn!("[AppRouting] SOCKS5 CONNECT {}: {}", target, e);
                state.bump_stat(|s| { s.errors += 1; s.upstream_errors += 1; });
                guard.close_stream();
                return;
            }
        }
    };
    state.bump_stat(|s| s.redirected += 1);
    let started = std::time::Instant::now();
    let stats = app_socks::pump(local, upstream);
    // Bounded close-лог (11-ответ §2 п.1): первые 16 завершений сессии на канал
    // + каждое ошибочное (read/write error), без бесконечного шума. По нему видно,
    // что поток ЖИВ (bytes в обе стороны), а не умер на первом ожидании ответа.
    let error = stats.has_error();
    let seq = state.relay_closed_counter().saturating_add(1);
    if seq <= 16 || error {
        if error {
            log::warn!(
                "[AppRouting] relay-close #{} target={} bytes_up={} bytes_down={} elapsed_ms={} reason={}",
                seq, target, stats.bytes_up, stats.bytes_down,
                started.elapsed().as_millis(), stats.reason());
        } else {
            log::info!(
                "[AppRouting] relay-close #{} target={} bytes_up={} bytes_down={} elapsed_ms={} reason={}",
                seq, target, stats.bytes_up, stats.bytes_down,
                started.elapsed().as_millis(), stats.reason());
        }
    }
    guard.close_stream();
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
        // local_port — клиентский порт приложения, как в process_packet (07-Q2).
        state.remember_flow_ch(
            (6, [192, 168, 1, 5], port, destination, 443),
            port,
            (IpAddr::V4(Ipv4Addr::from(destination)), 443),
                crate::channels::DPI.into(),
            );
        }
        let first = find_exact_stream_flow(
            &state,
            "8.8.8.8:51000".parse().expect("peer 1"),
            "192.168.1.5:58001".parse().expect("local 1"),
        );
        let second = find_exact_stream_flow(
            &state,
            "1.1.1.1:51001".parse().expect("peer 2"),
            "192.168.1.5:58001".parse().expect("local 2"),
        );
        assert_eq!(first.expect("first flow").remote_ip, [8, 8, 8, 8]);
        assert_eq!(second.expect("second flow").remote_ip, [1, 1, 1, 1]);
    }

    /// 11-ответ §2 п.1 (обязательный тест): принятый от НЕБЛОКИРУЮЩЕГО listener
    /// сокет возвращается в blocking ДО try_clone, pump переживает две паузы
    /// сервера по 150 мс и перекачку 64 КБ в сторону клиента без обрыва.
    /// Без `set_nonblocking(false)` на Windows pump ловил WouldBlock уже на
    /// первой паузе, закрывал поток (FIN) и байты клиенту не доходили.
    #[test]
    fn accepted_listener_socket_survives_delayed_echo_and_64k_reply() {
        // Локальный echo-сервер: 150 мс сна перед первым ответом, второй
        // обмен ещё через 150 мс, ответ 64 КБ.
        let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("echo server");
        let server_addr = server.local_addr().expect("echo addr");
        let server_job = std::thread::spawn(move || {
            let (mut conn, _) = server.accept().expect("echo accept");
            conn.set_read_timeout(Some(Duration::from_secs(10))).expect("echo timeout");
            for round in 0..2 {
                std::thread::sleep(Duration::from_millis(150));
                let size = if round == 0 { 5 } else { 64 * 1024 };
                let mut buf = vec![0u8; size];
                conn.read_exact(&mut buf).expect("echo read payload");
                conn.write_all(&buf).expect("echo write reply");
            }
            let mut byte = [0u8; 1];
            let _ = conn.read(&mut byte); // ждать EOF от shutdown_write pump
        });

        // Релейная сторона: те же шаги, что в serve (nonblocking → accept → false).
        let relay = bind_exclusive_tcp(0).expect("relay listener");
        let relay_addr = SocketAddr::from(([127, 0, 0, 1], relay.local_addr().expect("relay addr").port()));
        let client = TcpStream::connect(relay_addr).expect("client connect");
        client.set_read_timeout(Some(Duration::from_secs(15))).expect("client timeout");
        let (stream, _peer) = relay.accept().expect("relay accept");
        stream.set_nonblocking(false).expect("accepted socket blocking");

        let pump_job = std::thread::spawn(move || {
            let upstream = TcpStream::connect(server_addr).expect("upstream connect");
            app_socks::pump(stream, upstream)
        });

        // Два обмена на blocking-сокете: паузы сервера не должны рвать поток.
        let mut client = client;
        for round in 0..2 {
            let payload = vec![0x5Au8; if round == 0 { 5 } else { 64 * 1024 }];
            client.write_all(&payload).expect("client write");
            let mut received = 0usize;
            let mut buf = [0u8; 8192];
            while received < payload.len() {
                match client.read(&mut buf) {
                    Ok(0) => panic!("relay закрыл поток на паузе сервера: round {} получено {} из {}",
                        round, received, payload.len()),
                    Ok(n) => {
                        assert!(buf[..n].iter().all(|b| *b == 0x5A), "все байты echo должны совпасть побайтно");
                        received += n;
                    }
                    Err(e) => panic!("клиент чтение round {}: {}", round, e),
                }
            }
            assert_eq!(received, payload.len(), "без обрыва: все байты дошли");
        }
        drop(client); // EOF локальной стороны → pump завершается корректно.
        let stats = pump_job.join().expect("pump thread");
        assert_eq!(stats.bytes_up, 5 + 64 * 1024);
        assert_eq!(stats.bytes_down, 5 + 64 * 1024);
        assert!(!stats.has_error(), "close_reason={}", stats.reason());
        server_job.join().expect("echo thread");
    }

}
