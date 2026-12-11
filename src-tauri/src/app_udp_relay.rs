//! UDP-часть локального NAT-релея. Один (client_ip, client_port) = одна сессия;
//! исходный destination берётся из flow-записи capture-диспетчера.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::app_capture::{CaptureState, FLOW_IDLE_SECS};
use crate::app_socks::{self, UdpAssociate};
use crate::dpi_direct;

enum Outbound {
    Direct(UdpSocket),
    Socks(UdpAssociate),
}

impl Outbound {
    fn open(client: SocketAddr, state: &CaptureState) -> Result<Self, String> {
        let flow = state.find_udp_by_client_port(client.port()).ok_or_else(|| {
            format!("UDP {}: нет исходного destination — пакет не отправлен", client)
        })?;
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(flow.remote_ip)), flow.remote_port);
        if flow.channel == crate::channels::DPI {
            let socket = dpi_direct::bind_udp()?.0;
            // Не посылаем нулевую датаграмму ради connect: первым наружу уйдёт
            // только реальный payload программы. connect ограничивает peer reader-а.
            socket.connect(target)
                .map_err(|e| format!("DPI UDP connect {}: {}", target, e))?;
            return Ok(Self::Direct(socket));
        }
        let port = crate::proxy_core::port_for_channel_id(&flow.channel);
        Ok(Self::Socks(UdpAssociate::open_with_port(client, port)?))
    }

    fn send(&self, payload: &[u8], target: SocketAddr) -> Result<(), String> {
        match self {
            Self::Direct(socket) => {
                socket.connect(target).map_err(|e| format!("DPI UDP {}: {}", target, e))?;
                let sent = socket.send(payload)
                    .map_err(|e| format!("DPI UDP {}: {}", target, e))?;
                if sent != payload.len() {
                    return Err(format!("DPI UDP отправлено {} из {} байт", sent, payload.len()));
                }
            }
            Self::Socks(associate) => associate.send_payload(payload, target)?,
        }
        Ok(())
    }

    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Direct(socket) => Ok(Self::Direct(socket.try_clone()?)),
            Self::Socks(associate) => Ok(Self::Socks(associate.try_clone()?)),
        }
    }

    fn recv(&self, buf: &mut [u8]) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::Direct(socket) => socket.recv(buf).map(|n| Some(buf[..n].to_vec())),
            Self::Socks(associate) => associate.recv_payload(buf),
        }
    }

    fn direct_source_port(&self) -> Option<u16> {
        match self {
            Self::Direct(socket) => socket.local_addr().ok().map(|a| a.port()),
            Self::Socks(_) => None,
        }
    }
}

struct UdpSession {
    client: SocketAddr,
    outbound: Option<Outbound>,
    stop: Arc<AtomicBool>,
    last_seen: Arc<Mutex<Instant>>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl UdpSession {
    fn open(
        client: SocketAddr,
        listener: &UdpSocket,
        state: Arc<CaptureState>,
    ) -> Result<Self, String> {
        let outbound = Outbound::open(client, &state)?;
        let reader_socket = outbound.try_clone()
            .map_err(|e| format!("UDP clone: {}", e))?;
        let sender = listener.try_clone().map_err(|e| format!("UDP relay clone: {}", e))?;
        let stop = Arc::new(AtomicBool::new(false));
        let last_seen = Arc::new(Mutex::new(Instant::now()));
        let reader_stop = Arc::clone(&stop);
        let reader_seen = Arc::clone(&last_seen);
        let reader = std::thread::Builder::new()
            .name("dpi-app-udp-read".into())
            .spawn(move || {
                let mut buf = vec![0u8; 65535];
                while !reader_stop.load(Ordering::Relaxed) {
                    match reader_socket.recv(&mut buf) {
                        Ok(Some(payload)) if !payload.is_empty() => {
                            if let Err(e) = sender.send_to(&payload, client) {
                                log::warn!("[AppRouting] UDP ответ клиенту {}: {}", client, e);
                            }
                            if let Ok(mut seen) = reader_seen.lock() {
                                *seen = Instant::now();
                            }
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut => {}
                        Err(e) => {
                            log::warn!("[AppRouting] UDP upstream recv {}: {}", client, e);
                            break;
                        }
                    }
                }
            })
            .map_err(|e| format!("UDP reader thread: {}", e))?;
        Ok(Self { client, outbound: Some(outbound), stop, last_seen, reader: Some(reader) })
    }

    fn send_current(&self, state: &CaptureState, payload: &[u8]) -> Result<(), String> {
        let flow = state.find_udp_by_client_port(self.client.port())
            .ok_or_else(|| format!("UDP-flow истёк для {}", self.client))?;
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(flow.remote_ip)), flow.remote_port);
        let outbound = self.outbound.as_ref().ok_or_else(|| "UDP-сессия уже закрыта".to_string())?;
        outbound.send(payload, target)?;
        if let Ok(mut seen) = self.last_seen.lock() {
            *seen = Instant::now();
        }
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(reader) = self.reader.take() {
            if reader.join().is_err() {
                log::warn!("[AppRouting] UDP reader завершился с паникой");
            }
        }
        if let Some(outbound) = self.outbound.take() {
            if let Some(port) = outbound.direct_source_port() {
                drop(outbound);
                dpi_direct::release_udp(port);
            }
        }
    }
}

pub fn serve(state: Arc<CaptureState>) -> Result<(), String> {
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, state.relay_port));
    let listener = UdpSocket::bind(bind).map_err(|e| format!("UDP-релей {}: {}", bind, e))?;
    listener.set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| format!("UDP-релей timeout: {}", e))?;
    log::info!("[AppRouting] UDP-релей слушает {}", bind);
    let mut sessions: HashMap<SocketAddr, UdpSession> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    while !state.stop.load(Ordering::Relaxed) {
        match listener.recv_from(&mut buf) {
            Ok((n, peer)) => {
                if !sessions.contains_key(&peer) {
                    match UdpSession::open(peer, &listener, Arc::clone(&state)) {
                        Ok(session) => { sessions.insert(peer, session); }
                        Err(e) => {
                            log::warn!("[AppRouting] {}", e);
                            state.bump_stat(|s| s.errors += 1);
                            continue;
                        }
                    }
                }
                if let Some(session) = sessions.get(&peer) {
                    if let Err(e) = session.send_current(&state, &buf[..n]) {
                        log::warn!("[AppRouting] UDP {}: {}", peer, e);
                        state.bump_stat(|s| s.errors += 1);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {}
            Err(e) => {
                log::warn!("[AppRouting] UDP accept: {}", e);
                state.bump_stat(|s| s.errors += 1);
            }
        }
        let expired: Vec<SocketAddr> = sessions.iter().filter_map(|(peer, session)| {
            let idle = session.last_seen.lock().map(|t| t.elapsed() > Duration::from_secs(FLOW_IDLE_SECS))
                .unwrap_or(true);
            idle.then_some(*peer)
        }).collect();
        for peer in expired {
            if let Some(mut session) = sessions.remove(&peer) { session.stop(); }
        }
    }
    for (_, mut session) in sessions { session.stop(); }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_and_tcp_relays_can_share_a_port() {
        let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("TCP");
        let port = tcp.local_addr().expect("адрес").port();
        let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).expect("UDP с тем же номером");
        assert_eq!(udp.local_addr().expect("адрес").port(), port);
    }

    #[test]
    fn direct_udp_echo_preserves_payload_and_destination() {
        let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("echo");
        let target = echo.local_addr().expect("target");
        let sender = std::thread::spawn(move || {
            let mut buf = [0u8; 128];
            let (n, from) = echo.recv_from(&mut buf).expect("echo request");
            echo.send_to(&buf[..n], from).expect("echo reply");
        });
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
        client.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
        client.send_to(b"synthetic-udp", target).expect("request");
        let mut buf = [0u8; 128];
        let (n, from) = client.recv_from(&mut buf).expect("response");
        assert_eq!(&buf[..n], b"synthetic-udp");
        assert_eq!(from, target);
        sender.join().expect("echo завершён");
    }

    #[test]
    fn direct_recv_returns_payload_not_byte_count() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("receiver");
        receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("timeout");
        let target = receiver.local_addr().expect("receiver address");
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("sender");
        sender.send_to(b"discord-voice", target).expect("request");
        let outbound = Outbound::Direct(receiver);
        let mut buf = [0; 128];
        let payload = outbound.recv(&mut buf).expect("receive")
            .expect("received datagram");
        assert_eq!(payload, b"discord-voice");
        assert_ne!(payload.len(), buf.len());
    }

    #[test]
    fn socks_socket_subtype_is_not_direct() {
        let target = "192.0.2.1:50000".parse().expect("адрес");
        let wrapped = app_socks::UdpAssociate::wrap(b"voice", target).expect("SOCKS UDP header");
        let (payload, received_target) = app_socks::UdpAssociate::unwrap(&wrapped).expect("SOCKS UDP reply");
        assert_eq!(payload, b"voice");
        assert_eq!(received_target, target);
    }
}
