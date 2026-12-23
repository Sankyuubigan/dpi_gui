use super::{DomainResolver, Registration};
use crate::app_socks::SharedTcp;
use crate::dpi_direct::{self, DpiTcpStream, DpiUdpSocket};
use crate::dpi_socks_framing as wire;
use wire::Target;
use std::collections::HashSet;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const IO_POLL: Duration = Duration::from_millis(100);
const MAX_REMOTE_IDENTITIES: usize = 128;
const UDP_HEADER_MAX: usize = 4 + 1 + 253 + 2;
const ZERO: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SessionKind { Unknown, Tcp, Udp }

struct UdpTransport {
    upstream: DpiUdpSocket,
    relay: Arc<UdpSocket>,
    expected_client: Option<SocketAddr>,
    expected_port: Option<u16>,
}

pub(super) struct Session {
    control: Arc<TcpStream>,
    stopping: AtomicBool,
    tcp: Mutex<Option<DpiTcpStream>>,
    udp: Mutex<Option<UdpTransport>>,
    jobs: Mutex<Vec<JoinHandle<()>>>,
}

impl Session {
    pub(super) fn new(control: TcpStream) -> Self {
        Self {
            control: Arc::new(control), stopping: AtomicBool::new(false),
            tcp: Mutex::new(None), udp: Mutex::new(None), jobs: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn is_stopping(&self) -> bool { self.stopping.load(Ordering::SeqCst) }
    pub(super) fn track(&self, job: JoinHandle<()>) {
        if let Ok(mut jobs) = self.jobs.lock() { jobs.push(job); }
    }
    pub(super) fn take_jobs(&self) -> Vec<JoinHandle<()>> {
        self.jobs.lock().map(|mut jobs| std::mem::take(&mut *jobs)).unwrap_or_else(|_| Vec::new())
    }

    pub(super) fn request_close(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        let _ = self.control.set_read_timeout(Some(IO_POLL));
        let _ = self.control.shutdown(Shutdown::Both);
        // Mutex не удерживается через I/O, reader использует shared lease owner.
        if let Ok(tcp) = self.tcp.lock() {
            if let Some(stream) = tcp.as_ref() { let _ = stream.shutdown_both(); }
        }
        if let Ok(udp) = self.udp.lock() {
            if let Some(transport) = udp.as_ref() {
                let _ = transport.upstream.set_read_timeout(Some(IO_POLL));
                let _ = transport.relay.set_read_timeout(Some(IO_POLL));
            }
        }
    }

    fn spawn_thread<F>(&self, name: &str, task: F) -> Result<(), String>
    where F: FnOnce() -> Result<(), String> + Send + 'static {
        let label = format!("dpi-socks-{}", name);
        let job = thread::Builder::new().name(label.clone()).spawn(move || {
            if let Err(error) = task() {
                log::debug!("[DPI SOCKS5] {}: {}", label, error);
            }
        }).map_err(|e| format!("SOCKS5 worker {}: {}", name, e))?;
        self.track(job);
        Ok(())
    }

    fn install_tcp(&self, upstream: DpiTcpStream) -> Result<(), String> {
        if self.is_stopping() { return Err("DPI session останавливается".into()); }
        let mut slot = self.tcp.lock().map_err(|_| "TCP session mutex повреждён".to_string())?;
        if self.is_stopping() { return Err("DPI session останавливается".into()); }
        *slot = Some(upstream);
        Ok(())
    }
}

pub(super) fn run(
    session: &Arc<Session>,
    resolver: Arc<dyn DomainResolver>,
    registration: &Registration,
) -> Result<(), String> {
    // SharedTcp — Arc на тот же control-сокет без второго OS-хэндла.
    let mut control = SharedTcp::from_arc(Arc::clone(&session.control));
    if session.is_stopping() { return Ok(()); }
    // Ответы framing обязаны иметь дедлайн 2с (раньше ставился в write_all_deadline).
    let _ = control.set_write_timeout(Some(Duration::from_secs(2)));
    match wire::negotiate(&mut control) {
        Ok(true) => {}
        Ok(false) => return Ok(()),
        Err(e) => return Err(format!("SOCKS5 greeting: {}", e)),
    }
    let request = loop {
        let mut version = [0u8; 1];
        match control.read_exact(&mut version) {
            Ok(()) => {}
            Err(error) if is_timeout(&error) && !session.is_stopping() => continue,
            Err(_) if session.is_stopping() => return Ok(()),
            Err(error) => return Err(format!("SOCKS5 command read: {}", error)),
        }
        match wire::read_request_after_version(&mut control, version[0]) {
            Ok(request) => break request,
            Err(error) => {
                let _ = wire::ReplyCodec::write(&mut control, wire::REP_GENERAL_FAILURE, ZERO);
                return Err(format!("SOCKS5 request framing: {}", error));
            }
        }
    };
    match request.0 {
        wire::CONNECT => tcp(session, &mut control, &resolver, request.1, registration),
        wire::UDP_ASSOCIATE => udp(session, &mut control, &resolver, request.1, registration),
        _ => {
            wire::ReplyCodec::write(&mut control, wire::REP_COMMAND_NOT_SUPPORTED, ZERO)
                .map_err(|e| format!("unsupported-command reply: {}", e))
        }
    }
}

fn tcp(
    session: &Arc<Session>, control: &mut SharedTcp,
    resolver: &Arc<dyn DomainResolver>, target: Target, registration: &Registration,
) -> Result<(), String> {
    registration.set_kind(SessionKind::Tcp);
    let target = match resolve_target(resolver, &target) {
        Ok(target) => target,
        Err(rep) => {
            wire::ReplyCodec::write(control, rep, ZERO).map_err(|e| e.to_string())?;
            return Ok(());
        }
    };
    if session.is_stopping() { return Ok(()); }
    let mut upstream = match dpi_direct::connect_tcp_cancellable(target, &session.stopping) {
        Ok(upstream) => upstream,
        Err(error) => {
            if session.is_stopping() {
                // Stop отменил in-flight connect: REP писать некому и не надо.
                return Ok(());
            }
            log::debug!("[DPI SOCKS5] CONNECT {}: {}", target, error);
            wire::ReplyCodec::write(control, wire::REP_HOST_UNREACHABLE, ZERO)
                .map_err(|e| e.to_string())?;
            return Ok(());
        }
    };
    if session.is_stopping() {
        // Отмена пришла после завершения connect, но до install: upstream
        // дропается без REP и без установки в session-слот (12-ответ).
        return Ok(());
    }
    let bound = upstream.local_addr().map_err(|e| format!("CONNECT bound address: {}", e))?;
    session.install_tcp(upstream.try_clone_stream().map_err(|e| e.to_string())?)?;
    wire::ReplyCodec::write(control, wire::REP_OK, bound).map_err(|e| e.to_string())?;
    configure_tcp(&upstream)?;
    control.set_read_timeout(Some(IO_POLL)).map_err(|e| e.to_string())?;
    let mut reader_upstream = upstream.try_clone_stream().map_err(|e| e.to_string())?;
    configure_tcp(&reader_upstream)?;
    let mut reader_control = control.clone();
    reader_control.set_read_timeout(Some(IO_POLL)).map_err(|e| e.to_string())?;
    reader_control.set_write_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;
    let worker_session = session.clone();
    session.spawn_thread("upstream-client", move || {
        let outcome = copy_loop(&mut reader_upstream, &mut reader_control, &worker_session.stopping);
        let _ = reader_control.shutdown(Shutdown::Write);
        if outcome.is_err() { worker_session.request_close(); }
        outcome.map_err(|e| format!("upstream→client: {}", e))
    })?;
    copy_loop(control, &mut upstream, &session.stopping).map_err(|e| format!("client→upstream: {}", e))?;
    let _ = upstream.shutdown_write();
    wait_children(session, None).map_err(|e| format!("CONNECT pump: {}", e))
}

fn udp(
    session: &Arc<Session>, control: &mut SharedTcp,
    resolver: &Arc<dyn DomainResolver>, target: Target, registration: &Registration,
) -> Result<(), String> {
    let (expected_client, expected_port) = match requested_udp_client(resolver, target) {
        Ok(restriction) => restriction,
        Err(rep) => {
            wire::ReplyCodec::write(control, rep, ZERO).map_err(|e| e.to_string())?;
            return Ok(());
        }
    };
    let upstream = match dpi_direct::bind_udp() {
        Ok(socket) => socket,
        Err(error) => {
            wire::ReplyCodec::write(control, wire::REP_GENERAL_FAILURE, ZERO).ok();
            return Err(format!("UDP reserved upstream: {}", error));
        }
    };
    let relay = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("UDP loopback relay: {}", e))?);
    let bound = relay.local_addr().map_err(|e| format!("UDP bound: {}", e))?;
    relay.set_read_timeout(Some(IO_POLL)).map_err(|e| e.to_string())?;
    {
        let mut slot = session.udp.lock().map_err(|_| "UDP session mutex повреждён".to_string())?;
        if session.is_stopping() { return Ok(()); }
        *slot = Some(UdpTransport { upstream, relay: relay.clone(), expected_client, expected_port });
    }
    wire::ReplyCodec::write(control, wire::REP_OK, bound).map_err(|e| e.to_string())?;
    // Как в tcp(): association loop читает control блокирующим read. Без
    // polling-таймаута shutdown(Both) на Windows его не будит — parent
    // просыпался только по admit-таймауту 2 с, впритык к дедлайну stop().
    control.set_read_timeout(Some(IO_POLL)).map_err(|e| e.to_string())?;
    registration.set_kind(SessionKind::Udp);
    let client = Arc::new(Mutex::new(None));
    let remotes = Arc::new(Mutex::new(HashSet::new()));
    let worker_resolver = resolver.clone();
    let to_client = session.clone();
    let to_client_peer = client.clone();
    let to_client_remote = remotes.clone();
    session.spawn_thread("udp-upstream-client", move || {
        let result = udp_to_client(&to_client, &to_client_peer, &to_client_remote);
        if result.is_err() { to_client.request_close(); }
        result
    })?;
    let from_client = session.clone();
    session.spawn_thread("udp-client-upstream", move || {
        let result = udp_from_client(&from_client, &client, &remotes, worker_resolver);
        if result.is_err() { from_client.request_close(); }
        result
    })?;
    let association = (move || -> Result<(), String> {
        let mut buf = [0u8; 128];
        loop {
            if session.is_stopping() { break; }
            match control.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if is_timeout(&e) => continue,
                Err(e) if is_disconnect(&e) => break,
                Err(e) => return Err(format!("UDP control read: {}", e)),
            }
        }
        session.request_close();
        wait_children(session, Some(Instant::now() + super::SHUTDOWN_WAIT))
    })();
    if association.is_err() { session.request_close(); }
    association
}

fn udp_from_client(
    session: &Arc<Session>, client: &Arc<Mutex<Option<SocketAddr>>>,
    remotes: &Arc<Mutex<HashSet<SocketAddr>>>, resolver: Arc<dyn DomainResolver>,
) -> Result<(), String> {
    let (relay, upstream, declared, declared_port) = udp_snapshot(session)?;
    let mut packet = vec![0u8; wire::MAX_UDP_PAYLOAD + UDP_HEADER_MAX];
    while !session.is_stopping() {
        let (n, sender) = match relay.recv_from(&mut packet) {
            Ok(datagram) => datagram,
            Err(e) if is_timeout(&e) => continue,
            // Windows UDP recv при ICMP port-unreachable отдаёт
            // WSAECONNRESET (не timeout): при остановке это тихий выход,
            // иначе session worker виснет до deadline (тест stop bounded).
            Err(e) if is_disconnect(&e) || session.is_stopping() => return Ok(()),
            Err(e) => return Err(format!("UDP client receive: {}", e)),
        };
        let (target, payload) = match wire::parse_udp_request(&packet[..n]) {
            Ok(request) => request, // FRAG != 0: молча drop по RFC1928.
            Err(_) => continue,
        };
        let destination = match resolve_target(&resolver, &target) {
            Ok(destination) => destination,
            Err(_) => continue, // UDP нельзя ответить REP отдельной datagram.
        };
        let mut learned = client.lock().map_err(|_| "UDP client identity mutex повреждён".to_string())?;
        if !allowed_client(&mut learned, declared, declared_port, sender) { continue; }
        drop(learned);
        {
            let mut known = remotes.lock().map_err(|_| "UDP remotes mutex повреждён".to_string())?;
            if !known.contains(&destination) && known.len() >= MAX_REMOTE_IDENTITIES { continue; }
            known.insert(destination);
        }
        match upstream.send_to(payload, destination) {
            Ok(_) => {}
            Err(error) => {
                if let Ok(mut known) = remotes.lock() { known.remove(&destination); }
                log::debug!("[DPI SOCKS5] UDP {}: {}", destination, error);
            }
        }
    }
    Ok(())
}

fn udp_to_client(
    session: &Arc<Session>, client: &Arc<Mutex<Option<SocketAddr>>>,
    remotes: &Arc<Mutex<HashSet<SocketAddr>>>,
) -> Result<(), String> {
    let (relay, upstream, _, _) = udp_snapshot(session)?;
    let mut payload = [0u8; wire::MAX_UDP_PAYLOAD];
    while !session.is_stopping() {
        let (n, sender) = match upstream.recv_from(&mut payload) {
            Ok(datagram) => datagram,
            Err(e) if is_timeout(&e) => continue,
            Err(e) if is_disconnect(&e) || session.is_stopping() => return Ok(()),
            Err(e) => return Err(format!("UDP reserved receive: {}", e)),
        };
        if n == 0 { continue; }
        let known = remotes.lock().map_err(|_| "UDP remotes mutex повреждён".to_string())?;
        if !known.contains(&sender) { continue; }
        drop(known);
        let peer = client.lock().map_err(|_| "UDP peer mutex повреждён".to_string())?.clone();
        let Some(peer) = peer else { continue; };
        let response = match wire::encode_udp_reply(sender, &payload[..n]) {
            Ok(response) => response, Err(_) => continue,
        };
        if let Err(error) = relay.send_to(&response, peer) {
            if !is_timeout(&error) && !is_disconnect(&error) {
                return Err(format!("UDP loopback reply: {}", error));
            }
        }
    }
    Ok(())
}

fn udp_snapshot(session: &Session) -> Result<(Arc<UdpSocket>, DpiUdpSocket, Option<SocketAddr>, Option<u16>), String> {
    let slot = session.udp.lock().map_err(|_| "UDP transport mutex повреждён".to_string())?;
    let transport = slot.as_ref().ok_or_else(|| "UDP transport не инициализирован".to_string())?;
    Ok((transport.relay.clone(), transport.upstream.clone(), transport.expected_client, transport.expected_port))
}

fn allowed_client(
    learned: &mut Option<SocketAddr>, expected: Option<SocketAddr>, expected_port: Option<u16>,
    sender: SocketAddr,
) -> bool {
    if !sender.is_ipv4() || !sender.ip().is_loopback() { return false; }
    if let Some(expected) = expected {
        if sender != expected { return false; }
        // Declared endpoint тоже должен стать адресом обратной доставки:
        // совпадение само по себе не заполняет общий peer для reverse worker.
        *learned = Some(sender);
        return true;
    }
    if expected_port.is_some_and(|port| port != sender.port()) { return false; }
    match *learned {
        Some(endpoint) => endpoint == sender,
        None => { *learned = Some(sender); true } // безопасный первый loopback datagram.
    }
}

fn requested_udp_client(
    resolver: &Arc<dyn DomainResolver>, target: Target,
) -> Result<(Option<SocketAddr>, Option<u16>), u8> {
    if matches!(target, Target::Address(SocketAddr::V6(_))) { return Err(wire::REP_ADDRESS_NOT_SUPPORTED); }
    let (address, port) = match target {
        Target::Address(address) => (address.ip(), address.port()),
        Target::Domain(host, port) => {
            let ip = resolver.resolve_ipv4(&host).map_err(|_| wire::REP_HOST_UNREACHABLE)?
                .first().copied().ok_or(wire::REP_HOST_UNREACHABLE)?;
            (ip.into(), port)
        }
    };
    if port != 0 && address.is_loopback() {
        Ok((Some(SocketAddr::new(address, port)), Some(port)))
    } else if address.is_unspecified() {
        Ok((None, (port != 0).then_some(port)))
    } else if address.is_loopback() {
        Ok((None, None))
    } else {
        Err(wire::REP_NOT_ALLOWED)
    }
}

fn resolve_target(resolver: &Arc<dyn DomainResolver>, target: &Target) -> Result<SocketAddr, u8> {
    match target {
        Target::Address(SocketAddr::V4(address)) => Ok((*address).into()),
        Target::Address(SocketAddr::V6(_)) => Err(wire::REP_ADDRESS_NOT_SUPPORTED),
        Target::Domain(host, port) => {
            let ip = resolver.resolve_ipv4(host).map_err(|_| wire::REP_HOST_UNREACHABLE)?
                .first().copied().ok_or(wire::REP_HOST_UNREACHABLE)?;
            Ok(SocketAddr::from((ip, *port)))
        }
    }
}

fn configure_tcp(upstream: &DpiTcpStream) -> Result<(), String> {
    upstream.set_read_timeout(Some(IO_POLL)).map_err(|e| format!("TCP read timeout: {}", e))?;
    upstream.set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| format!("TCP write timeout: {}", e))
}

fn copy_loop<R: Read, W: Write>(mut reader: R, mut writer: W, stop: &AtomicBool) -> Result<(), io::Error> {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => writer.write_all(&buf[..n])?,
            Err(e) if is_timeout(&e) => {
                if stop.load(Ordering::SeqCst) { return Ok(()); }
            }
            Err(e) if is_disconnect(&e) || stop.load(Ordering::SeqCst) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

fn wait_children(session: &Arc<Session>, stop_deadline: Option<Instant>) -> Result<(), String> {
    loop {
        let current = thread::current().id();
        let mut jobs = session.take_jobs();
        // admit() тоже регистрирует родительский session worker. Его нельзя ждать
        // из этого же потока: с normal EOF это навсегда удерживал бы registration.
        let own = jobs.iter().position(|job| job.thread().id() == current)
            .map(|index| jobs.remove(index));
        let Some(job) = jobs.pop() else {
            if let Some(own) = own { session.track(own); }
            return Ok(());
        };
        for remaining in jobs { session.track(remaining); }
        if let Some(own) = own { session.track(own); }
        if job.is_finished() {
            job.join().map_err(|_| "SOCKS5 worker panic".to_string())?;
            continue;
        }
        if session.is_stopping() { session.request_close(); }
        if stop_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            session.track(job);
            return Err("child worker не завершён; handle сохранён, lease не освобождается".into());
        }
        session.track(job);
        thread::sleep(Duration::from_millis(5));
    }
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}
fn is_disconnect(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::BrokenPipe | ErrorKind::UnexpectedEof)
}
