//! SOCKS5-сервер `combo`-канала: sticky-failover по универсальным туннелям
//! без локального DNS, с общим бюджетом connect-фазы ≤8 с и честными REP.
//!
//! Модуль без `tauri`/`AppHandle`: живость участников приходит через
//! `MemberPortResolver`, конфиг политики инжектируется. TCP-сессии и UDP-
//! ассоциации после `REP=0x00` к участнику не мигрируют.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{
    Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket,
};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::app_socks::{self, ConnectTimeouts, SharedTcp, SocksConnectError, UdpAssociate};
use crate::combo_policy::{
    classify_reply, AttemptOutcome, ComboPolicy, PolicyConfig, ReplyDisposition, Selection,
};
use crate::dpi_socks_framing as wire;
use crate::dpi_socks_framing::{ParseError, Target};

pub const SESSION_LIMIT: usize = 256;
pub const SHUTDOWN_WAIT: Duration = Duration::from_secs(2);
const IO_POLL: Duration = Duration::from_millis(100);
const ACCEPT_POLL: Duration = Duration::from_millis(20);
const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_BUDGET: Duration = Duration::from_secs(8);
const COMBO_TCP_CONNECT: Duration = Duration::from_millis(600);
const COMBO_HANDSHAKE: Duration = Duration::from_millis(2_500);
const ZERO: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));

/// Источник живого порта участника (адаптер `proxy_core::instance_port`).
pub trait MemberPortResolver: Send + Sync {
    fn live_port(&self, member_id: &str) -> Option<u16>;
}

impl<F> MemberPortResolver for F
where
    F: Fn(&str) -> Option<u16> + Send + Sync,
{
    fn live_port(&self, member_id: &str) -> Option<u16> {
        self(member_id)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ComboStats {
    pub tcp_connections: u64,
    pub udp_associations: u64,
    pub udp_frag_dropped: u64,
    pub udp_malformed_dropped: u64,
    pub dropped_over_limit: u64,
    pub active_sessions: usize,
}

pub struct ComboServer {
    bound: SocketAddr,
    listener: Mutex<Option<TcpListener>>,
    policy: Mutex<ComboPolicy>,
    resolver: Arc<dyn MemberPortResolver>,
    health_hint: Option<Arc<dyn Fn(&str) -> bool + Send + Sync>>,
    stopping: Arc<AtomicBool>,
    accepting: AtomicBool,
    accept_job: Mutex<Option<JoinHandle<()>>>,
    active_sessions: Arc<AtomicUsize>,
    started: Instant,
    last_active: Mutex<Option<String>>,
    tcp_connections: AtomicU64,
    udp_associations: AtomicU64,
    udp_frag_dropped: AtomicU64,
    udp_malformed_dropped: AtomicU64,
    dropped_over_limit: AtomicU64,
    fatal_error: Mutex<Option<String>>,
}

impl ComboServer {
    /// Production bind: строго `127.0.0.1:<port>`, порт 0 запрещён.
    pub fn bind(
        port: u16,
        members: Vec<String>,
        resolver: Arc<dyn MemberPortResolver>,
    ) -> Result<Arc<Self>, String> {
        Self::bind_at(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into(),
            members,
            resolver,
            PolicyConfig::default(),
            None,
            false,
        )
    }

    /// Тестовый bind на `127.0.0.1:0` с инжектированной политикой.
    pub fn bind_test(
        members: Vec<String>,
        resolver: Arc<dyn MemberPortResolver>,
        config: PolicyConfig,
    ) -> Result<Arc<Self>, String> {
        Self::bind_at(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
            members,
            resolver,
            config,
            None,
            true,
        )
    }

    fn bind_at(
        address: SocketAddr,
        members: Vec<String>,
        resolver: Arc<dyn MemberPortResolver>,
        config: PolicyConfig,
        health_hint: Option<Arc<dyn Fn(&str) -> bool + Send + Sync>>,
        test_ephemeral: bool,
    ) -> Result<Arc<Self>, String> {
        if address != SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port()).into() {
            return Err("combo SOCKS5 слушает только IPv4 127.0.0.1".into());
        }
        if address.port() == 0 && !test_ephemeral {
            return Err("production combo SOCKS5 не должен слушать :0".into());
        }
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .map_err(|e| format!("combo SOCKS5 {} socket: {e}", address))?;
        socket
            .set_reuse_address(false)
            .map_err(|e| format!("combo SOCKS5 {} reuse off: {e}", address))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| format!("combo SOCKS5 {} nonblocking: {e}", address))?;
        socket
            .bind(&address.into())
            .map_err(|e| format!("combo SOCKS5 {} bind: {e}", address))?;
        socket
            .listen(128)
            .map_err(|e| format!("combo SOCKS5 {} listen: {e}", address))?;
        let listener: TcpListener = socket.into();
        let bound = listener
            .local_addr()
            .map_err(|e| format!("combo SOCKS5 local_addr: {e}"))?;
        Ok(Arc::new(Self {
            bound,
            listener: Mutex::new(Some(listener)),
            policy: Mutex::new(ComboPolicy::new(members, config)),
            resolver,
            health_hint,
            stopping: Arc::new(AtomicBool::new(false)),
            accepting: AtomicBool::new(false),
            accept_job: Mutex::new(None),
            active_sessions: Arc::new(AtomicUsize::new(0)),
            started: Instant::now(),
            last_active: Mutex::new(None),
            tcp_connections: AtomicU64::new(0),
            udp_associations: AtomicU64::new(0),
            udp_frag_dropped: AtomicU64::new(0),
            udp_malformed_dropped: AtomicU64::new(0),
            dropped_over_limit: AtomicU64::new(0),
            fatal_error: Mutex::new(None),
        }))
    }

    pub fn bound(&self) -> SocketAddr {
        self.bound
    }

    pub fn bound_port(&self) -> u16 {
        self.bound.port()
    }

    pub fn start(self: &Arc<Self>) -> Result<(), String> {
        if self.accepting.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let listener = {
            let mut slot = lock_or_recover(&self.listener);
            slot.take().ok_or_else(|| "combo SOCKS5 listener уже занят".to_string())?
        };
        let weak = Arc::downgrade(self);
        let stopping = Arc::clone(&self.stopping);
        let active = Arc::clone(&self.active_sessions);
        let handle = thread::Builder::new()
            .name("combo-socks-accept".into())
            .spawn(move || accept_loop(listener, weak, stopping, active))
            .map_err(|e| format!("combo SOCKS5 accept thread: {e}"))?;
        *lock_or_recover(&self.accept_job) = Some(handle);
        Ok(())
    }

    pub fn is_alive(&self) -> bool {
        self.accepting.load(Ordering::SeqCst)
            && !self.stopping.load(Ordering::SeqCst)
            && self.fatal_error().is_none()
    }

    pub fn fatal_error(&self) -> Option<String> {
        lock_or_recover(&self.fatal_error).clone()
    }

    pub fn stop(&self) -> Result<(), String> {
        if self.stopping.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.accepting.store(false, Ordering::SeqCst);
        let accept_job = lock_or_recover(&self.accept_job).take();
        if let Some(job) = accept_job {
            job.join()
                .map_err(|_| "combo SOCKS5 accept thread panicked".to_string())?;
        }
        let deadline = Instant::now() + SHUTDOWN_WAIT;
        while self.active_sessions.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        let remaining = self.active_sessions.load(Ordering::SeqCst);
        if remaining > 0 {
            return Err(format!(
                "combo SOCKS5 stop: {remaining} сессий не завершились за {} мс",
                SHUTDOWN_WAIT.as_millis()
            ));
        }
        Ok(())
    }

    /// Hot-update состава для новых соединений (без рестарта listener'а).
    /// Если активный участник удалён из состава — сбрасываем `last_active`,
    /// чтобы статус не показывал удалённого участника как активного.
    pub fn set_members(&self, members: Vec<String>) {
        let mut policy = lock_or_recover(&self.policy);
        policy.set_members(members);
        let roster = policy.members().to_vec();
        drop(policy);
        let mut last = lock_or_recover(&self.last_active);
        if let Some(active) = last.as_deref() {
            if !roster.iter().any(|m| m == active) {
                *last = None;
            }
        }
    }

    pub fn members(&self) -> Vec<String> {
        lock_or_recover(&self.policy).members().to_vec()
    }

    pub fn last_active_member(&self) -> Option<String> {
        lock_or_recover(&self.last_active).clone()
    }

    pub fn stats(&self) -> ComboStats {
        ComboStats {
            tcp_connections: self.tcp_connections.load(Ordering::Relaxed),
            udp_associations: self.udp_associations.load(Ordering::Relaxed),
            udp_frag_dropped: self.udp_frag_dropped.load(Ordering::Relaxed),
            udp_malformed_dropped: self.udp_malformed_dropped.load(Ordering::Relaxed),
            dropped_over_limit: self.dropped_over_limit.load(Ordering::Relaxed),
            active_sessions: self.active_sessions.load(Ordering::Relaxed),
        }
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// Снимок состава под `policy`-локом + резолв живых портов ВНЕ лока.
    /// Резолвер может брать собственные локи или делать блокирующие TCP-пробы
    /// (как в демоне): звать его под `policy` нельзя — любые реентерные вызовы
    /// (например, статус/список участников) самодедлокируются на нереентерабельном
    /// мьютексе, а медленный резолв стопорит все combo-сессии.
    fn resolve_member_ports(&self) -> (Vec<String>, HashMap<String, Option<u16>>) {
        let roster = lock_or_recover(&self.policy).members().to_vec();
        let mut ports = HashMap::with_capacity(roster.len());
        for id in &roster {
            ports.insert(id.clone(), self.resolver.live_port(id));
        }
        (roster, ports)
    }

    fn select(&self) -> Selection {
        let hint = self.health_hint.as_ref().map(|h| h.as_ref());
        for attempt in 0..3 {
            let (roster, ports) = self.resolve_member_ports();
            let policy = lock_or_recover(&self.policy);
            // Состав могли поменять, пока резолвили порты: переснимаем (кроме
            // последней попытки — там берём что есть, неизвестные = недоступны).
            if attempt == 2 || policy.members() == roster.as_slice() {
                return policy.select(
                    self.now_ms(),
                    |id| ports.get(id).copied().flatten(),
                    hint,
                );
            }
        }
        unreachable!("select loop always returns on last attempt")
    }

    pub fn unavailable_details(&self) -> Vec<String> {
        for attempt in 0..3 {
            let (roster, ports) = self.resolve_member_ports();
            let policy = lock_or_recover(&self.policy);
            if attempt == 2 || policy.members() == roster.as_slice() {
                return policy.unavailable_details(self.now_ms(), |id| {
                    ports.get(id).copied().flatten()
                });
            }
        }
        unreachable!("unavailable_details loop always returns on last attempt")
    }

    fn exhausted_reply(&self, last_target_reject_rep: Option<u8>) -> u8 {
        lock_or_recover(&self.policy).exhausted_reply(last_target_reject_rep)
    }

    fn note_success(&self, member_id: &str, host: &str) {
        {
            let mut policy = lock_or_recover(&self.policy);
            policy.record(
                member_id,
                host,
                AttemptOutcome::Success,
                self.now_ms(),
            );
        }
        *lock_or_recover(&self.last_active) = Some(member_id.to_string());
    }

    /// Классифицирует ошибку попытки, пишет её в политику и решает,
    /// продолжать ли failover. `None` = продолжать без запоминания REP цели.
    fn note_connect_error(
        &self,
        member_id: &str,
        host: &str,
        error: SocksConnectError,
    ) -> PolicyFailure {
        if error == SocksConnectError::Cancelled || self.stopping.load(Ordering::SeqCst) {
            return PolicyFailure::Cancelled;
        }
        log::debug!("[combo] участник {member_id} → {host}: {error}");
        match error {
            SocksConnectError::Cancelled => PolicyFailure::Cancelled,
            SocksConnectError::LoopbackConnect(_)
            | SocksConnectError::Handshake(_)
            | SocksConnectError::Timeout
            | SocksConnectError::Protocol(_) => {
                let mut policy = lock_or_recover(&self.policy);
                policy.record(
                    member_id,
                    host,
                    AttemptOutcome::MemberDown,
                    self.now_ms(),
                );
                PolicyFailure::Continue { target_reject_rep: None }
            }
            SocksConnectError::Reply(rep) => {
                let disposition = classify_reply(rep);
                let mut policy = lock_or_recover(&self.policy);
                match disposition {
                    ReplyDisposition::Success => {}
                    ReplyDisposition::TunnelFailure => policy.record(
                        member_id,
                        host,
                        AttemptOutcome::TunnelFailure,
                        self.now_ms(),
                    ),
                    ReplyDisposition::HostUnreachable | ReplyDisposition::TargetReject => {
                        policy.record(
                            member_id,
                            host,
                            AttemptOutcome::TargetReject { rep, host },
                            self.now_ms(),
                        )
                    }
                }
                let target_reject_rep = matches!(
                    disposition,
                    ReplyDisposition::HostUnreachable | ReplyDisposition::TargetReject
                )
                .then_some(rep);
                PolicyFailure::Continue { target_reject_rep }
            }
        }
    }

    fn handle_session(self: Arc<Self>, mut client: TcpStream, peer: SocketAddr) {
        // Принятый от nonblocking-listener сокет на Windows наследует FIONBIO.
        if let Err(e) = client.set_nonblocking(false) {
            log::debug!("[combo] set_nonblocking(false) {peer}: {e}");
            return;
        }
        client.set_nodelay(true).ok();
        client.set_read_timeout(Some(IO_POLL)).ok();
        client.set_write_timeout(Some(Duration::from_secs(2))).ok();

        let deadline = Instant::now() + CLIENT_HANDSHAKE_TIMEOUT;
        let stop = Arc::clone(&self.stopping);
        match self.client_greeting(&mut client, &stop, deadline) {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => {
                log::debug!("[combo] greeting {peer}: {e}");
                return;
            }
        }
        let (command, target) = match read_client_request(&mut client, &stop, deadline) {
            Ok(Some(request)) => request,
            Ok(None) => return,
            Err(e) => {
                log::debug!("[combo] request {peer}: {e}");
                let _ = wire::ReplyCodec::write(&mut client, wire::REP_GENERAL_FAILURE, ZERO);
                return;
            }
        };
        match command {
            wire::CONNECT => self.handle_connect(client, target, peer),
            wire::UDP_ASSOCIATE => self.handle_udp(client, target, peer),
            _ => {
                let _ = wire::ReplyCodec::write(
                    &mut client,
                    wire::REP_COMMAND_NOT_SUPPORTED,
                    ZERO,
                );
            }
        }
    }

    fn client_greeting(
        &self,
        client: &mut TcpStream,
        stop: &AtomicBool,
        deadline: Instant,
    ) -> Result<bool, String> {
        let mut head = [0u8; 2];
        if !read_exact_polling(client, &mut head, stop, deadline)
            .map_err(|e| format!("greeting read: {e}"))?
        {
            return Ok(false);
        }
        if head[0] != 5 || head[1] == 0 {
            return Ok(false);
        }
        let mut methods = vec![0u8; head[1] as usize];
        if !read_exact_polling(client, &mut methods, stop, deadline)
            .map_err(|e| format!("methods read: {e}"))?
        {
            return Ok(false);
        }
        let accepted = methods.contains(&wire::NO_AUTH);
        client
            .write_all(&[5, if accepted { wire::NO_AUTH } else { wire::NO_ACCEPTABLE_METHOD }])
            .map_err(|e| format!("method reply: {e}"))?;
        Ok(accepted)
    }

    fn handle_connect(self: &Arc<Self>, mut client: TcpStream, target: Target, peer: SocketAddr) {
        self.tcp_connections.fetch_add(1, Ordering::Relaxed);
        let host = target.host_key();
        let selection = self.select();
        if selection.attempts.is_empty() {
            log::debug!(
                "[combo] CONNECT {host} {peer}: нет доступных участников: {:?}",
                self.unavailable_details()
            );
            let rep = self.exhausted_reply(None);
            let _ = wire::ReplyCodec::write(&mut client, rep, ZERO);
            return;
        }
        let deadline = Instant::now() + CONNECT_BUDGET;
        let mut last_target_reject_rep = None;

        for candidate in selection.attempts {
            if self.stopping.load(Ordering::SeqCst) {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let Some(timeouts) = split_timeouts(remaining) else {
                break;
            };
            match app_socks::connect_target_cancellable(
                &target,
                candidate.port,
                timeouts,
                &self.stopping,
            ) {
                Ok(upstream) => {
                    self.note_success(&candidate.member_id, &host);
                    let local = client.local_addr().unwrap_or(ZERO);
                    if let Err(e) = wire::ReplyCodec::write(&mut client, wire::REP_OK, local) {
                        log::debug!("[combo] CONNECT reply {peer}: {e}");
                        return;
                    }
                    let stopping = Arc::clone(&self.stopping);
                    let stats = app_socks::pump_with_cancel(
                        SharedTcp::new(client),
                        SharedTcp::new(upstream),
                        move || stopping.load(Ordering::SeqCst),
                    );
                    if stats.has_error() {
                        log::debug!(
                            "[combo] CONNECT {host} через {}: {}",
                            candidate.member_id,
                            stats.reason()
                        );
                    }
                    return;
                }
                Err(error) => match self.note_connect_error(&candidate.member_id, &host, error) {
                    PolicyFailure::Cancelled => return,
                    PolicyFailure::Continue { target_reject_rep } => {
                        if target_reject_rep.is_some() {
                            last_target_reject_rep = target_reject_rep;
                        }
                    }
                },
            }
        }
        if self.stopping.load(Ordering::SeqCst) {
            return;
        }
        let rep = self.exhausted_reply(last_target_reject_rep);
        log::debug!(
            "[combo] CONNECT {host} {peer}: все попытки исчерпаны (REP={rep}): {:?}",
            self.unavailable_details()
        );
        let _ = wire::ReplyCodec::write(&mut client, rep, ZERO);
    }

    fn handle_udp(self: &Arc<Self>, mut client: TcpStream, requested: Target, peer: SocketAddr) {
        self.udp_associations.fetch_add(1, Ordering::Relaxed);
        let (expected, expected_port) = match parse_udp_expected(&requested) {
            Ok(v) => v,
            Err(rep) => {
                let _ = wire::ReplyCodec::write(&mut client, rep, ZERO);
                return;
            }
        };
        let relay_socket = match UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
            Ok(socket) => Arc::new(socket),
            Err(e) => {
                log::debug!("[combo] UDP relay bind: {e}");
                let _ = wire::ReplyCodec::write(&mut client, wire::REP_GENERAL_FAILURE, ZERO);
                return;
            }
        };
        relay_socket.set_read_timeout(Some(IO_POLL)).ok();
        let relay_addr = match relay_socket.local_addr() {
            Ok(addr) => addr,
            Err(e) => {
                log::debug!("[combo] UDP relay local_addr: {e}");
                let _ = wire::ReplyCodec::write(&mut client, wire::REP_GENERAL_FAILURE, ZERO);
                return;
            }
        };

        let selection = self.select();
        if selection.attempts.is_empty() {
            log::debug!(
                "[combo] UDP ASSOCIATE {peer}: нет доступных участников: {:?}",
                self.unavailable_details()
            );
            let rep = self.exhausted_reply(None);
            let _ = wire::ReplyCodec::write(&mut client, rep, ZERO);
            return;
        }
        let deadline = Instant::now() + CONNECT_BUDGET;
        let mut last_target_reject_rep = None;
        let mut opened: Option<(String, UdpAssociate)> = None;
        for candidate in selection.attempts {
            if self.stopping.load(Ordering::SeqCst) {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let Some(timeouts) = split_timeouts(remaining) else {
                break;
            };
            match UdpAssociate::open_bound_cancellable(
                candidate.port,
                timeouts,
                &self.stopping,
            ) {
                Ok(assoc) => {
                    self.note_success(&candidate.member_id, "udp-associate");
                    opened = Some((candidate.member_id, assoc));
                    break;
                }
                Err(error) => {
                    match self.note_connect_error(&candidate.member_id, "udp-associate", error) {
                        PolicyFailure::Cancelled => return,
                        PolicyFailure::Continue { target_reject_rep } => {
                            if target_reject_rep.is_some() {
                                last_target_reject_rep = target_reject_rep;
                            }
                        }
                    }
                }
            }
        }
        let Some((member_id, upstream)) = opened else {
            if self.stopping.load(Ordering::SeqCst) {
                return;
            }
            let rep = self.exhausted_reply(last_target_reject_rep);
            log::debug!("[combo] UDP ASSOCIATE {peer}: все попытки исчерпаны (REP={rep})");
            let _ = wire::ReplyCodec::write(&mut client, rep, ZERO);
            return;
        };
        if let Err(e) = wire::ReplyCodec::write(&mut client, wire::REP_OK, relay_addr) {
            log::debug!("[combo] UDP ASSOCIATE reply {peer}: {e}");
            return;
        }
        log::debug!("[combo] UDP ASSOCIATE {peer} закреплён за {member_id}");
        upstream.socket.set_read_timeout(Some(IO_POLL)).ok();
        client.set_read_timeout(Some(IO_POLL)).ok();

        let assoc_stop = Arc::new(AtomicBool::new(false));
        let client_peer = Arc::new(Mutex::new(None));
        let stopping = Arc::clone(&self.stopping);
        let stopped = Arc::clone(&assoc_stop);

        // client UDP → upstream SOCKS5 UDP (Target без локального DNS).
        let from_client = {
            let relay = Arc::clone(&relay_socket);
            let upstream = upstream.clone();
            let stats_frag = Arc::clone(self);
            let stopped = Arc::clone(&stopped);
            let stopping = Arc::clone(&stopping);
            let client_peer = Arc::clone(&client_peer);
            thread::Builder::new()
                .name("combo-udp-c2u".into())
                .spawn(move || {
                    let mut buf = vec![0u8; 65_535];
                    while !stopping.load(Ordering::SeqCst) && !stopped.load(Ordering::SeqCst) {
                        match relay.recv_from(&mut buf) {
                            Ok((n, sender)) => {
                                let allowed = {
                                    let mut learned = lock_or_recover(&client_peer);
                                    allowed_client(
                                        &mut learned,
                                        expected,
                                        expected_port,
                                        sender,
                                    )
                                };
                                if !allowed {
                                    log::debug!("[combo] UDP чужой клиент {sender} отброшен");
                                    continue;
                                }
                                match wire::parse_udp_request(&buf[..n]) {
                                    Ok((target, payload)) => {
                                        if let Err(e) =
                                            upstream.send_payload_target(payload, &target)
                                        {
                                            log::debug!("[combo] UDP send upstream: {e}");
                                            if is_fatal_upstream_send_error(&e) {
                                                log::debug!(
                                                    "[combo] UDP: upstream RST/REFUSED — завершаем ассоциацию"
                                                );
                                                stopped.store(true, Ordering::SeqCst);
                                                break;
                                            }
                                        }
                                    }
                                    Err(ParseError::Fragment) => {
                                        stats_frag
                                            .udp_frag_dropped
                                            .fetch_add(1, Ordering::Relaxed);
                                        log::debug!(
                                            "[combo] UDP FRAG!=0 отброшен (всего={})",
                                            stats_frag.udp_frag_dropped.load(Ordering::Relaxed)
                                        );
                                    }
                                    Err(e) => {
                                        stats_frag
                                            .udp_malformed_dropped
                                            .fetch_add(1, Ordering::Relaxed);
                                        log::debug!("[combo] UDP malformed отброшен: {e:?}");
                                    }
                                }
                            }
                            Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::Interrupted => {
                            }
                            Err(_) if stopping.load(Ordering::SeqCst)
                                || stopped.load(Ordering::SeqCst) =>
                            {
                                break;
                            }
                            Err(e) => {
                                log::debug!("[combo] UDP client recv: {e}");
                                break;
                            }
                        }
                    }
                })
                .ok()
        };

        // upstream SOCKS5 UDP → client UDP (ATYP=0x03 сохраняется).
        let to_client = {
            let relay = Arc::clone(&relay_socket);
            let upstream = upstream.clone();
            let stopped = Arc::clone(&stopped);
            let stopping = Arc::clone(&stopping);
            let client_peer = Arc::clone(&client_peer);
            thread::Builder::new()
                .name("combo-udp-u2c".into())
                .spawn(move || {
                    let mut buf = vec![0u8; 65_535];
                    while !stopping.load(Ordering::SeqCst) && !stopped.load(Ordering::SeqCst) {
                        match upstream.recv_payload_target(&mut buf) {
                            Ok(Some((payload, target))) => {
                                let Some(dest) = *lock_or_recover(&client_peer) else {
                                    log::debug!("[combo] UDP ответ без клиента — отброшен");
                                    continue;
                                };
                                match wire::encode_udp_reply_target(&target, &payload) {
                                    Ok(datagram) => {
                                        if let Err(e) = relay.send_to(&datagram, dest) {
                                            log::debug!("[combo] UDP send client {dest}: {e}");
                                        }
                                    }
                                    Err(e) => {
                                        log::debug!("[combo] UDP reply encode: {e:?}");
                                    }
                                }
                            }
                            Ok(None) => {}
                            Err(e)
                                if is_timeout(&e)
                                    || e.kind() == io::ErrorKind::Interrupted =>
                            {}
                            Err(_) if stopping.load(Ordering::SeqCst)
                                || stopped.load(Ordering::SeqCst) =>
                            {
                                break;
                            }
                            Err(e) => {
                                log::debug!("[combo] UDP upstream recv: {e}");
                                break;
                            }
                        }
                    }
                })
                .ok()
        };

        // EOF/ошибка control-сокета upstream завершает ассоциацию.
        let upstream_control = upstream.control_arc();
        let control_stop = Arc::clone(&stopped);
        let control_stopping = Arc::clone(&stopping);
        let upstream_watch = {
            let control = Arc::clone(&upstream_control);
            thread::Builder::new()
                .name("combo-udp-control".into())
                .spawn(move || {
                    let mut buf = [0u8; 64];
                    let mut reader: &TcpStream = control.as_ref();
                    while !control_stopping.load(Ordering::SeqCst)
                        && !control_stop.load(Ordering::SeqCst)
                    {
                        match reader.read(&mut buf) {
                            Ok(0) => {
                                control_stop.store(true, Ordering::SeqCst);
                                break;
                            }
                            Ok(_) => {}
                            Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::Interrupted => {
                            }
                            Err(_) => {
                                control_stop.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                })
                .ok()
        };

        // Клиентский control-сокет: держим ассоциацию до EOF/остановки.
        let mut buf = [0u8; 128];
        loop {
            if self.stopping.load(Ordering::SeqCst) || assoc_stop.load(Ordering::SeqCst) {
                break;
            }
            match client.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        assoc_stop.store(true, Ordering::SeqCst);
        let _ = upstream_control.shutdown(Shutdown::Both);
        if let Some(job) = from_client {
            let _ = job.join();
        }
        if let Some(job) = to_client {
            let _ = job.join();
        }
        if let Some(job) = upstream_watch {
            let _ = job.join();
        }
    }
}

impl Drop for ComboServer {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
    }
}

enum PolicyFailure {
    Cancelled,
    Continue { target_reject_rep: Option<u8> },
}

struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn accept_loop(
    listener: TcpListener,
    server: Weak<ComboServer>,
    stopping: Arc<AtomicBool>,
    active_sessions: Arc<AtomicUsize>,
) {
    while !stopping.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer)) => {
                if !peer.ip().is_loopback() || !peer.ip().is_ipv4() {
                    log::debug!("[combo] отклонён не-loopback клиент {peer}");
                    continue;
                }
                let Some(server) = server.upgrade() else {
                    break;
                };
                let admitted = active_sessions
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                        (n < SESSION_LIMIT).then_some(n + 1)
                    })
                    .is_ok();
                if !admitted {
                    server.dropped_over_limit.fetch_add(1, Ordering::Relaxed);
                    log::warn!("[combo] SESSION_LIMIT={SESSION_LIMIT}: соединение {peer} отклонено");
                    continue;
                }
                let guard_active = Arc::clone(&active_sessions);
                let session_server = Arc::clone(&server);
                match thread::Builder::new()
                    .name("combo-socks-session".into())
                    .spawn(move || {
                        let _guard = ActiveGuard(guard_active);
                        session_server.handle_session(stream, peer);
                    }) {
                    Ok(_) => {}
                    Err(e) => {
                        active_sessions.fetch_sub(1, Ordering::SeqCst);
                        log::error!("[combo] session thread для {peer}: {e}");
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                log::error!("[combo] accept: {e}");
                if let Some(server) = server.upgrade() {
                    *lock_or_recover(&server.fatal_error) = Some(format!("accept: {e}"));
                    server.accepting.store(false, Ordering::SeqCst);
                }
                break;
            }
        }
    }
    if let Some(server) = server.upgrade() {
        server.accepting.store(false, Ordering::SeqCst);
    }
}

/// Делит оставшийся общий бюджет на TCP-connect и handshake так, чтобы
/// суммарно не превысить deadline даже на последнем участнике.
fn split_timeouts(remaining: Duration) -> Option<ConnectTimeouts> {
    if remaining <= Duration::from_millis(20) {
        return None;
    }
    let tcp = COMBO_TCP_CONNECT.min(remaining / 3);
    if tcp.is_zero() {
        return None;
    }
    let handshake = COMBO_HANDSHAKE.min(remaining.saturating_sub(tcp));
    if handshake.is_zero() {
        return None;
    }
    Some(ConnectTimeouts::new(tcp, handshake.max(Duration::from_millis(1))))
}

fn read_exact_polling(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<bool, io::Error> {
    while !buf.is_empty() {
        if stop.load(Ordering::SeqCst) {
            return Ok(false);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        match stream.read(buf) {
            Ok(0) => return Ok(false),
            Ok(n) => {
                let (_, rest) = std::mem::take(&mut buf).split_at_mut(n);
                buf = rest;
            }
            Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn read_client_request(
    stream: &mut TcpStream,
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<Option<(u8, Target)>, String> {
    let mut version = [0u8; 1];
    if !read_exact_polling(stream, &mut version, stop, deadline)
        .map_err(|e| format!("version read: {e}"))?
    {
        return Ok(None);
    }
    if version[0] != 5 {
        return Err(format!("версия {} != 5", version[0]));
    }
    let mut head = [0u8; 3];
    if !read_exact_polling(stream, &mut head, stop, deadline)
        .map_err(|e| format!("request head: {e}"))?
    {
        return Ok(None);
    }
    if head[1] != 0 {
        return Err("RSV != 0".into());
    }
    let target = match head[2] {
        1 => {
            let mut ip = [0u8; 4];
            let mut port = [0u8; 2];
            if !read_exact_polling(stream, &mut ip, stop, deadline)
                .map_err(|e| format!("ipv4: {e}"))?
                || !read_exact_polling(stream, &mut port, stop, deadline)
                    .map_err(|e| format!("port: {e}"))?
            {
                return Ok(None);
            }
            Target::Address(SocketAddrV4::new(Ipv4Addr::from(ip), u16::from_be_bytes(port)).into())
        }
        3 => {
            let mut len = [0u8; 1];
            if !read_exact_polling(stream, &mut len, stop, deadline)
                .map_err(|e| format!("domain len: {e}"))?
            {
                return Ok(None);
            }
            let len = len[0] as usize;
            if len == 0 || len > 253 {
                return Err(format!("domain len={len}"));
            }
            let mut host = vec![0u8; len];
            let mut port = [0u8; 2];
            if !read_exact_polling(stream, &mut host, stop, deadline)
                .map_err(|e| format!("domain: {e}"))?
                || !read_exact_polling(stream, &mut port, stop, deadline)
                    .map_err(|e| format!("port: {e}"))?
            {
                return Ok(None);
            }
            let host = String::from_utf8(host).map_err(|_| "domain не UTF-8".to_string())?;
            Target::Domain(host, u16::from_be_bytes(port))
        }
        4 => {
            let mut ip = [0u8; 16];
            let mut port = [0u8; 2];
            if !read_exact_polling(stream, &mut ip, stop, deadline)
                .map_err(|e| format!("ipv6: {e}"))?
                || !read_exact_polling(stream, &mut port, stop, deadline)
                    .map_err(|e| format!("port: {e}"))?
            {
                return Ok(None);
            }
            Target::Address(SocketAddr::from((Ipv6Addr::from(ip), u16::from_be_bytes(port))))
        }
        other => return Err(format!("ATYP={other}")),
    };
    Ok(Some((head[0], target)))
}

fn parse_udp_expected(target: &Target) -> Result<(Option<SocketAddr>, Option<u16>), u8> {
    match target {
        Target::Address(SocketAddr::V4(addr)) => {
            let port = addr.port();
            if port == 0 {
                Ok((None, None))
            } else if addr.ip().is_unspecified() {
                Ok((None, Some(port)))
            } else if addr.ip().is_loopback() {
                Ok((Some(SocketAddr::V4(*addr)), Some(port)))
            } else {
                Err(wire::REP_NOT_ALLOWED)
            }
        }
        Target::Address(SocketAddr::V6(addr)) => {
            if addr.ip().is_unspecified() && addr.port() == 0 {
                Ok((None, None))
            } else {
                Err(wire::REP_ADDRESS_NOT_SUPPORTED)
            }
        }
        Target::Domain(_, _) => Err(wire::REP_ADDRESS_NOT_SUPPORTED),
    }
}

fn allowed_client(
    learned: &mut Option<SocketAddr>,
    expected: Option<SocketAddr>,
    expected_port: Option<u16>,
    sender: SocketAddr,
) -> bool {
    if !sender.is_ipv4() || !sender.ip().is_loopback() {
        return false;
    }
    if let Some(expected) = expected {
        if sender != expected {
            return false;
        }
        *learned = Some(sender);
        return true;
    }
    if expected_port.is_some_and(|port| port != sender.port()) {
        return false;
    }
    match *learned {
        Some(endpoint) => endpoint == sender,
        None => {
            *learned = Some(sender);
            true
        }
    }
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Фатальные ошибки отправки в upstream-сокет UDP-ассоциации: соединение
/// сброшено (WSAECONNRESET, os error 10054) или отвергнуто (WSAECONNREFUSED,
/// os error 10061). `send_payload_target` возвращает String, поэтому
/// классифицируем по стабильному суффиксу `(os error N)` — локализуется только
/// текст до него (как в analyzer_probe/diagnostics_probe).
fn is_fatal_upstream_send_error(err: &str) -> bool {
    err.contains("os error 10054") || err.contains("os error 10061")
}

fn lock_or_recover<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

impl std::fmt::Debug for ComboServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ComboServer")
            .field("bound", &self.bound)
            .field("stopping", &self.stopping.load(Ordering::Relaxed))
            .finish()
    }
}
