//! Явный loopback SOCKS5-сервер. Это не transparent relay и не SOCKS-клиент.
//! Исходящие сокеты принадлежат только bounded пулу dpi_direct.

#[path = "dpi_socks_session.rs"]
mod dpi_socks_session;

use crate::dpi_socks_resolver::DomainResolver;
use dpi_socks_session::{Session, SessionKind};
use std::collections::HashMap;
use std::io;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const SESSION_LIMIT: usize = 256;
pub const SHUTDOWN_WAIT: Duration = Duration::from_secs(2);
const CLIENT_IO_WAIT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionStats {
    pub tcp: usize,
    pub udp: usize,
}

/// Listener создаётся до accept-loop: preflight может проверить bind без запуска
/// непроверенного egress. DpiRuntime подтверждает запуск только после start_accept.
pub struct DpiSocksServer {
    // Единственный OS-дескриптор забирает accept-loop. Даже сохранённый Arc в
    // pending_cleanup не держит порт: listener закрывается вместе с accept-loop.
    listener: Mutex<Option<TcpListener>>,
    bound: SocketAddr,
    resolver: Arc<dyn DomainResolver>,
    stopping: Arc<AtomicBool>,
    accepting: AtomicBool,
    accept_job: Mutex<Option<JoinHandle<()>>>,
    sessions: Mutex<HashMap<u64, Arc<Session>>>,
    next_id: AtomicU64,
    tcp_sessions: AtomicUsize,
    udp_sessions: AtomicUsize,
    fatal_error: Mutex<Option<String>>,
}

impl DpiSocksServer {
    /// Публичный production factory никогда не принимает :0 или non-loopback.
    pub fn bind(port: u16, resolver: Arc<dyn DomainResolver>) -> Result<Arc<Self>, String> {
        Self::bind_at(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port).into(), resolver, false)
    }

    #[cfg(test)]
    pub fn start_test(resolver: Arc<dyn DomainResolver>) -> Result<Arc<Self>, String> {
        let server = Self::bind_at(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(), resolver, true,
        )?;
        server.start_accept()?;
        Ok(server)
    }

    pub(crate) fn bind_at(
        address: SocketAddr,
        resolver: Arc<dyn DomainResolver>,
        test_ephemeral: bool,
    ) -> Result<Arc<Self>, String> {
        if address != SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port()).into() {
            return Err("DPI SOCKS5 слушает только IPv4 127.0.0.1".into());
        }
        if address.port() == 0 && !test_ephemeral {
            return Err("production DPI SOCKS5 не должен слушать :0".into());
        }
        // Control socket завершает UDP association по EOF; read timeout выставляется
        // отдельно при приёме клиента.
        let pool_was_active = crate::dpi_direct::source_port_pool_is_active();
        crate::dpi_direct::ensure_source_port_pool()?;
        let listener = match TcpListener::bind(address) {
            Ok(listener) => listener,
            Err(error) => {
                if !pool_was_active {
                    if let Err(release_error) = crate::dpi_direct::release_source_port_pool() {
                        return Err(format!(
                            "DPI SOCKS5 bind {}: {}; созданный пул не освобождён: {}",
                            address, error, release_error,
                        ));
                    }
                }
                return Err(format!("DPI SOCKS5 bind {}: {}", address, error));
            }
        };
        listener.set_nonblocking(true)
            .map_err(|e| format!("DPI SOCKS5 nonblocking listener: {}", e))?;
        let bound = listener.local_addr()
            .map_err(|e| format!("DPI SOCKS5 actual bind address: {}", e))?;
        Ok(Arc::new(Self {
            listener: Mutex::new(Some(listener)),
            bound,
            resolver,
            stopping: Arc::new(AtomicBool::new(false)),
            accepting: AtomicBool::new(false),
            accept_job: Mutex::new(None),
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            tcp_sessions: AtomicUsize::new(0),
            udp_sessions: AtomicUsize::new(0),
            fatal_error: Mutex::new(None),
        }))
    }

    pub fn start_accept(self: &Arc<Self>) -> Result<(), String> {
        let mut job = lock(&self.accept_job, "accept job")?;
        if job.is_some() || self.stopping.load(Ordering::SeqCst) {
            return Err("DPI SOCKS5 listener уже запущен или останавливается".into());
        }
        let listener = lock(&self.listener, "listener")?
            .take().ok_or_else(|| "DPI SOCKS5 listener уже передан accept-loop".to_string())?;
        // Listener не клонируем: accept-loop владеет единственным SOCKET.
        // Nonblocking уже выставлен bind_at на этом самом дескрипторе.
        let weak = Arc::downgrade(self);
        let stopping = self.stopping.clone();
        let worker = thread::Builder::new().name("dpi-socks-accept".into())
            .spawn(move || accept_loop(listener, weak, stopping))
            .map_err(|e| format!("DPI SOCKS5 accept thread: {}", e))?;
        self.accepting.store(true, Ordering::SeqCst);
        *job = Some(worker);
        Ok(())
    }

    pub fn bound(&self) -> SocketAddr { self.bound }
    pub fn bound_port(&self) -> u16 { self.bound.port() }
    pub fn resolver_label(&self) -> &'static str { self.resolver.label() }

    pub fn is_alive(&self) -> bool {
        !self.stopping.load(Ordering::SeqCst)
            && self.accepting.load(Ordering::SeqCst)
            && lock(&self.accept_job, "accept job").ok()
                .and_then(|job| job.as_ref().map(|thread| !thread.is_finished()))
                .unwrap_or(false)
    }

    pub fn fatal_error(&self) -> Option<String> {
        lock(&self.fatal_error, "fatal error").ok()?.clone().or_else(|| {
            if self.accepting.load(Ordering::SeqCst) && !self.is_alive() {
                Some("DPI SOCKS5 accept-loop завершён; порт больше не считается работающим".into())
            } else { None }
        })
    }

    pub fn registered_session_count(&self) -> usize {
        lock(&self.sessions, "session registry").map(|sessions| sessions.len()).unwrap_or(0)
    }

    pub fn session_stats(&self) -> SessionStats {
        SessionStats {
            tcp: self.tcp_sessions.load(Ordering::SeqCst),
            udp: self.udp_sessions.load(Ordering::SeqCst),
        }
    }

    /// Одна общая граница ожидания для accept-loop и всех registered дочерних потоков.
    /// Незавершённые jobs не бросаются: lease counter запретит преждевременный pool release.
    pub fn stop(&self) -> Result<(), String> {
        self.stopping.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + SHUTDOWN_WAIT;
        let mut errors = Vec::new();
        let mut accept_job = lock(&self.accept_job, "accept job")?.take();
        // Порядок (12-ответ): сначала join accept (bounded), только потом
        // финальный drain sessions. Accept может ещё admit'ить сессию в
        // промежутке — после его exit новых сессий появиться не может.
        // Окно короткое: accept спит ≤20 мс на WouldBlock.
        let accept_deadline = Instant::now() + Duration::from_millis(250);
        while accept_job.as_ref().is_some_and(|j| !j.is_finished()) && Instant::now() < accept_deadline {
            thread::sleep(Duration::from_millis(2));
        }
        if accept_job.as_ref().is_some_and(JoinHandle::is_finished) {
            if accept_job.take().expect("accept checked").join().is_err() {
                errors.push("DPI accept worker завершился panic".into());
            }
        }
        let sessions: Vec<_> = lock(&self.sessions, "session registry")?.values().cloned().collect();
        for session in &sessions { session.request_close(); }
        let mut pending: Vec<(Arc<Session>, Option<JoinHandle<()>>)> = Vec::new();
        loop {
            for session in &sessions {
                pending.extend(session.take_jobs().into_iter().map(|job| (session.clone(), Some(job))));
            }
            pending.retain_mut(|(owner, job)| {
                // Родительский session worker трекается в jobs своей же
                // сессии: ждать его завершение изнутри него самого нельзя
                // (wait_children выкидывает own до track-back). Как в
                // wait_children — пропускаем own-job, не ждём его здесь:
                // родитель завершится сам, когда copy_loop увидит stopping.
                if job.as_ref().is_some_and(|j| j.thread().id() == thread::current().id()) {
                    return false;
                }
                let finished = job.as_ref().is_some_and(JoinHandle::is_finished);
                // job.take() здесь только изымает уже завершённый JoinHandle.
                if finished && job.take().expect("job checked").join().is_err() {
                    errors.push("DPI session worker завершился panic".into());
                }
                let _ = owner;
                !finished
            });
            if accept_job.is_none() && pending.is_empty() { break; }
            if Instant::now() >= deadline {
                errors.push(format!(
                    "за общий 2-секундный срок не завершилось jobs: sessions={}, accept={}",
                    pending.len(), accept_job.is_some()
                ));
                // Незавершённый handle возвращается владельцу, а не detach-ится.
                for (owner, job) in pending {
                    if let Some(job) = job { owner.track(job); }
                }
                *lock(&self.accept_job, "accept job")? = accept_job;
                return Err(errors.join("; "));
            }
            thread::sleep(Duration::from_millis(5));
        }
        if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
    }

    fn remove_session(&self, id: u64, kind: SessionKind) {
        if kind == SessionKind::Unknown {
            if let Ok(mut sessions) = lock(&self.sessions, "session registry") {
                sessions.remove(&id);
            }
            return;
        }
        let counter = match kind {
            SessionKind::Tcp => &self.tcp_sessions,
            SessionKind::Udp => &self.udp_sessions,
            SessionKind::Unknown => return,
        };
        if lock(&self.sessions, "session registry").ok()
            .and_then(|mut sessions| sessions.remove(&id)).is_some()
        {
            let _ = counter.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
        }
    }

    fn admit(self: &Arc<Self>, control: TcpStream) -> Result<(), String> {
        let peer = control.peer_addr()
            .map_err(|e| format!("DPI SOCKS5 client address: {}", e))?;
        if !peer.ip().is_loopback() || !peer.is_ipv4() {
            return Err("DPI SOCKS5 принимает только loopback IPv4 клиентов".into());
        }
        control.set_nonblocking(false)
            .map_err(|e| format!("DPI SOCKS5 control blocking mode: {}", e))?;
        if self.stopping.load(Ordering::SeqCst) { return Ok(()); }
        control.set_read_timeout(Some(CLIENT_IO_WAIT))
            .map_err(|e| format!("DPI SOCKS5 control timeout: {}", e))?;
        let kind = SessionKind::Unknown;
        let session = Arc::new(Session::new(control));
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        {
            let mut sessions = lock(&self.sessions, "session registry")?;
            if self.stopping.load(Ordering::SeqCst) { return Ok(()); }
            if sessions.len() >= SESSION_LIMIT {
                return Err(format!("DPI SOCKS5 session limit {} исчерпан", SESSION_LIMIT));
            }
            sessions.insert(id, session.clone());
        }
        let weak = Arc::downgrade(self);
        let worker_session = session.clone();
        match thread::Builder::new().name(format!("dpi-socks-{}", id)).spawn(move || {
            let _registration = Registration { server: weak, id, kind: std::sync::Mutex::new(kind) };
            if let Some(server) = _registration.server.upgrade() {
                if let Err(error) = dpi_socks_session::run(&worker_session, server.resolver.clone(), &_registration) {
                    if !worker_session.is_stopping() {
                        log::warn!("[DPI SOCKS5] session {}: {}", id, error);
                    }
                }
            }
            worker_session.request_close();
        }) {
            Ok(job) => session.track(job),
            Err(error) => {
                let _ = lock(&self.sessions, "session registry")?.remove(&id);
                return Err(format!("DPI SOCKS5 session thread: {}", error));
            }
        }
        Ok(())
    }
}

impl Drop for DpiSocksServer {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Ok(sessions) = self.sessions.lock() {
            for session in sessions.values() { session.request_close(); }
        }
    }
}

/// Registration меняет kind только после выбора команды, поэтому greeting не
/// ошибочно считается TCP CONNECT или UDP ASSOCIATE.
pub(super) struct Registration {
    server: Weak<DpiSocksServer>,
    id: u64,
    kind: Mutex<SessionKind>,
}

impl Registration {
    fn set_kind(&self, kind: SessionKind) {
        let mut slot = match self.kind.lock() {
            Ok(slot) => slot,
            Err(_) => return,
        };
        if *slot != SessionKind::Unknown || kind == SessionKind::Unknown { return; }
        *slot = kind;
        drop(slot);
        if let Some(server) = self.server.upgrade() {
            let counter = match kind {
                SessionKind::Tcp => &server.tcp_sessions,
                SessionKind::Udp => &server.udp_sessions,
                SessionKind::Unknown => return,
            };
            counter.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let kind = self.kind.lock().map(|kind| *kind).unwrap_or(SessionKind::Unknown);
        if let Some(server) = self.server.upgrade() { server.remove_session(self.id, kind); }
    }
}

fn accept_loop(listener: TcpListener, server: Weak<DpiSocksServer>, stopping: Arc<AtomicBool>) {
    while !stopping.load(Ordering::SeqCst) {
        let Some(owner) = server.upgrade() else { break; };
        match listener.accept() {
            Ok((stream, peer)) => {
                if let Err(error) = owner.admit(stream) {
                    if !peer.ip().is_loopback() { log::warn!("[DPI SOCKS5] отклонён {}", peer); }
                    else { log::warn!("[DPI SOCKS5] session rejected: {}", error); }
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                log::error!("[DPI SOCKS5] accept: {}", error);
                let _ = set_fatal(&owner, format!("accept-loop: {}", error));
                stopping.store(true, Ordering::SeqCst);
                break;
            }
        }
    }
}

fn set_fatal(server: &DpiSocksServer, message: String) -> io::Result<()> {
    lock(&server.fatal_error, "fatal error").map(|mut slot| *slot = Some(message))
        .map_err(|error| io::Error::other(error))
}

fn lock<'a, T>(mutex: &'a Mutex<T>, label: &str) -> Result<std::sync::MutexGuard<'a, T>, String> {
    mutex.lock().map_err(|_| format!("DPI SOCKS5 {} mutex повреждён", label))
}
