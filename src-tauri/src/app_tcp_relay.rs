//! Локальный TCP-релей вкладки «Программы»:
//!   WinDivert NETWORK → dst-rewrite на 127.0.0.1:RELAY_PORT →
//!   → TcpListener → SOCKS5 CONNECT 127.0.0.1:7897 → mihomo.
//!
//! Каждое новое соединение роутится в активный канал; `Direct`-правила и
//! не-совпавшие пакеты реинжектируются capture-циклом без изменений.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex};
use std::sync::mpsc::{self, SyncSender};
use std::time::Duration;

use crate::app_capture::CaptureState;
use crate::app_socks;

/// Последние relay-close строки с ошибкой или `bytes_down=0` для экспорта
/// голосовой диагностики (этап 5 ответа спеца 05). Bounded, без payload/секретов.
static RELAY_CLOSE_RING: LazyLock<Mutex<std::collections::VecDeque<String>>> =
    LazyLock::new(|| Mutex::new(std::collections::VecDeque::new()));

fn remember_relay_close(line: String) {
    if let Ok(mut ring) = RELAY_CLOSE_RING.lock() {
        if ring.len() >= 200 {
            ring.pop_front();
        }
        ring.push_back(line);
    }
}

/// Последние `limit` relay-close с ошибками / `bytes_down=0` (новые в конце).
pub fn recent_relay_close_errors(limit: usize) -> Vec<String> {
    let Ok(ring) = RELAY_CLOSE_RING.lock() else { return Vec::new(); };
    let skip = ring.len().saturating_sub(limit);
    ring.iter().skip(skip).cloned().collect()
}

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
pub fn serve(
    state: Arc<CaptureState>,
    ready: Option<SyncSender<Result<(), String>>>,
) -> Result<(), String> {
    let bind = SocketAddr::from((Ipv4Addr::UNSPECIFIED, state.relay_port));
    let listener = match bind_exclusive_tcp(state.relay_port) {
        Ok(listener) => listener,
        Err(raw) => {
            let (msg, _owner) =
                crate::port_owner::describe_bind_conflict("TCP", state.relay_port, &raw);
            state.tcp_running.store(false, Ordering::Relaxed);
            log::error!("[AppRouting] TCP-релей не запущен: {}", msg);
            if let Some(tx) = ready.as_ref() {
                let _ = tx.try_send(Err(msg.clone()));
            }
            return Err(msg);
        }
    };
    state.tcp_running.store(true, Ordering::Relaxed);

    // UDP-релей стартует отдельным тредом; ready-канал подтверждает, что bind
    // и prepare прошли (а не остались «зелёными» после ошибки 10048).
    let (udp_ready_tx, udp_ready_rx) = mpsc::sync_channel::<Result<(), String>>(1);
    let udp_state = Arc::clone(&state);
    let mut udp_handle: Option<std::thread::JoinHandle<()>> = None;
    match std::thread::Builder::new()
        .name("dpi-app-udp-relay".into())
        .spawn(move || {
            if let Err(e) = crate::app_udp_relay::serve(udp_state, Some(udp_ready_tx)) {
                log::warn!("[AppRouting] UDP-релей остановлен: {}", e);
            }
        }) {
        Ok(handle) => {
            match udp_ready_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    // Причина и ERROR-лог уже записаны в app_udp_relay::serve
                    // (udp_error/udp_owner/udp_running=false); TCP продолжает работать.
                }
                Err(_) => {
                    let msg = "UDP-релей не подтвердил запуск за 2 с".to_string();
                    state.udp_running.store(false, Ordering::Relaxed);
                    if let Ok(mut slot) = state.udp_error.lock() {
                        *slot = Some(msg.clone());
                    }
                    log::error!("[AppRouting] UDP-релей не запущен: {}", msg);
                }
            }
            udp_handle = Some(handle);
        }
        Err(e) => {
            let msg = format!("UDP-релей тред: {}", e);
            state.udp_running.store(false, Ordering::Relaxed);
            if let Ok(mut slot) = state.udp_error.lock() {
                *slot = Some(msg.clone());
            }
            log::error!("[AppRouting] UDP-релей не запущен: {}", msg);
        }
    }
    if let Some(tx) = ready.as_ref() {
        let _ = tx.try_send(Ok(()));
    }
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
                // Один OS-хэндл на соединение: Arc вместо трёх stream.try_clone()
                // (наследуемые хэндлы переживали GUI внутри mihomo/winws2).
                let stream = app_socks::SharedTcp::new(stream);
                let control = stream.arc();
                let entry_control = stream.arc();
                // Cancel создаётся ДО spawn (12-ответ окно spawn↔insert):
                // stop ставит флаг, даже если worker ещё не зашёл в connect.
                let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
                // Предварительная публикация записи БЕЗ job: stop уже видит
                // cancel+local до spawn; настоящий JoinHandle подставляется
                // под тем же id ниже (своего потока worker не join'ит).
                if let Ok(mut jobs) = state.relay_connections.lock() {
                    jobs.insert(id, crate::app_capture::RelayWorker::pending(
                        Arc::clone(&entry_control),
                        Arc::clone(&cancel),
                    ));
                }
                let handle_state = Arc::clone(&state);
                let worker_cancel = Arc::clone(&cancel);
                let job = std::thread::Builder::new()
                    .name("dpi-app-relay".into())
                    .spawn(move || {
                        let guard = crate::app_capture::RelayConnectionGuard::new(
                            handle_state, control,
                        );
                        let Some(worker_state) = guard.state_for_worker() else { return; };
                        handle_connection(stream, peer, worker_state, guard, worker_cancel, id);
                    });
                match job {
                    Ok(job) => {
                        if let Ok(mut jobs) = state.relay_connections.lock() {
                            match jobs.get_mut(&id) {
                                Some(worker) => { worker.job = Some(job); }
                                None => {
                                    // Запись не успели опубликовать? entry_control
                                    // уже перемещён в pending выше; сюда попадаем
                                    // только если pending-insert не выполнился.
                                    let mut worker = crate::app_capture::RelayWorker::new(entry_control, job);
                                    worker.cancel = cancel;
                                    jobs.insert(id, worker);
                                }
                            }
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
    state.tcp_running.store(false, Ordering::Relaxed);
    state.udp_running.store(false, Ordering::Relaxed);
    if let Some(udp) = udp_handle {
        if udp.join().is_err() {
            return Err("UDP-релей завершился с паникой".into());
        }
    }
    Ok(())
}

enum RelayUpstream {
    Socks(app_socks::SharedTcp),
    Dpi(crate::dpi_direct::DpiTcpStream),
}

/// Пассивная обёртка: наблюдает исходящие байты (ClientHello) до отправки в
/// upstream, не добавляя peek/таймаутов и не меняя latency.
struct ObservingUpstream {
    inner: RelayUpstream,
    sniffer: Arc<std::sync::Mutex<crate::tls_meta::ClientHelloSniffer>>,
}

impl Read for ObservingUpstream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> { self.inner.read(buf) }
}

impl Write for ObservingUpstream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Ok(mut sniffer) = self.sniffer.lock() {
            sniffer.observe(buf);
        }
        self.inner.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> { self.inner.flush() }
}

impl crate::app_socks::RelayStream for ObservingUpstream {
    fn clone_shared(&self) -> io::Result<Self> {
        Ok(Self {
            inner: self.inner.clone_shared()?,
            sniffer: Arc::clone(&self.sniffer),
        })
    }
    fn shutdown_write(&self) -> io::Result<()> { self.inner.shutdown_write() }
    fn shutdown_both(&self) -> io::Result<()> { self.inner.shutdown_both() }
    fn set_io_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()> {
        self.inner.set_io_timeouts(read, write)
    }
}

/// Неизменяемый снимок контекста DPI на момент старта соединения (защита от
/// гонки при смене профиля во время жизни потока).
#[derive(Clone, Debug, Default)]
struct RelayMetaSnapshot {
    dpi_sport: Option<u16>,
    profile: Option<String>,
    engine: Option<&'static str>,
}

impl RelayMetaSnapshot {
    fn from_upstream(upstream: &RelayUpstream) -> Self {
        match upstream {
            RelayUpstream::Dpi(s) => {
                let profile = crate::process::owned_winws_profile();
                Self {
                    dpi_sport: Some(s.source_port()),
                    profile: if profile.is_empty() { None } else { Some(profile) },
                    engine: Some(crate::process::owned_winws_engine().as_str()),
                }
            }
            RelayUpstream::Socks(_) => Self::default(),
        }
    }
}

/// Рейт-лимит только на повторяющиеся одинаковые WARN-строки relay-close
/// (error && bytes_down==0): первый уникальный случай пишется всегда.
fn warn_close_is_duplicate(key: &str) -> bool {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::Instant;
    static LAST: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    let map = LAST.get_or_init(|| Mutex::new(HashMap::new()));
    let now = Instant::now();
    if let Ok(mut m) = map.lock() {
        if let Some(prev) = m.get(key) {
            if now.duration_since(*prev) < Duration::from_secs(5) {
                return true;
            }
        }
        if m.len() >= 128 {
            m.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
            if m.len() >= 128 { m.clear(); }
        }
        m.insert(key.to_string(), now);
    }
    false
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
    fn clone_shared(&self) -> io::Result<Self> {
        match self {
            Self::Socks(s) => Ok(Self::Socks(s.clone_shared()?)),
            Self::Dpi(s) => Ok(Self::Dpi(s.try_clone_stream()?)),
        }
    }
    fn shutdown_write(&self) -> io::Result<()> {
        match self {
            Self::Socks(s) => crate::app_socks::RelayStream::shutdown_write(s),
            Self::Dpi(s) => s.shutdown_write(),
        }
    }
    fn shutdown_both(&self) -> io::Result<()> {
        match self {
            Self::Socks(s) => crate::app_socks::RelayStream::shutdown_both(s),
            Self::Dpi(s) => s.shutdown_both(),
        }
    }
    fn set_io_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Socks(s) => crate::app_socks::RelayStream::set_io_timeouts(s, read, write),
            Self::Dpi(s) => crate::app_socks::RelayStream::set_io_timeouts(s, read, write),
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

/// Обработать одно соединение от перехваченного процесса. `cancel` —
/// worker-отмена остановки канала (12-ответ): доступна ещё ДО connect,
/// поэтому stop прерывает и окно connect, а не только pump.
#[allow(clippy::too_many_arguments)]
fn handle_connection(
    local: app_socks::SharedTcp, peer: SocketAddr, state: Arc<CaptureState>,
    guard: crate::app_capture::RelayConnectionGuard,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    worker_id: u64,
) {
    let is_cancelled = || cancel.load(Ordering::Relaxed) || state.stop.load(Ordering::Relaxed);
    if is_cancelled() { guard.close_stream(); return; }
    let local_addr = match local.arc().local_addr() {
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
    if is_cancelled() { guard.close_stream(); return; }
    let upstream = if flow.channel == crate::channels::DPI {
        match crate::dpi_direct::connect_tcp_cancellable(target, &cancel) {
            Ok(s) => RelayUpstream::Dpi(s),
            Err(e) => {
                if is_cancelled() {
                    // Отмена остановкой — не upstream-ошибка (12-ответ).
                    guard.close_stream();
                    return;
                }
                log::warn!("[AppRouting] DPI direct CONNECT {}: {}", target, e);
                state.bump_stat(|s| { s.errors += 1; s.upstream_errors += 1; });
                guard.close_stream();
                return;
            }
        }
    } else {
        let upstream_port = if crate::channels::instance_kind(&flow.channel).as_deref()
            == Some(crate::channels::COMBO)
        {
            match crate::proxy_core::instance_port(&flow.channel) {
                Some(p) => p,
                None => {
                    log::warn!(
                        "[AppRouting] combo-канал «{}» не поднят — CONNECT {} отклонён",
                        flow.channel, target
                    );
                    state.bump_stat(|s| { s.errors += 1; s.upstream_errors += 1; });
                    guard.close_stream();
                    return;
                }
            }
        } else {
            crate::proxy_core::port_for_channel_id(&flow.channel)
        };
        match app_socks::connect_with_port_cancellable(target, upstream_port, &cancel) {
            Ok(s) => RelayUpstream::Socks(app_socks::SharedTcp::new(s)),
            Err(e) => {
                if is_cancelled() {
                    guard.close_stream();
                    return;
                }
                log::warn!("[AppRouting] SOCKS5 CONNECT {}: {}", target, e);
                state.bump_stat(|s| { s.errors += 1; s.upstream_errors += 1; });
                guard.close_stream();
                return;
            }
        }
    };
    let snapshot = RelayMetaSnapshot::from_upstream(&upstream);
    let sniffer = Arc::new(std::sync::Mutex::new(crate::tls_meta::ClientHelloSniffer::new()));
    let upstream = ObservingUpstream { inner: upstream, sniffer: Arc::clone(&sniffer) };
    // Upstream публикуется в worker-слот СРАЗУ после connect (12-ответ):
    // stop теперь может закрыть обе стороны. Если отменили во время
    // connect — register вернёт false: pump не стартуем, upstream дропаем.
    let shutdown_target = match crate::app_socks::RelayStream::clone_shared(&upstream) {
        Ok(clone) => {
            let callback: Arc<dyn Fn() + Send + Sync> =
                Arc::new(move || { let _ = crate::app_socks::RelayStream::shutdown_both(&clone); });
            callback
        }
        Err(e) => {
            log::warn!("[AppRouting] relay upstream clone для stop-registry: {}", e);
            guard.close_stream();
            return;
        }
    };
    let registered = state.register_relay_upstream(worker_id, shutdown_target);
    if !registered || is_cancelled() {
        state.clear_relay_upstream(worker_id);
        drop(upstream);
        guard.close_stream();
        return;
    }
    state.bump_stat(|s| s.redirected += 1);
    let started = std::time::Instant::now();
    let pump_cancel = Arc::clone(&cancel);
    let pump_state = Arc::clone(&state);
    let stats = app_socks::pump_with_cancel(local, upstream, move || {
        pump_cancel.load(Ordering::Relaxed) || pump_state.stop.load(Ordering::Relaxed)
    });
    state.clear_relay_upstream(worker_id);
    // Bounded close-лог (11-ответ §2 п.1): первые 16 завершений сессии на канал
    // + каждое ошибочное (read/write error), без бесконечного шума. По нему видно,
    // что поток ЖИВ (bytes в обе стороны), а не умер на первом ожидании ответа.
    // 13-ответ §5.3: channel/exe называют владельца потока, а reason несёт
    // конкретный io::ErrorKind (ConnectionReset vs TimedOut) — иначе по WARN
    // не понять, чей звонок оборвался и почему.
    let error = stats.has_error();
    let seq = state.relay_closed_counter().saturating_add(1);
    let meta = sniffer.lock().ok().and_then(|g| g.take_meta().cloned());
    let phase = if stats.bytes_down > 0 { "established" } else { "handshake" };
    let sni = meta.as_ref().and_then(|m| m.sni.as_deref()).unwrap_or("-");
    let ch_len = meta.as_ref().map(|m| m.record_len).unwrap_or(0);
    let dpi_sport = snapshot.dpi_sport.map(|p| p.to_string()).unwrap_or_else(|| "-".to_string());
    let profile = snapshot.profile.as_deref().unwrap_or("-");
    let engine = snapshot.engine.unwrap_or("-");
    let no_down_error = error && stats.bytes_down == 0;
    let reason = stats.reason();
    let dup_key = format!(
        "{}|{}|{}|{}|{}|{}", target, reason, sni, profile, phase, ch_len
    );
    let suppress_dup = no_down_error && warn_close_is_duplicate(&dup_key);
    let close_line = format!(
        "[AppRouting] relay-close #{} channel={} exe={} target={} bytes_up={} bytes_down={} elapsed_ms={} reason={} phase={} sni={} ch_len={} dpi_sport={} profile=\"{}\" engine={}",
        seq, flow.channel, flow.exe, target, stats.bytes_up, stats.bytes_down,
        started.elapsed().as_millis(), reason, phase, sni, ch_len, dpi_sport,
        profile, engine);
    if !suppress_dup && (seq <= 16 || error) {
        if error {
            log::warn!("{}", close_line);
        } else {
            log::info!("{}", close_line);
        }
    }
    if !suppress_dup && (error || stats.bytes_down == 0) {
        remember_relay_close(close_line);
    }
    guard.close_stream();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_bind_conflict_returns_honest_error_and_ready_failure() {
        let occupied = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("occupied TCP");
        let port = occupied.local_addr().expect("addr").port();
        let state = Arc::new(CaptureState::new_with_port(port));
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let err = serve(Arc::clone(&state), Some(tx)).expect_err("порт занят — честная ошибка");
        assert!(err.contains("10048"), "ошибка должна нести исходный код: {}", err);
        assert!(!state.tcp_running.load(Ordering::Relaxed));
        let ready = rx.recv_timeout(Duration::from_secs(1)).expect("ready получен");
        assert_eq!(ready.expect_err("ready должен быть Err"), err);
        drop(occupied);
    }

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
        // Слушатель релея неблокирующий (как в serve): на Windows connect может
        // вернуться раньше, чем соединение попадёт в очередь accept — ждём его
        // коротким ретраем вместо хрупкого однократного вызова.
        let mut accepted = None;
        for _ in 0..200 {
            match relay.accept() {
                Ok(pair) => { accepted = Some(pair); break; }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("relay accept: {}", e),
            }
        }
        let (stream, _peer) = accepted.expect("relay accept: соединение не пришло за 2с");
        stream.set_nonblocking(false).expect("accepted socket blocking");

        let pump_job = std::thread::spawn(move || {
            let upstream = TcpStream::connect(server_addr).expect("upstream connect");
            app_socks::pump(
                app_socks::SharedTcp::new(stream),
                app_socks::SharedTcp::new(upstream),
            )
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

    /// Регресс 14.12: при остановке канала pump закрывает молчащий upstream
    /// ПОЛНОСТЬЮ, а не только FIN. Иначе второй поток блокируется на чтении,
    /// последний клон DPI-сокета удерживает TcpPortLease и release пула падает.
    #[test]
    fn stop_cancels_silent_upstream_and_releases_dpi_lease() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("silent server");
        let server_addr = listener.local_addr().expect("silent addr");
        let server_job = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("silent accept");
            let mut buf = [0u8; 64];
            let _ = conn.read(&mut buf); // Получить данные и молчать.
            let _ = conn.read(&mut buf); // Ждать, пока stop закроет peer-сокет.
        });

        crate::dpi_direct::ensure_source_port_pool().expect("test DPI pool");
        assert_eq!(crate::dpi_direct::active_leases().0, 0);
        let upstream = crate::dpi_direct::connect_tcp(server_addr).expect("DPI upstream connect");
        assert_eq!(crate::dpi_direct::active_leases().0, 1);

        let state = Arc::new(CaptureState::new_with_port(58001));
        let (local_control, local) = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|listener| {
                let addr = listener.local_addr()?;
                let client = TcpStream::connect(addr)?;
                let (accepted, _) = listener.accept()?;
                Ok((client, accepted))
            })
            .expect("local relay socketpair");
        let id = state.allocate_relay_id();
        let worker_state = Arc::clone(&state);
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let pump_cancel = Arc::clone(&cancel);
        let job = std::thread::spawn(move || {
            let stopped = Arc::clone(&worker_state);
            let _ = app_socks::pump_with_cancel(
                app_socks::SharedTcp::new(local),
                upstream,
                move || {
                    pump_cancel.load(Ordering::Relaxed) || stopped.stop.load(Ordering::Relaxed)
                },
            );
        });
        let mut worker = crate::app_capture::RelayWorker::new(Arc::new(local_control), job);
        worker.cancel = cancel;
        state.relay_connections.lock().expect("relay registry").insert(id, worker);

        state.stop.store(true, Ordering::Relaxed);
        state.stop_relay_connections().expect("stop drain обязан завершиться за bounded окно");

        assert_eq!(crate::dpi_direct::active_leases().0, 0, "stop обязан отпустить DPI lease");
        assert!(state.relay_connections.lock().expect("relay registry").is_empty());
        crate::dpi_direct::release_source_port_pool().expect("pool освобождён после stop worker");
        server_job.join().expect("silent server thread");
    }

    /// Production-регресс spec12 (шаг 5): ПОЛНАЯ цепочка serve → handle_connection
    /// против действительно немого сервера — accepted socket держится открытым
    /// до cleanup теста (не закрывается при EOF). Регрессия 14.12: stop ждал
    /// relay-close 18 с и оставлял lease 1/0. Здесь: stop через публичный
    /// stop_channel обязан завершиться <500 мс, lease (0,0), пул освобождён.
    #[test]
    fn production_serve_stop_releases_silent_dpi_upstream_fast() {
        // Порт релея из ephemeral-диапазона: serve биндит state.relay_port как
        // есть, production 58001 в тестах не трогаем (чужой GUI может жить).
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("probe bind");
        let relay_port = probe.local_addr().expect("probe addr").port();
        drop(probe);

        // Немой сервер: принял, прочитал запрос — и молчит, сокет НЕ закрывает.
        let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("silent server");
        let silent_addr = silent.local_addr().expect("silent addr");
        let silent_job = std::thread::spawn(move || {
            let (mut conn, _) = silent.accept().expect("silent accept");
            conn.set_read_timeout(Some(Duration::from_secs(30))).expect("silent timeout");
            let mut buf = [0u8; 64];
            let _ = conn.read(&mut buf);
            let _ = conn.read(&mut buf); // EOF/ошибка только при stop-shutdown.
        });

        crate::dpi_direct::ensure_source_port_pool().expect("test DPI pool");
        assert_eq!(crate::dpi_direct::active_leases(), (0, 0), "пул обязан быть чист до теста");

        let state = Arc::new(CaptureState::new_with_port(relay_port));
        state.running.store(true, Ordering::Relaxed);
        // Flow: клиент (127.0.0.1:client_port) → silent_addr, канал DPI.
        // Peer/local в handle_connection приходят из реального accept ниже.
        let serve_state = Arc::clone(&state);
        let serve_job = std::thread::Builder::new()
            .name("test-relay-serve".into())
            .spawn(move || serve(serve_state, None))
            .expect("serve thread");
        // Регистрация в CAPTURES — иначе stop_channel не найдёт state.
        crate::app_capture::CAPTURES.lock().expect("CAPTURES")
            .insert(crate::channels::DPI.to_string(), Arc::clone(&state));

        // Клиент: ephemeral порт известен из local_addr после connect.
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, relay_port))
            .expect("client connect to relay");
        client.set_read_timeout(Some(Duration::from_secs(10))).expect("client timeout");
        let client_port = client.local_addr().expect("client addr").port();
        state.remember_flow_ch(
            (6, [127, 0, 0, 1], client_port, [127, 0, 0, 1], silent_addr.port()),
            client_port,
            (IpAddr::V4(Ipv4Addr::LOCALHOST), silent_addr.port()),
            crate::channels::DPI.into(),
        );
        client.write_all(b"hello-silent").expect("client write");

        // Ждём, пока worker реально поднимет DPI upstream (lease == 1).
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while crate::dpi_direct::active_leases() != (1, 0) {
            assert!(std::time::Instant::now() < deadline, "worker не поднял DPI upstream за 5 с");
            std::thread::sleep(Duration::from_millis(10));
        }

        let started = std::time::Instant::now();
        crate::app_capture::stop_channel(crate::channels::DPI)
            .expect("production stop обязан завершиться чисто");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "stop обязан завершиться <500 мс при немом upstream, прошло {:?}",
            elapsed,
        );
        assert_eq!(crate::dpi_direct::active_leases(), (0, 0), "lease обязан отпуститься stop'ом");
        assert_eq!(state.pending_relay_workers(), 0, "pending workers обязаны быть 0 после stop");
        crate::dpi_direct::release_source_port_pool().expect("pool освобождён после production stop");

        drop(client);
        let _ = serve_job.join();
        silent_job.join().expect("silent server thread");
    }

}
