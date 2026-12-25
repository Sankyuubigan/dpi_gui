//! Минимальный SOCKS5-клиент для локального релея вкладки «Программы».
//! Завершает TARGET-соединение на `127.0.0.1:7897` (mihomo mixed).
//! v1: только CONNECT (TCP); UDP ASSOCIATE — отдельная итерация.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::dpi_socks_framing::{append_target, encode_udp_reply_target, parse_udp_request, Target};

const SOCKS5_PORT: u16 = 7897;

/// Бюджеты connect-фазы combo-канала (согласованы с `CONNECT_TIMEOUT=10с`
/// gateway): TCP до локального участника 500–800 мс, handshake SOCKS5
/// 2.5–3 с на участника.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectTimeouts {
    pub tcp_connect: Duration,
    pub handshake: Duration,
}

impl ConnectTimeouts {
    pub const fn new(tcp_connect: Duration, handshake: Duration) -> Self {
        Self { tcp_connect, handshake }
    }

    /// Дефолт combo: 600 мс на TCP-connect + 2.5 с на SOCKS5 handshake.
    pub const fn combo() -> Self {
        Self {
            tcp_connect: Duration::from_millis(600),
            handshake: Duration::from_millis(2_500),
        }
    }
}

impl Default for ConnectTimeouts {
    fn default() -> Self {
        Self::combo()
    }
}

/// Структурированная ошибка SOCKS5-клиента: combo-политика различает
/// MemberDown (LoopbackConnect/Handshake/Timeout/Protocol) и отказ цели
/// (Reply(rep)), не разбирая текст ошибки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocksConnectError {
    Cancelled,
    LoopbackConnect(String),
    Handshake(String),
    Reply(u8),
    Timeout,
    Protocol(String),
}

impl std::fmt::Display for SocksConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SocksConnectError::Cancelled => f.write_str("cancelled"),
            SocksConnectError::LoopbackConnect(e) => write!(f, "connect: {e}"),
            SocksConnectError::Handshake(e) => write!(f, "handshake: {e}"),
            SocksConnectError::Reply(rep) => write!(f, "SOCKS5 отклонён (REP={rep})"),
            SocksConnectError::Timeout => f.write_str("timeout"),
            SocksConnectError::Protocol(e) => write!(f, "protocol: {e}"),
        }
    }
}

impl std::error::Error for SocksConnectError {}

/// Результат подключения к SOCKS5: готовый туннель к исходному destination.
pub fn connect(target: SocketAddr) -> Result<TcpStream, String> {
    connect_with_port(target, SOCKS5_PORT)
}

/// Маркер отмены SOCKS connect/handshake (12-ответ): stop виден вызывающему
/// как отмена, а не как upstream-ошибка.
pub const SOCKS_CANCELLED: &str = "cancelled";
/// Шаг polling handshake: между попытками проверяем cancellation ≤100 мс.
const HANDSHAKE_POLL: Duration = Duration::from_millis(100);

fn cancelled_err(context: &str) -> String {
    format!("SOCKS5 {}: {}", context, SOCKS_CANCELLED)
}

/// `write_all` с сохранением уже отправленного при отмене/таймауте: частичный
/// прогресс не теряется, цикл честно продолжается от остатка буфера.
fn write_all_cancellable(
    stream: &mut TcpStream,
    mut buf: &[u8],
    cancel: &AtomicBool,
    deadline: Instant,
    context: &str,
) -> Result<(), String> {
    while !buf.is_empty() {
        if cancel.load(Ordering::SeqCst) {
            return Err(cancelled_err(context));
        }
        if Instant::now() >= deadline {
            return Err(format!("SOCKS5 {}: handshake timeout", context));
        }
        match stream.write(buf) {
            Ok(0) => return Err(format!("SOCKS5 {}: {}", context, "write returned 0")),
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
                std::thread::sleep(HANDSHAKE_POLL.min(Duration::from_millis(5)));
            }
            Err(e) => return Err(format!("SOCKS5 {}: {}", context, e)),
        }
    }
    Ok(())
}

/// `read_exact` с сохранением уже прочитанного при отмене/таймауте.
fn read_exact_cancellable(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    cancel: &AtomicBool,
    deadline: Instant,
    context: &str,
) -> Result<(), String> {
    while !buf.is_empty() {
        if cancel.load(Ordering::SeqCst) {
            return Err(cancelled_err(context));
        }
        if Instant::now() >= deadline {
            return Err(format!("SOCKS5 {}: handshake timeout", context));
        }
        match stream.read(buf) {
            Ok(0) => return Err(format!("SOCKS5 {}: {}", context, "unexpected EOF")),
            Ok(n) => {
                let (_, rest) = std::mem::take(&mut buf).split_at_mut(n);
                buf = rest;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {
                std::thread::sleep(HANDSHAKE_POLL.min(Duration::from_millis(5)));
            }
            Err(e) => return Err(format!("SOCKS5 {}: {}", context, e)),
        }
    }
    Ok(())
}

pub fn connect_with_port(target: SocketAddr, port: u16) -> Result<TcpStream, String> {
    connect_with_port_cancellable(target, port, &AtomicBool::new(false))
}

pub fn connect_with_port_cancellable(
    target: SocketAddr,
    port: u16,
    cancel: &AtomicBool,
) -> Result<TcpStream, String> {
    let proxy = SocketAddr::from(([127, 0, 0, 1], port));
    if cancel.load(Ordering::SeqCst) {
        return Err(cancelled_err("connect"));
    }
    let mut stream = TcpStream::connect_timeout(&proxy, Duration::from_secs(5))
        .map_err(|e| format!("SOCKS5 {}: не подключиться: {}", proxy, e))?;
    stream.set_nodelay(true).ok();
    // Handshake идёт короткими polling-пробами: старый read=30с/write=5с
    // держал stop до 30 секунд на немом локальном прокси (12-ответ).
    stream.set_read_timeout(Some(HANDSHAKE_POLL)).ok();
    stream.set_write_timeout(Some(HANDSHAKE_POLL)).ok();
    let deadline = Instant::now() + Duration::from_secs(10);

    // Hello: VERSION=5, NMETHODS=1, METHODS=[NO_AUTH]
    write_all_cancellable(&mut stream, &[0x05, 0x01, 0x00], cancel, deadline, "hello")?;
    let mut reply = [0u8; 2];
    read_exact_cancellable(&mut stream, &mut reply, cancel, deadline, "hello-reply")?;
    if reply[0] != 0x05 || reply[1] != 0x00 {
        return Err(format!("SOCKS5: метод не принят ({:?})", reply));
    }

    // CONNECT: VER CMD RSV ATYP ADDR PORT
    let mut req: Vec<u8> = vec![0x05, 0x01, 0x00];
    match target.ip() {
        IpAddr::V4(ip) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
        }
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    write_all_cancellable(&mut stream, &req, cancel, deadline, "CONNECT")?;

    // Reply: VER REP RSV ATYP ... — читаем заголовок и адрес, порт.
    let mut head = [0u8; 4];
    read_exact_cancellable(&mut stream, &mut head, cancel, deadline, "CONNECT-reply")?;
    if head[1] != 0 {
        return Err(format!("SOCKS5 CONNECT отклонён (REP={})", head[1]));
    }
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            read_exact_cancellable(&mut stream, &mut l, cancel, deadline, "domain-len")?;
            l[0] as usize
        }
        other => return Err(format!("SOCKS5 ATYP={} неизвестен", other)),
    };
    let mut tail = vec![0u8; addr_len + 2];
    read_exact_cancellable(&mut stream, &mut tail, cancel, deadline, "CONNECT-bind")?;
    // Тоннель живёт долго: таймаут handshake снимаем, иначе idle-пауза >30с
    // рвала бы YouTube/Discord-соединения. Pump ставит свои polling-таймауты.
    stream.set_read_timeout(None).ok();
    stream.set_write_timeout(None).ok();
    Ok(stream)
}

fn read_exact_typed(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<(), SocksConnectError> {
    while !buf.is_empty() {
        if cancel.load(Ordering::SeqCst) {
            return Err(SocksConnectError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(SocksConnectError::Timeout);
        }
        match stream.read(buf) {
            Ok(0) => return Err(SocksConnectError::Handshake("unexpected EOF".into())),
            Ok(n) => {
                let (_, rest) = std::mem::take(&mut buf).split_at_mut(n);
                buf = rest;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(SocksConnectError::Handshake(e.to_string())),
        }
    }
    Ok(())
}

fn write_all_typed(
    stream: &mut TcpStream,
    mut buf: &[u8],
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<(), SocksConnectError> {
    while !buf.is_empty() {
        if cancel.load(Ordering::SeqCst) {
            return Err(SocksConnectError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(SocksConnectError::Timeout);
        }
        match stream.write(buf) {
            Ok(0) => return Err(SocksConnectError::Handshake("write returned 0".into())),
            Ok(n) => buf = &buf[n..],
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(SocksConnectError::Handshake(e.to_string())),
        }
    }
    Ok(())
}

/// TCP connect + SOCKS5 greeting (NO_AUTH). Возвращает control-сокет и
/// дедлайн оставшегося handshake (CONNECT/UDP ASSOCIATE).
fn connect_control(
    port: u16,
    timeouts: ConnectTimeouts,
    cancel: &AtomicBool,
) -> Result<(TcpStream, Instant), SocksConnectError> {
    if cancel.load(Ordering::SeqCst) {
        return Err(SocksConnectError::Cancelled);
    }
    let proxy = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let tcp_timeout = timeouts.tcp_connect.max(Duration::from_millis(1));
    let mut stream = TcpStream::connect_timeout(&proxy, tcp_timeout).map_err(|e| {
        if e.kind() == io::ErrorKind::TimedOut {
            SocksConnectError::Timeout
        } else {
            SocksConnectError::LoopbackConnect(e.to_string())
        }
    })?;
    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(HANDSHAKE_POLL)).ok();
    stream.set_write_timeout(Some(HANDSHAKE_POLL)).ok();
    let deadline = Instant::now() + timeouts.handshake;

    write_all_typed(&mut stream, &[0x05, 0x01, 0x00], cancel, deadline)?;
    let mut reply = [0u8; 2];
    read_exact_typed(&mut stream, &mut reply, cancel, deadline)?;
    if reply[0] != 0x05 || reply[1] != 0x00 {
        return Err(SocksConnectError::Handshake(format!(
            "метод не принят ({reply:?})"
        )));
    }
    Ok((stream, deadline))
}

/// SOCKS5 CONNECT к произвольному `Target` (IPv4/IPv6/Domain). Домен уходит
/// в ATYP=0x03 без локального DNS. После REP=0 таймауты handshake снимаются.
pub fn connect_target_cancellable(
    target: &Target,
    port: u16,
    timeouts: ConnectTimeouts,
    cancel: &AtomicBool,
) -> Result<TcpStream, SocksConnectError> {
    if target.port() == 0 {
        return Err(SocksConnectError::Protocol("target port = 0".into()));
    }
    let (mut stream, deadline) = connect_control(port, timeouts, cancel)?;

    let mut req = vec![0x05, 0x01, 0x00];
    append_target(&mut req, target)
        .map_err(|e| SocksConnectError::Protocol(format!("target: {e:?}")))?;
    write_all_typed(&mut stream, &req, cancel, deadline)?;

    let mut head = [0u8; 4];
    read_exact_typed(&mut stream, &mut head, cancel, deadline)?;
    if head[0] != 0x05 {
        return Err(SocksConnectError::Handshake(format!(
            "неверная версия ответа {}",
            head[0]
        )));
    }
    if head[1] != 0 {
        return Err(SocksConnectError::Reply(head[1]));
    }
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            read_exact_typed(&mut stream, &mut len, cancel, deadline)?;
            len[0] as usize
        }
        other => {
            return Err(SocksConnectError::Handshake(format!(
                "ATYP={other} неизвестен"
            )))
        }
    };
    let mut tail = vec![0u8; addr_len + 2];
    read_exact_typed(&mut stream, &mut tail, cancel, deadline)?;
    stream.set_read_timeout(None).ok();
    stream.set_write_timeout(None).ok();
    Ok(stream)
}

/// Общий владелец TCP-сокета без дублирования OS-хэндла.
/// `std::net::TcpStream::try_clone` на Windows создаёт НАСЛЕДУЕМЫЙ хэндл
/// (rust-lang/rust#70719), который пережившие GUI mihomo/winws2 уносили с собой
/// и держали relay-порт (инцидент 23.12.26, PID 12488 / UDP 58001).
/// `Arc` делит один дескриптор; Read/Write идут через `&TcpStream`, отдельные
/// reader/writer-потоки работают одновременно на одном overlapped-сокете.
#[derive(Clone, Debug)]
pub struct SharedTcp(Arc<TcpStream>);

impl SharedTcp {
    pub fn new(stream: TcpStream) -> Self { Self(Arc::new(stream)) }
    pub fn from_arc(stream: Arc<TcpStream>) -> Self { Self(stream) }
    pub fn arc(&self) -> Arc<TcpStream> { Arc::clone(&self.0) }
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(timeout)
    }
    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.0.set_write_timeout(timeout)
    }
    pub fn shutdown(&self, how: std::net::Shutdown) -> io::Result<()> {
        self.0.shutdown(how)
    }
}

impl Read for SharedTcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }
}

impl Write for SharedTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self.0).write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        (&*self.0).flush()
    }
}

/// Общий для SOCKS и bound-direct поток: `clone_shared` НЕ дублирует OS-хэндл
/// (Arc-клоны для TCP и shared lease для DPI). DPI-source-port возвращается в
/// пул только после закрытия последнего владельца.
pub trait RelayStream: Read + Write + Send + Sized + 'static {
    fn clone_shared(&self) -> io::Result<Self>;
    fn shutdown_write(&self) -> io::Result<()>;
    fn shutdown_both(&self) -> io::Result<()>;
    /// Короткие таймауты для polling-pump (12-ответ Q1): blocked read/write
    /// на Windows нельзя разбудить одним лишь shutdown клона — цикл обязан
    /// просыпаться и сам проверять cancellation.
    fn set_io_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()>;
}

impl RelayStream for SharedTcp {
    fn clone_shared(&self) -> io::Result<Self> { Ok(self.clone()) }
    fn shutdown_write(&self) -> io::Result<()> { self.0.shutdown(std::net::Shutdown::Write) }
    fn shutdown_both(&self) -> io::Result<()> { self.0.shutdown(std::net::Shutdown::Both) }
    fn set_io_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()> {
        self.0.set_read_timeout(read)?;
        self.0.set_write_timeout(write)
    }
}

impl RelayStream for crate::dpi_direct::DpiTcpStream {
    fn clone_shared(&self) -> io::Result<Self> { self.try_clone_stream() }
    fn shutdown_write(&self) -> io::Result<()> { self.shutdown_write() }
    fn shutdown_both(&self) -> io::Result<()> { self.shutdown_both() }
    fn set_io_timeouts(&self, read: Option<Duration>, write: Option<Duration>) -> io::Result<()> {
        // Deref<TcpStream>: таймауты живут на общем OS-сокете, shared-клоны их видят.
        self.set_read_timeout(read)?;
        self.set_write_timeout(write)
    }
}

/// Polling-контракт transparent pump (12-ответ): read просыпается каждые
/// 100 мс для проверки отмены (эталон dpi_socks_session IO_POLL), write —
/// с потолком 2 с, чтобы зависший peer не держал воркер дольше drain-окна.
pub const RELAY_READ_POLL: Duration = Duration::from_millis(100);
pub const RELAY_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Итог перекачки одного relay-соединения (11-ответ §2 п.1): байты в обе
/// стороны и машинная причина закрытия. Возвращается из `pump`, логируется
/// bounded (первые 16 потоков + все ошибки) в `app_tcp_relay::handle_connection`.
#[derive(Debug, Clone)]
pub struct PumpStats {
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub close_up: &'static str,
    pub close_down: &'static str,
    /// Конкретный `io::ErrorKind` направления (13-ответ §5.3): без него
    /// relay-close WARN писал безликое `down=read_error`, и ConnectionReset
    /// (сервер сбросил) было не отличить от TimedOut (молчащий peer).
    pub up_err: Option<io::ErrorKind>,
    pub down_err: Option<io::ErrorKind>,
}

impl PumpStats {
    fn clone_failure(direction: &'static str) -> Self {
        // Конкретные направления ставит pump в месте ошибки клонирования.
        Self {
            bytes_up: 0, bytes_down: 0, close_up: direction, close_down: direction,
            up_err: None, down_err: None,
        }
    }

    pub fn has_error(&self) -> bool {
        for reason in [self.close_up, self.close_down] {
            // "cancelled" — остановка канала владельцем, не сетевая ошибка:
            // иначе каждый штатный stop писал бы warn relay-close (12-ответ).
            if reason != "eof" && reason != "peer_closed" && reason != "cancelled" {
                return true;
            }
        }
        false
    }

    pub fn reason(&self) -> String {
        fn one(reason: &'static str, kind: Option<io::ErrorKind>) -> String {
            match kind {
                Some(kind) => format!("{}({:?})", reason, kind),
                None => reason.to_string(),
            }
        }
        format!("up={} down={}", one(self.close_up, self.up_err), one(self.close_down, self.down_err))
    }
}

/// Ошибка перекачки: текст для debug-лога + машинный `io::ErrorKind` для
/// relay-close WARN. Отмена канала — `kind: None` (не сетевая ошибка).
#[derive(Debug, Clone)]
struct PumpError {
    text: String,
    kind: Option<io::ErrorKind>,
}

impl PumpError {
    fn cancelled() -> Self {
        Self { text: CANCELLED_REASON.into(), kind: None }
    }

    fn is_cancelled(&self) -> bool {
        self.text == CANCELLED_REASON
    }

    fn io(e: io::Error) -> Self {
        Self { text: e.to_string(), kind: Some(e.kind()) }
    }
}

/// Машинная причина отмены (12-ответ): stop канала, а не сетевой обрыв.
/// Отличается от "write_error"/"read_error" в PumpStats и не считается ошибкой.
pub const CANCELLED_REASON: &str = "cancelled";

/// Устойчивое чтение одного направления: `WouldBlock`/`TimedOut`/`Interrupted`
/// НЕ являются обрывом соединения (на Windows принятый от nonblocking-listener
/// сокет наследует FIONBIO, а у других каналов могут остаться handshake-
/// таймауты). Спим коротко и читаем заново — раньше здесь был `break` + FIN,
/// из-за чего каждый TCP-поток Vesktop умирал на первом ожидании ответа
/// за ~1 мс после handshake (живой инцидент 14.12, 11-ответ Q1).
/// При отмене (12-ответ) возвращаем Err(CANCELLED_REASON): polling-таймаут
/// сокета (RELAY_READ_POLL) гарантирует, что проверка cancel выполняется
/// хотя бы раз в 100 мс даже на полностью молчащем peer'е.
fn read_retry<S: RelayStream, F: Fn() -> bool>(
    reader: &mut S, buf: &mut [u8], cancelled: &F,
) -> Result<usize, PumpError> {
    loop {
        if cancelled() { return Err(PumpError::cancelled()); }
        match reader.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            ) => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(PumpError::io(e)),
        }
    }
}

/// Двунаправленная перекачка: `local` — прикладной сокет (наш listener),
/// `upstream` — SOCKS5-туннель в mihomo или direct-сокет per-app DPI.
/// Возвращает статистику потока для bounded close-лога релея.
pub fn pump<L: RelayStream, U: RelayStream>(local: L, upstream: U) -> PumpStats {
    pump_with_cancel(local, upstream, || false)
}

/// Отменяемая версия pump для остановки канала. При обычном EOF клиента
/// upstream получает FIN и сервер ещё может прислать ответ. При stop же
/// закрываем upstream ПОЛНОСТЬЮ: иначе второй поток остаётся в blocking read,
/// а последний DpiTcpStream-клон не отпускает lease перед release пула.
///
/// 12-ответ: обе стороны переводятся на polling (`RELAY_READ_POLL` /
/// `RELAY_WRITE_TIMEOUT`). Без этого downstream-поток на живом Cloudflare
/// сидел в `recv` до 19 с: `shutdown(Both)` клона на Windows НЕ будит уже
/// заблокированный `recv` — будит только таймаут сокета + проверка cancel.
pub fn pump_with_cancel<L, U, F>(local: L, upstream: U, cancelled: F) -> PumpStats
where
    L: RelayStream,
    U: RelayStream,
    F: Fn() -> bool + Send + Sync + 'static,
{
    // Таймауты на ОБЕ стороны до клонирования: клоны разделяют OS-сокет и
    // видят те же SO_RCVTIMEO/SO_SNDTIMEO. Ошибку установки не глотаем:
    // без polling pump снова станет неотменяемым на молчащем peer'е.
    for (name, result) in [
        ("local", local.set_io_timeouts(Some(RELAY_READ_POLL), Some(RELAY_WRITE_TIMEOUT))),
        ("upstream", upstream.set_io_timeouts(Some(RELAY_READ_POLL), Some(RELAY_WRITE_TIMEOUT))),
    ] {
        if let Err(e) = result {
            log::warn!("[AppRouting] relay: set_io_timeouts {}: {}", name, e);
            return PumpStats::clone_failure("timeout_setup");
        }
    }
    let cancelled = Arc::new(cancelled);
    let mut local_r = match local.clone_shared() {
        Ok(c) => c,
        Err(e) => {
            log::warn!("[AppRouting] relay: shared clone local: {}", e);
            return PumpStats::clone_failure("local_clone");
        }
    };
    let mut up_r = match upstream.clone_shared() {
        Ok(c) => c,
        Err(e) => {
            log::warn!("[AppRouting] relay: shared clone upstream: {}", e);
            return PumpStats::clone_failure("upstream_clone");
        }
    };
    let up_cancelled = Arc::clone(&cancelled);
    let up_thread = std::thread::spawn(move || -> (u64, &'static str, Option<io::ErrorKind>) {
        let mut buf = [0u8; 8192];
        let mut up_w = upstream;
        let mut bytes = 0u64;
        let (reason, kind) = loop {
            match read_retry(&mut local_r, &mut buf, &*up_cancelled) {
                Ok(0) => break ("eof", None),
                Ok(n) => {
                    if let Err(e) = write_all_retry(&mut up_w, &buf[..n], &*up_cancelled) {
                        if e.is_cancelled() { break (CANCELLED_REASON, None); }
                        log::debug!("[AppRouting] relay up-write: {}", e.text);
                        break ("write_error", e.kind);
                    }
                    bytes += n as u64;
                }
                Err(e) if e.is_cancelled() => break (CANCELLED_REASON, None),
                Err(e) => {
                    log::debug!("[AppRouting] relay local-read: {}", e.text);
                    break ("read_error", e.kind);
                }
            }
        };
        if up_cancelled() {
            let _ = up_w.shutdown_both();
        } else {
            let _ = up_w.shutdown_write();
        }
        (bytes, reason, kind)
    });
    let mut local_w = local;
    let mut buf = [0u8; 8192];
    let mut bytes_down = 0u64;
    let (close_down, down_err) = loop {
        match read_retry(&mut up_r, &mut buf, &*cancelled) {
            Ok(0) => break ("eof", None),
            Ok(n) => {
                if let Err(e) = write_all_retry(&mut local_w, &buf[..n], &*cancelled) {
                    if e.is_cancelled() { break (CANCELLED_REASON, None); }
                    log::debug!("[AppRouting] relay down-write: {}", e.text);
                    break ("write_error", e.kind);
                }
                bytes_down += n as u64;
            }
            Err(e) if e.is_cancelled() => break (CANCELLED_REASON, None),
            Err(e) => {
                log::debug!("[AppRouting] relay upstream-read: {}", e.text);
                break ("read_error", e.kind);
            }
        }
    };
    if cancelled() {
        let _ = local_w.shutdown_both();
    } else {
        let _ = local_w.shutdown_write();
    }
    let (bytes_up, close_up, up_err) = up_thread.join()
        .unwrap_or((0, "panicked", None));
    PumpStats { bytes_up, bytes_down, close_up, close_down, up_err, down_err }
}

/// Запись с повтором при WouldBlock/Interrupted: после set_nonblocking(false)
/// write блокирующий, но защита нужна симметрично с read_retry —(timeout из
/// handshake на SOCKS-ветке не должен рвать туннель на первой большой записи).
/// Отмена проверяется между попытками записи (12-ответ): write-timeout сокета
/// RELAY_WRITE_TIMEOUT — лишь потолок, cancel виден гораздо раньше.
fn write_all_retry<S: RelayStream, F: Fn() -> bool>(
    writer: &mut S, mut buf: &[u8], cancelled: &F,
) -> Result<(), PumpError> {
    while !buf.is_empty() {
        if cancelled() { return Err(PumpError::cancelled()); }
        match writer.write(buf) {
            Ok(0) => return Err(PumpError {
                text: "WriteZero: сокет закрыт на записи".into(),
                kind: Some(io::ErrorKind::WriteZero),
            }),
            Ok(n) => buf = &buf[n..],
            Err(e) if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            ) => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(PumpError::io(e)),
        }
    }
    Ok(())
}

/// Устоявшаяся UDP ASSOCIATE: локальный сокет, для пересылки датаграмм через
/// SOCKS5-сервер. `relay` — адрес UDP-релея сервера.
pub struct UdpAssociate {
    pub socket: Arc<UdpSocket>,
    pub relay: SocketAddr,
    _control: Arc<TcpStream>,
}

impl Clone for UdpAssociate {
    fn clone(&self) -> Self {
        Self {
            socket: Arc::clone(&self.socket),
            relay: self.relay,
            _control: Arc::clone(&self._control),
        }
    }
}

impl UdpAssociate {
    /// Открыть UDP ASSOCIATE к `127.0.0.1:7897`. `client_udp` — адрес, который
    /// клиент (наш релей) уже слушает; mihomo вернёт адрес своего UDP-релея.
    pub fn open(client_udp: SocketAddr) -> Result<Self, String> {
        Self::open_with_port(client_udp, SOCKS5_PORT)
    }

    pub fn open_with_port(client_udp: SocketAddr, port: u16) -> Result<Self, String> {
        let proxy = SocketAddr::from(([127, 0, 0, 1], port));
        let mut control = TcpStream::connect_timeout(&proxy, Duration::from_secs(5))
            .map_err(|e| format!("SOCKS5 UDP ASSOCIATE connect: {}", e))?;
        control.write_all(&[0x05, 0x01, 0x00])
            .map_err(|e| format!("SOCKS5 hello: {}", e))?;
        let mut hs = [0u8; 2];
        control.read_exact(&mut hs).map_err(|e| format!("SOCKS5 hello-reply: {}", e))?;
        if hs[1] != 0 {
            return Err(format!("SOCKS5: метод не принят ({})", hs[1]));
        }
        let mut req = vec![0x05, 0x03, 0x00]; // CMD=UDP ASSOCIATE, ATYP=IPv4
        match client_udp.ip() {
            IpAddr::V4(ip) => {
                req.push(0x01);
                req.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(_) => {
                req.push(0x04);
                req.extend_from_slice(&[0u8; 16]); // v1: IPv6 не поддерживаем
            }
        }
        req.extend_from_slice(&client_udp.port().to_be_bytes());
        control.write_all(&req).map_err(|e| format!("SOCKS5 UDP ASSOC request: {}", e))?;

        let mut head = [0u8; 4];
        control.read_exact(&mut head).map_err(|e| format!("SOCKS5 UDP ASSOC reply: {}", e))?;
        if head[1] != 0 {
            return Err(format!("SOCKS5 UDP ASSOC отклонён (REP={})", head[1]));
        }
        let ip = match head[3] {
            0x01 => {
                let mut b = [0u8; 4];
                control.read_exact(&mut b).map_err(|e| format!("SOCKS5 BND.ADDR: {}", e))?;
                IpAddr::from(b)
            }
            0x04 => {
                let mut b = [0u8; 16];
                control.read_exact(&mut b).map_err(|e| format!("SOCKS5 BND.ADDR6: {}", e))?;
                IpAddr::from(b)
            }
            0x03 => {
                let mut l = [0u8; 1];
                control.read_exact(&mut l).map_err(|e| format!("SOCKS5 BND.LEN: {}", e))?;
                let mut b = vec![0u8; l[0] as usize];
                control.read_exact(&mut b).map_err(|e| format!("SOCKS5 BND.ADDR(domain): {}", e))?;
                let name = std::str::from_utf8(&b).map_err(|_| "SOCKS5 BND.ADDR не UTF-8".to_string())?;
                // mihomo обычно возвращает 127.0.0.1; домен резолвим как best-effort.
                name.to_socket_addrs()
                    .ok().and_then(|mut it| it.next()).map(|s| s.ip())
                    .unwrap_or(IpAddr::from([127, 0, 0, 1]))
            }
            other => return Err(format!("SOCKS5 BND.ATYP={} неизвестен", other)),
        };
        let mut port = [0u8; 2];
        control.read_exact(&mut port).map_err(|e| format!("SOCKS5 BND.PORT: {}", e))?;
        let relay = SocketAddr::new(ip, u16::from_be_bytes(port));
        let bind = SocketAddr::from(([127, 0, 0, 1], 0));
        let socket = UdpSocket::bind(bind).map_err(|e| format!("UDP bind: {}", e))?;
        socket.set_read_timeout(Some(Duration::from_millis(500))).ok();
        Ok(Self { socket: Arc::new(socket), relay, _control: Arc::new(control) })
    }

    /// UDP ASSOCIATE для combo: локальный UDP-сокет биндится ДО запроса и
    /// передаётся в ATYP как фактический `127.0.0.1:<bound>`. BND.ADDR=0.0.0.0
    /// заменяется на 127.0.0.1 (RFC 1928). Домен в BND не резолвится локально.
    pub fn open_bound_cancellable(
        port: u16,
        timeouts: ConnectTimeouts,
        cancel: &AtomicBool,
    ) -> Result<Self, SocksConnectError> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|e| SocksConnectError::Protocol(format!("UDP bind: {e}")))?;
        let local = socket
            .local_addr()
            .map_err(|e| SocksConnectError::Protocol(format!("UDP local_addr: {e}")))?;
        let (mut control, deadline) = connect_control(port, timeouts, cancel)?;
        let mut req = vec![0x05, 0x03, 0x00];
        append_target(&mut req, &Target::Address(local))
            .map_err(|e| SocksConnectError::Protocol(format!("UDP client addr: {e:?}")))?;
        write_all_typed(&mut control, &req, cancel, deadline)?;

        let mut head = [0u8; 4];
        read_exact_typed(&mut control, &mut head, cancel, deadline)?;
        if head[0] != 0x05 {
            return Err(SocksConnectError::Handshake(format!(
                "неверная версия ответа {}",
                head[0]
            )));
        }
        if head[1] != 0 {
            return Err(SocksConnectError::Reply(head[1]));
        }
        let ip = match head[3] {
            0x01 => {
                let mut b = [0u8; 4];
                read_exact_typed(&mut control, &mut b, cancel, deadline)?;
                let ip = IpAddr::from(b);
                if ip.is_unspecified() {
                    IpAddr::from(Ipv4Addr::LOCALHOST)
                } else {
                    ip
                }
            }
            0x04 => {
                let mut b = [0u8; 16];
                read_exact_typed(&mut control, &mut b, cancel, deadline)?;
                let ip = IpAddr::from(b);
                if ip.is_unspecified() {
                    IpAddr::from(Ipv4Addr::LOCALHOST)
                } else {
                    ip
                }
            }
            0x03 => {
                let mut l = [0u8; 1];
                read_exact_typed(&mut control, &mut l, cancel, deadline)?;
                let mut b = vec![0u8; l[0] as usize];
                read_exact_typed(&mut control, &mut b, cancel, deadline)?;
                return Err(SocksConnectError::Protocol(
                    "BND.ADDR задан доменом: локальный DNS запрещён".into(),
                ));
            }
            other => {
                return Err(SocksConnectError::Handshake(format!(
                    "BND.ATYP={other} неизвестен"
                )))
            }
        };
        let mut port_bytes = [0u8; 2];
        read_exact_typed(&mut control, &mut port_bytes, cancel, deadline)?;
        let relay = SocketAddr::new(ip, u16::from_be_bytes(port_bytes));
        // Control остаётся с polling-таймаутом: combo следит за EOF/отменой.
        socket.set_read_timeout(Some(Duration::from_millis(500))).ok();
        Ok(Self {
            socket: Arc::new(socket),
            relay,
            _control: Arc::new(control),
        })
    }

    pub fn control_arc(&self) -> Arc<TcpStream> {
        Arc::clone(&self._control)
    }

    /// Отправка датаграммы с произвольным Target без локального DNS.
    pub fn send_payload_target(&self, payload: &[u8], target: &Target) -> Result<(), String> {
        let datagram = Self::wrap_target(payload, target)?;
        let sent = self
            .socket
            .send_to(&datagram, self.relay)
            .map_err(|e| format!("SOCKS5 UDP send: {e}"))?;
        if sent != datagram.len() {
            return Err(format!(
                "SOCKS5 UDP отправлено {} из {} байт",
                sent,
                datagram.len()
            ));
        }
        Ok(())
    }

    /// Приём датаграммы с сохранением ATYP=0x03 (Domain) от upstream.
    pub fn recv_payload_target(
        &self,
        buf: &mut [u8],
    ) -> io::Result<Option<(Vec<u8>, Target)>> {
        let (n, _) = self.socket.recv_from(buf)?;
        Self::unwrap_target(&buf[..n])
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Общий владелец тем же сокетом/control без OS-дублирования хэндла.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(self.clone())
    }

    pub fn send_payload(&self, payload: &[u8], target: SocketAddr) -> Result<(), String> {
        self.send_payload_target(payload, &Target::Address(target))
    }

    pub fn recv_payload(&self, buf: &mut [u8]) -> io::Result<Option<(Vec<u8>, SocketAddr)>> {
        let (n, _) = self.socket.recv_from(buf)?;
        Self::unwrap(&buf[..n])
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Инкапсулировать датаграмму в SOCKS5 UDP Request header.
    pub fn wrap(payload: &[u8], target: SocketAddr) -> Result<Vec<u8>, String> {
        Self::wrap_target(payload, &Target::Address(target))
    }

    pub fn wrap_target(payload: &[u8], target: &Target) -> Result<Vec<u8>, String> {
        encode_udp_reply_target(target, payload)
            .map_err(|e| format!("UDP-пакет не помещается в SOCKS5 (65_507): {e:?}"))
    }

    /// Распаковать SOCKS5 UDP Response с полным Target (включая Domain),
    /// не выполняя локальный DNS.
    pub fn unwrap_target(datagram: &[u8]) -> Result<(Vec<u8>, Target), String> {
        let (target, payload) = parse_udp_request(datagram)
            .map_err(|e| format!("SOCKS5 UDP reply: {e:?}"))?;
        Ok((payload.to_vec(), target))
    }

    /// Распаковать SOCKS5 UDP Response: вернуть (payload, source).
    pub fn unwrap(datagram: &[u8]) -> Result<(Vec<u8>, SocketAddr), String> {
        if datagram.len() < 10 {
            return Err("SOCKS5 UDP reply короче заголовка".into());
        }
        if datagram[2] != 0 {
            return Err(format!("SOCKS5 UDP FRAG={} не поддерживается", datagram[2]));
        }
        let mut off = 4;
        let ip = match datagram[3] {
            0x01 => {
                if datagram.len() < off + 4 + 2 { return Err("короткий IPv4 UDP reply".into()); }
                let mut b = [0u8; 4];
                b.copy_from_slice(&datagram[off..off + 4]);
                off += 4;
                IpAddr::from(b)
            }
            0x04 => {
                if datagram.len() < off + 16 + 2 { return Err("короткий IPv6 UDP reply".into()); }
                let mut b = [0u8; 16];
                b.copy_from_slice(&datagram[off..off + 16]);
                off += 16;
                IpAddr::from(b)
            }
            0x03 => {
                let n = datagram[off] as usize;
                off += 1;
                if datagram.len() < off + n + 2 { return Err("короткий domain UDP reply".into()); }
                let name = std::str::from_utf8(&datagram[off..off + n])
                    .map_err(|_| "SOCKS5 BND.ADDR — не UTF-8".to_string())?;
                off += n;
                let addr = std::net::ToSocketAddrs::to_socket_addrs(&(name, 0))
                    .ok().and_then(|mut it| it.next()).map(|s| s.ip())
                    .unwrap_or(IpAddr::from([127, 0, 0, 1]));
                addr
            }
            other => return Err(format!("SOCKS5 UDP ATYP={} неизвестен", other)),
        };
        let port = u16::from_be_bytes([datagram[off], datagram[off + 1]]);
        off += 2;
        Ok((datagram[off..].to_vec(), SocketAddr::new(ip, port)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks5_port_is_mihomo() {
        assert_eq!(SOCKS5_PORT, 7897);
    }

    #[test]
    fn udp_wrap_unwrap_roundtrip() {
        let target = SocketAddr::from(([8, 8, 8, 8], 443));
        let frame = UdpAssociate::wrap(b"hello", target).unwrap();
        let (payload, src) = UdpAssociate::unwrap(&frame).unwrap();
        assert_eq!(payload, b"hello");
        assert_eq!(src, target);
    }

    /// P0-1 (инцидент 23.12.26): std-клоны сокетов на Windows делают хэндл
    /// inheritable, а SharedTcp/UdpAssociate обязаны делить ОДИН дескриптор
    /// через Arc — без флага HANDLE_FLAG_INHERIT.
    #[cfg(windows)]
    fn assert_not_inheritable<T: std::os::windows::io::AsRawSocket>(socket: &T, who: &str) {
        use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};
        let mut flags = 0u32;
        let ok = unsafe {
            GetHandleInformation(socket.as_raw_socket() as isize, &mut flags)
        };
        assert_ne!(ok, 0, "{}: GetHandleInformation failed", who);
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0, "{}: handle inheritable!", who);
    }

    #[cfg(windows)]
    #[test]
    fn shared_tcp_clone_shares_one_non_inheritable_handle() {
        use std::os::windows::io::AsRawSocket;
        let (_server, local) = loopback_pair();
        let shared = SharedTcp::new(local);
        let clone = shared.clone();
        assert_eq!(shared.0.as_raw_socket(), clone.0.as_raw_socket(),
            "SharedTcp обязан делить один OS-хэндл, без try_clone");
        assert_not_inheritable(&*shared.0, "SharedTcp original");
        assert_not_inheritable(&*clone.0, "SharedTcp clone");
    }

    #[cfg(windows)]
    #[test]
    fn udp_associate_clone_shares_one_non_inheritable_handle() {
        use std::os::windows::io::AsRawSocket;
        let (_server, control) = loopback_pair();
        let udp = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("udp bind");
        let assoc = UdpAssociate {
            socket: Arc::new(udp),
            relay: SocketAddr::from(([127, 0, 0, 1], 0)),
            _control: Arc::new(control),
        };
        let clone = assoc.try_clone().expect("UdpAssociate shared clone");
        assert_eq!(assoc.socket.as_raw_socket(), clone.socket.as_raw_socket(),
            "UdpAssociate обязан делить один UDP-хэндл");
        assert_eq!(assoc._control.as_raw_socket(), clone._control.as_raw_socket(),
            "UdpAssociate обязан делить control-хэндл");
        assert_not_inheritable(&*assoc.socket, "UdpAssociate socket");
        assert_not_inheritable(&*assoc._control, "UdpAssociate control");
    }

    /// Loopback-пара сокетов через временный listener: (peer, accepted).
    fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("loopback listener");
        let addr = listener.local_addr().expect("listener addr");
        let peer = TcpStream::connect(addr).expect("loopback connect");
        let (accepted, _) = listener.accept().expect("loopback accept");
        (peer, accepted)
    }

    /// 12-ответ гейт шага 1: молчащий upstream НЕ закрывает свой сокет до
    /// конца теста; cancel обязан завершить pump за <500 мс через polling
    /// read-timeout, а не ждать ответа сервера (production инцидент 19 с).
    #[test]
    fn pump_cancel_unblocks_silent_upstream_read() {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
        let (_server_peer, upstream) = loopback_pair();
        let (client, local) = loopback_pair();
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancelled);
        let pump = std::thread::spawn(move || {
            pump_with_cancel(SharedTcp::new(local), SharedTcp::new(upstream), move || {
                flag.load(AtomicOrdering::SeqCst)
            })
        });
        std::thread::sleep(Duration::from_millis(150));
        let started = std::time::Instant::now();
        cancelled.store(true, AtomicOrdering::SeqCst);
        let stats = pump.join().expect("pump thread");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "cancel обязан будить silent upstream read за <500 мс, прошло {:?}",
            started.elapsed()
        );
        assert_eq!(stats.close_down, CANCELLED_REASON, "downstream обязан видеть отмену: {:?}", stats);
        assert!(!stats.has_error(), "отмена stop не является сетевой ошибкой: {:?}", stats);
        drop(client);
    }

    /// 12-ответ гейт шага 1: штатный half-close НЕ отменён — клиент делает
    /// shutdown(Write) после запроса, сервер спит 300 мс и отвечает; полный
    /// ответ обязан дойти, upstream не рвётся досрочно.
    #[test]
    fn pump_half_close_waits_for_late_upstream_reply() {
        let (mut server, upstream) = loopback_pair();
        let (mut client, local) = loopback_pair();
        let server_job = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let n = server.read(&mut buf).expect("server read request");
            assert_eq!(&buf[..n], b"ping");
            // Сервер видит FIN от relay (shutdown_write), но сокет держит и
            // отвечает позже — классический TCP half-close.
            let mut extra = [0u8; 8];
            let eof = server.read(&mut extra).expect("server read eof");
            assert_eq!(eof, 0, "relay обязан послать upstream FIN при EOF клиента");
            std::thread::sleep(Duration::from_millis(300));
            server.write_all(b"pong-late").expect("server late reply");
        });
        let pump = std::thread::spawn(move || {
            pump(SharedTcp::new(local), SharedTcp::new(upstream))
        });
        client.write_all(b"ping").expect("client write");
        client.shutdown(std::net::Shutdown::Write).expect("client half-close");
        let mut reply = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            let n = client.read(&mut buf).expect("client read reply");
            if n == 0 { break; }
            reply.extend_from_slice(&buf[..n]);
        }
        assert_eq!(reply, b"pong-late", "поздний ответ после half-close потерян");
        let stats = pump.join().expect("pump thread");
        assert_eq!(stats.close_up, "eof");
        assert_eq!(stats.close_down, "eof");
        server_job.join().expect("server thread");
    }

    /// 12-ответ гейт шага 1 (blocked write): peer не читает, relay пишет в
    /// заполненное окно приёма. Честный контракт (эмпирически на Windows):
    /// shutdown(Both) НЕ будит заблокированного отправителя — текущий write()
    /// возвращается по SO_SNDTIMEO (RELAY_WRITE_TIMEOUT=2 с), и только там
    /// retry видит cancel. Поэтому потолок здесь 2 с + запас, а не <500 мс;
    /// <500 мс даёт противоположное (read) направление с poll 100 мс — оно
    /// покрыто pump_cancel_unblocks_silent_upstream_read и production-
    /// регрессом шага 5. Production stop дополнительно делает cancel+shutdown
    /// из registry — для blocked write это не ускоряет возврат, но не вредит.
    #[test]
    fn pump_cancel_unblocks_blocked_write() {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
        let (server_peer, upstream) = loopback_pair();
        let (client, local) = loopback_pair();
        let cancelled = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancelled);
        let local = SharedTcp::new(local);
        let upstream = SharedTcp::new(upstream);
        let local_clone = local.clone();
        let upstream_clone = upstream.clone();
        let pump = std::thread::spawn(move || {
            pump_with_cancel(local, upstream, move || flag.load(AtomicOrdering::SeqCst))
        });
        let writer_flag = Arc::clone(&cancelled);
        let mut c = client;
        let writer = std::thread::spawn(move || {
            let chunk = [7u8; 8192];
            while !writer_flag.load(AtomicOrdering::SeqCst) {
                if c.write_all(&chunk).is_err() { break; }
            }
        });
        // Буферы заполнены, relay заблокирован внутри write().
        std::thread::sleep(Duration::from_millis(400));
        let started = std::time::Instant::now();
        cancelled.store(true, AtomicOrdering::SeqCst);
        // Production stop делает ещё и shutdown обеих сторон (registry).
        let _ = crate::app_socks::RelayStream::shutdown_both(&local_clone);
        let _ = crate::app_socks::RelayStream::shutdown_both(&upstream_clone);
        let stats = pump.join().expect("pump thread");
        assert!(
            started.elapsed() < RELAY_WRITE_TIMEOUT + Duration::from_millis(500),
            "blocked write обязан выйти по SO_SNDTIMEO+cancel за ~2 с, прошло {:?} stats={:?}",
            started.elapsed(), stats
        );
        assert!(
            stats.close_up == CANCELLED_REASON || stats.close_down == CANCELLED_REASON,
            "одно из направлений обязано закрыться отменой: {:?}", stats
        );
        let _ = writer.join();
        drop(server_peer);
    }

    #[test]
    fn connect_target_passes_domain_atyp_without_local_dns() {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listener");
        let proxy_port = listener.local_addr().expect("addr").port();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept");
            let mut hello = [0u8; 3];
            conn.read_exact(&mut hello).expect("hello");
            assert_eq!(hello, [5, 1, 0]);
            conn.write_all(&[5, 0]).expect("method reply");
            let mut head = [0u8; 4];
            conn.read_exact(&mut head).expect("request head");
            assert_eq!(&head[..3], &[5, 1, 0]);
            assert_eq!(head[3], 3, "домен обязан уйти как ATYP=0x03");
            let mut len = [0u8; 1];
            conn.read_exact(&mut len).expect("domain len");
            let mut domain = vec![0u8; len[0] as usize];
            conn.read_exact(&mut domain).expect("domain");
            assert_eq!(domain, b"example.org");
            let mut port = [0u8; 2];
            conn.read_exact(&mut port).expect("port");
            assert_eq!(u16::from_be_bytes(port), 443);
            conn.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .expect("connect reply");
            // держим соединение, пока клиент не закроет
            let mut sink = [0u8; 1];
            let _ = conn.read(&mut sink);
        });
        let cancel = AtomicBool::new(false);
        let stream = connect_target_cancellable(
            &Target::Domain("example.org".into(), 443),
            proxy_port,
            ConnectTimeouts::combo(),
            &cancel,
        )
        .expect("domain connect");
        drop(stream);
        server.join().expect("mock server");
        assert!(!cancel.load(AtomicOrdering::SeqCst));
    }

    /// 12-ответ гейт шага 3 (SOCKS): локальный прокси принимает TCP и молчит
    /// на handshake; cancel обязан прервать ожидание <500 мс с маркером
    /// cancelled, а не ждать старых read=30с. Серверный сокет держится
    /// открытым до cleanup — иначе тест не доказывает отмену.
    #[test]
    fn socks_handshake_cancel_unblocks_silent_proxy() {
        use std::io::Read as _;
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("silent proxy listener");
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let server_job = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("proxy accept");
            let mut buf = [0u8; 64];
            let _ = conn.read(&mut buf); // hello прочитан; дальше молчим.
            let _ = conn.read(&mut buf); // Ждать shutdown клиента.
        });
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        let target = SocketAddr::from(([127, 0, 0, 1], 443));
        let port = proxy_addr.port();
        let handshake = std::thread::spawn(move || {
            connect_with_port_cancellable(target, port, &flag)
        });
        std::thread::sleep(Duration::from_millis(150));
        let started = std::time::Instant::now();
        cancel.store(true, AtomicOrdering::SeqCst);
        let result = handshake.join().expect("handshake thread");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "handshake cancel обязан <500 мс, прошло {:?}",
            started.elapsed(),
        );
        let error = result.expect_err("молчун не может завершить handshake");
        assert!(
            error.contains(SOCKS_CANCELLED),
            "ошибка обязана нести маркер отмены: {}",
            error,
        );
        server_job.join().expect("silent proxy thread");
    }
}