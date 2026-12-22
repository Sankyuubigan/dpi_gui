//! Прямые upstream-сокеты только из зарезервированных исходящих портов.
//!
//! Relay/SOCKS-listener сюда не входят. Свободные порты заняты reserve-сокетами,
//! чтобы другая программа не получила порт, обрабатываемый scoped winws.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, Socket, Type};

// Вне обычного Windows ephemeral range 49152..65535; 256 TCP + 256 UDP.
pub const SRC_PORT_START: u16 = 38100;
pub const SRC_PORT_END: u16 = 38355;

/// 11-ответ §2 п.3: общий бюджет одного DPI TCP CONNECT. Без него при
/// blackhole-target релей мог крутить до 256 попыток × 5 с (~21 минута).
const TCP_CONNECT_BUDGET: Duration = Duration::from_secs(10);
/// TIME_WAIT живёт примерно 60 с: после 10048 (tuple ещё в TIME_WAIT) слот
/// охлаждается 65 с и не считается свободным до ленивого повторного bind.
const TCP_TIME_WAIT_COOLDOWN: Duration = Duration::from_secs(65);
/// Без выделения SPI/winsock в старом интерфейсе: connect_timeout принимает
/// Duration; общий дедлайн в connect_tcp использует этот потолок.
const TCP_SINGLE_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);

/// Остаток бюджета на одну попытку `connect_timeout`. None = общий бюджет уже
/// исчерпан, перебор портов прекращается даже при наличии свободных портов.
fn remaining_attempt_timeout(started: Instant) -> Option<Duration> {
    let remaining = TCP_CONNECT_BUDGET.checked_sub(started.elapsed())?;
    if remaining.is_zero() { return None; }
    Some(remaining.min(TCP_SINGLE_ATTEMPT_TIMEOUT))
}

/// Шаг poll'а cancellable connect (12-ответ): отмена stop'ом видна ≤200 мс,
/// не дожидаясь connect_timeout целиком.
const CONNECT_POLL_STEP: Duration = Duration::from_millis(200);
/// Маркер отмены в тексте ошибки: вызывающие отличают stop от upstream-ошибки.
pub const CONNECT_CANCELLED: &str = "cancelled";

/// Неблокирующий connect на уже забинженном socket2::Socket с polling-ожиданием
/// завершения шагом ≤200 мс и проверкой cancellation между шагами. Завершение
/// connect на Windows приходит как POLLOUT|POLLERR|POLLHUP; реальный результат
/// читается через SO_ERROR (`take_error`). После успеха сокет возвращается в
/// blocking mode. На cancel сокет НЕ закрывается здесь — владелец решает порядок
/// drop(socket) → drop(lease), как и в прежнем connect_timeout-пути.
#[cfg(windows)]
fn connect_bounded_cancellable(
    socket: &Socket,
    target: SocketAddr,
    timeout: Duration,
    cancel: &AtomicBool,
) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{WSAPoll, WSAPOLLFD, POLLIN, POLLOUT, POLLERR, POLLHUP};
    socket.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    let result = (|| -> io::Result<()> {
        match socket.connect(&target.into()) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
        let mut pfd = WSAPOLLFD {
            fd: socket.as_raw_socket() as usize,
            events: (POLLIN | POLLOUT) as i16,
            revents: 0,
        };
        loop {
            if cancel.load(Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, CONNECT_CANCELLED));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connect {}: таймаут {:?}", target, timeout),
                ));
            }
            let step = CONNECT_POLL_STEP.min(deadline - now);
            let rc = unsafe { WSAPoll(&mut pfd, 1, step.as_millis() as i32) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            if rc == 0 { continue; }
            if pfd.revents & (POLLOUT | POLLERR | POLLHUP) as i16 != 0 {
                break;
            }
        }
        match socket.take_error()? {
            Some(e) => Err(e),
            None => Ok(()),
        }
    })();
    // Blocking mode нужен вызывающему в любом исходе (успех — TcpStream::from).
    let _ = socket.set_nonblocking(false);
    result
}

#[cfg(test)]
pub(crate) fn test_source_port_bounds() -> (u16, u16) {
    // Живой GUI на паре TCP+UDP резервирует весь production-пул. Тестовый
    // override не участвует в production binary (только cfg(test)), не меняет
    // winws-фильтр и не отключает ни одной проверки резервирования/владения.
    let start = std::env::var("DPI_GUI_TEST_SRC_PORT_START")
        .ok()
        .map(|v| v.parse::<u16>().expect("DPI_GUI_TEST_SRC_PORT_START: нужен номер порта"))
        .unwrap_or(SRC_PORT_START);
    assert!(start >= 1024, "тестовый пул не должен быть системным");
    let end = start
        .checked_add(SRC_PORT_END - SRC_PORT_START)
        .filter(|end| *end < 49152)
        .expect("тестовый DPI-пул должен заканчиваться ниже Windows ephemeral range");
    (start, end)
}

static POOL: LazyLock<Mutex<Option<SourcePortPool>>> = LazyLock::new(|| Mutex::new(None));
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
static TCP_LEASES: AtomicUsize = AtomicUsize::new(0);
static UDP_LEASES: AtomicUsize = AtomicUsize::new(0);

/// Тест-стенд голосовых проб (Этап 3, 02-ответ спеца): отдельный пул
/// `38400..=38415` (16 TCP + 16 UDP), чтобы пробы профиля не пересекались с
/// живым DPI-пулом `38100..=38355`. Пока `TEST_POOL_ACTIVE`, capture-фильтр
/// исключает и этот диапазон (иначе app_capture перехватил бы пробы).
pub const TEST_POOL_START: u16 = 38400;
pub const TEST_POOL_END: u16 = 38415;

static TEST_POOL: LazyLock<Mutex<Option<SourcePortPool>>> = LazyLock::new(|| Mutex::new(None));
static TEST_POOL_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Какой пул обслуживает lease/соединение. Возврат порта после Drop обязан
/// идти в СВОЙ пул: иначе тест-порт «повиснет» занятым до рестарта.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PoolKind {
    Live,
    Test,
}

impl PoolKind {
    fn slot(self) -> &'static Mutex<Option<SourcePortPool>> {
        match self {
            PoolKind::Live => &POOL,
            PoolKind::Test => &TEST_POOL,
        }
    }

    fn label(self) -> &'static str {
        match self {
            PoolKind::Live => "DPI",
            PoolKind::Test => "тест-стенда",
        }
    }
}

pub fn active_leases() -> (usize, usize) {
    (TCP_LEASES.load(Ordering::SeqCst), UDP_LEASES.load(Ordering::SeqCst))
}

#[derive(Default)]
struct ReservedPort {
    tcp: Option<Socket>,
    udp: Option<Socket>,
    /// После 10048 при возврате TCP lease: слот пуст и находится в TIME_WAIT
    /// до этого момента. None = не охлаждается; take_tcp_after лениво
    /// перебиндивает ПРОСРОЧЕННЫЕ слоты (≤4 за вызов, 11-ответ п.3).
    tcp_cooldown_until: Option<Instant>,
}

struct SourcePortPool {
    start: u16,
    end: u16,
    generation: u64,
    ports: BTreeMap<u16, ReservedPort>,
    /// Round-robin курсор для TCP-портов: следующий CONNECT не долбит всегда
    /// первый свободный порт (раньше 38100), а равномерно распределяет
    /// TIME_WAIT по всем 256 портам (≤4 conn/с = 60-секундное окно без повтора).
    next_tcp_port: u16,
    next_udp_port: u16,
}

impl SourcePortPool {
    fn reserve(start: u16, end: u16) -> Result<Self, String> {
        if start == 0 || end < start {
            return Err(format!("некорректный диапазон исходящих портов {}-{}", start, end));
        }
        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        let mut ports = BTreeMap::new();
        for port in start..=end {
            // При ошибке ранее созданные Socket закрываются обычным Drop.
            ports.insert(port, ReservedPort {
                tcp: Some(bound_socket(port, Type::STREAM, Protocol::TCP)?),
                udp: Some(bound_socket(port, Type::DGRAM, protocol_udp())?),
                tcp_cooldown_until: None,
            });
        }
        Ok(Self { start, end, generation, ports,
            next_tcp_port: start, next_udp_port: start })
    }

    fn advance_cursor(&self, taken: u16) -> u16 {
        if taken >= self.end { self.start } else { taken + 1 }
    }

    /// Ближайший порт по кругу от cursor, включая курсор, удовлетворяющий
    /// фильтрам `excluded` (уже испробованные в рамках одного connect_tcp).
    /// None = свободных портов нет (честное исчерпание, не порт 0).
    fn candidate_from_cursor(&self, cursor: u16, tcp: bool, excluded: &[u16]) -> Option<u16> {
        // Формируем «вращение» диапазона без аллокации: [cursor..end] + [start..cursor).
        (cursor..=self.end).find(|p| {
            !excluded.contains(p) && self.ports.get(p).is_some_and(|r| {
                if tcp { r.tcp.is_some() } else { r.udp.is_some() }
            })
        }).or_else(|| (self.start..cursor).find(|p| {
            !excluded.contains(p) && self.ports.get(p).is_some_and(|r| {
                if tcp { r.tcp.is_some() } else { r.udp.is_some() }
            })
        }))
    }

    /// Лениво вернуть просроченные cooldown-слоты (11-ответ п.3). Без этого
    /// после первого флапа слот оставался бы пустым навсегда — раньше баг
    /// с уменьшением пула. За один вызов не больше 4 rebind: нельзя держать
    /// pool mutex на неограниченном числе winsock-вызовов.
    fn rebind_cooled_down_tcp(&mut self) {
        let now = Instant::now();
        let expired: Vec<u16> = self.ports.iter()
            .filter_map(|(p, r)| {
                if r.tcp.is_none() && r.tcp_cooldown_until.is_some_and(|at| at <= now) {
                    Some(*p)
                } else { None }
            })
            .take(4)
            .collect();
        for port in expired {
            match bound_socket(port, Type::STREAM, Protocol::TCP) {
                Ok(socket) => {
                    if let Some(slot) = self.ports.get_mut(&port) {
                        slot.tcp = Some(socket);
                        slot.tcp_cooldown_until = None;
                    }
                }
                Err(e) => {
                    // TIME_WAIT продлился / порт занят чужим процессом:
                    // не помечаем слот вечно мёртвым, просто откладываем.
                    log::debug!("[DPI] lazy rebind TCP-порт {}: {}", port, e);
                    if let Some(slot) = self.ports.get_mut(&port) {
                        slot.tcp_cooldown_until = Some(Instant::now() + TCP_TIME_WAIT_COOLDOWN);
                    }
                }
            }
        }
    }

    fn take_tcp(&mut self) -> Result<(u16, u64, Socket), String> {
        self.take_tcp_after(&[])
    }

    /// Берёт следующий по round-robin TCP-порт, не входящий в `excluded`.
    /// `excluded` — испробованные в текущем connect_tcp порты из TIME_WAIT
    /// (10048): в одном вызове назначаем другой порт, в следующем — курсор уже
    /// продвинут, поэтому 28100-голова TIME_WAIT не возвращается (11-ответ п.3).
    fn take_tcp_after(
        &mut self,
        excluded: &[u16],
    ) -> Result<(u16, u64, Socket), String> {
        self.rebind_cooled_down_tcp();
        let candidate = self.candidate_from_cursor(self.next_tcp_port, true, excluded)
            .ok_or_else(|| self.exhausted("TCP"))?;
        self.next_tcp_port = self.advance_cursor(candidate);
        let socket = self.ports.get_mut(&candidate).and_then(|r| r.tcp.take())
            .ok_or_else(|| format!("TCP-порт {} исчез из пула DPI", candidate))?;
        Ok((candidate, self.generation, socket))
    }

    fn take_udp(&mut self) -> Result<(u16, u64, Socket), String> {
        let port = self.candidate_from_cursor(self.next_udp_port, false, &[])
            .ok_or_else(|| self.exhausted("UDP"))?;
        self.next_udp_port = self.advance_cursor(port);
        let socket = self.ports.get_mut(&port).and_then(|r| r.udp.take())
            .ok_or_else(|| format!("UDP-порт {} исчез из пула DPI", port))?;
        Ok((port, self.generation, socket))
    }

    fn exhausted(&self, proto: &str) -> String {
        format!(
            "свободные исходящие {}-порты DPI {}-{} закончились; случайный порт использован НЕ будет",
            proto, self.start, self.end
        )
    }

    fn free(&self) -> (usize, usize) {
        self.ports.values().fold((0, 0), |(tcp, udp), r| {
            (tcp + usize::from(r.tcp.is_some()), udp + usize::from(r.udp.is_some()))
        })
    }
}

fn protocol_udp() -> Protocol { Protocol::UDP }

fn bound_socket(port: u16, kind: Type, protocol: Protocol) -> Result<Socket, String> {
    let socket = Socket::new(Domain::IPV4, kind, Some(protocol))
        .map_err(|e| format!("DPI {} socket: {}", protocol_name(protocol), e))?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{setsockopt, SO_REUSEADDR, SOL_SOCKET};
        // В windows-sys 0.52 нет SO_EXCLUSIVEADDRUSE: C-заголовок даёт ~SO_REUSEADDR.
        const SO_EXCLUSIVEADDRUSE: i32 = !SO_REUSEADDR;
        let enabled: i32 = 1;
        let result = unsafe {
            setsockopt(
                socket.as_raw_socket() as usize, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
                (&enabled as *const i32).cast(), std::mem::size_of::<i32>() as i32,
            )
        };
        if result != 0 {
            return Err(format!(
                "DPI {}:{} SO_EXCLUSIVEADDRUSE: {}",
                protocol_name(protocol), port, io::Error::last_os_error(),
            ));
        }
    }
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())
        .map_err(|e| {
            // Структурированный маркер вместо разбора русской подстроки
            // (P2, 02-ответ спеца): вызывающий код отличает «адрес занят»
            // по константе, а не по тексту сообщения.
            let in_use = e.raw_os_error() == Some(WSAEADDRINUSE)
                || e.kind() == io::ErrorKind::AddrInUse;
            format!(
                "{}{}-порт DPI {} уже занят; безопасный запуск невозможен: {}",
                if in_use { ADDR_IN_USE_MARK } else { "" },
                protocol_name(protocol), port, e
            )
        })?;
    let actual = socket.local_addr()
        .map_err(|e| format!("DPI {}:{} local_addr: {}", protocol_name(protocol), port, e))?
        .as_socket().ok_or_else(|| format!("DPI {}:{} адрес не IPv4", protocol_name(protocol), port))?;
    if actual.port() != port {
        return Err(format!("DPI: запрошен порт {}, ОС выдала {}", port, actual.port()));
    }
    Ok(socket)
}

fn protocol_name(protocol: Protocol) -> &'static str {
    if protocol == Protocol::TCP { "TCP" } else { "UDP" }
}

fn with_pool_kind<T>(
    kind: PoolKind,
    f: impl FnOnce(&mut SourcePortPool) -> Result<T, String>,
) -> Result<T, String> {
    let mut guard = kind
        .slot()
        .lock()
        .map_err(|_| format!("пул {}-портов повреждён", kind.label()))?;
    let pool = guard
        .as_mut()
        .ok_or_else(|| format!("пул {}-портов не подготовлен", kind.label()))?;
    f(pool)
}

pub fn ensure_source_port_pool() -> Result<(), String> {
    let mut guard = POOL.lock().map_err(|_| "пул DPI-портов повреждён".to_string())?;
    if guard.is_none() {
        #[cfg(not(test))]
        let bounds = (SRC_PORT_START, SRC_PORT_END);
        #[cfg(test)]
        let bounds = test_source_port_bounds();
        *guard = Some(SourcePortPool::reserve(bounds.0, bounds.1)?);
    }
    Ok(())
}

/// Диапазон тест-стенда. В тестах можно сдвинуть env-переменной, чтобы
/// параллельные прогоны/живой GUI не конфликтовали на 38400.
fn test_pool_bounds() -> (u16, u16) {
    #[cfg(test)]
    {
        if let Ok(v) = std::env::var("DPI_GUI_TEST_STAND_PORT_START") {
            let start = v
                .parse::<u16>()
                .expect("DPI_GUI_TEST_STAND_PORT_START: нужен номер порта");
            assert!(start >= 1024, "тест-стенд не должен быть системным");
            let end = start
                .checked_add(TEST_POOL_END - TEST_POOL_START)
                .filter(|end| *end < 49152)
                .expect("тест-стенд должен заканчиваться ниже ephemeral range");
            return (start, end);
        }
    }
    (TEST_POOL_START, TEST_POOL_END)
}

/// Подготовить пул тест-стенда (идемпотентно). Занятый диапазон — честная
/// ошибка, без подмены production-пулом.
pub fn ensure_test_pool() -> Result<(), String> {
    let mut guard = TEST_POOL
        .lock()
        .map_err(|_| "пул тест-стенда повреждён".to_string())?;
    if guard.is_none() {
        let (start, end) = test_pool_bounds();
        *guard = Some(SourcePortPool::reserve(start, end)?);
    }
    TEST_POOL_ACTIVE.store(true, Ordering::SeqCst);
    Ok(())
}

/// Активен ли тест-стенд (capture-фильтр обязан исключать его порты).
pub fn test_pool_active() -> bool {
    TEST_POOL_ACTIVE.load(Ordering::SeqCst)
}

/// Освободить пул тест-стенда. Живые lease закроют свои сокеты при Drop;
/// возврат порта в уже снятый пул — no-op.
pub fn release_test_pool() {
    TEST_POOL_ACTIVE.store(false, Ordering::SeqCst);
    match TEST_POOL.lock() {
        Ok(mut guard) => *guard = None,
        Err(_) => log::warn!("[DPI] тест-пул: mutex повреждён при освобождении"),
    }
}

pub fn source_port_pool_is_active() -> bool {
    POOL.lock().map(|pool| pool.is_some()).unwrap_or(false)
}

pub fn source_pool_stats_json() -> serde_json::Value {
    let (tcp_leases, udp_leases) = active_leases();
    match POOL.lock() {
        Ok(guard) => match guard.as_ref() {
            Some(pool) => {
                let (free_tcp, free_udp) = pool.free();
                serde_json::json!({
                    "active": true, "generation": pool.generation,
                    "start": pool.start, "end": pool.end,
                    "free_tcp": free_tcp, "free_udp": free_udp,
                    "tcp_leases": tcp_leases, "udp_leases": udp_leases,
                })
            }
            None => serde_json::json!({
                "active": false, "start": SRC_PORT_START, "end": SRC_PORT_END,
                "free_tcp": 0, "free_udp": 0,
                "tcp_leases": tcp_leases, "udp_leases": udp_leases,
            }),
        },
        Err(_) => serde_json::json!({"active": false, "error": "пул DPI-портов повреждён"}),
    }
}

/// Вызывается владельцем DPI ПОСЛЕ остановки и bounded-join всех сессий.
pub fn release_source_port_pool() -> Result<(), String> {
    let mut guard = POOL.lock().map_err(|_| "нельзя освободить пул DPI: mutex повреждён".to_string())?;
    let (tcp, udp) = active_leases();
    if tcp != 0 || udp != 0 {
        return Err(format!(
            "DPI-пул сохранён: ещё активно TCP/UDP lease {}/{}; закройте сессии и повторите stop",
            tcp, udp
        ));
    }
    *guard = None;
    Ok(())
}

/// Только порты/направления, для исключения нашего egress из capture-фильтра.
pub fn port_range_filter() -> String {
    crate::packet_filter::direct_source_port_predicate(SRC_PORT_START, SRC_PORT_END).render()
}

/// Capture не должен повторно перехватывать direct-сокеты релея.
/// Протокол-группированное исключение: `render_negated()` режет весь outbound
/// (поле чужого протокола под `not` ложно) — см. `capture_source_port_exclusion_predicate`.
// Границы — те же, что резервирует/фильтрует пул: в тестах env-override
// (иначе фильтр исключает production-пул, а тесты едут с чужим диапазоном).
pub(crate) fn capture_source_port_exclusion() -> String {
    #[cfg(not(test))]
    let bounds = (SRC_PORT_START, SRC_PORT_END);
    #[cfg(test)]
    let bounds = test_source_port_bounds();
    crate::packet_filter::capture_source_port_exclusion_predicate(bounds.0, bounds.1).render()
}

/// Совместимое имя для capture-exclude; это НЕ полный --wf-raw.
pub fn windivert_filter() -> String { port_range_filter() }

fn public_address(field: &str) -> String {
    // wf-raw заменяет даже built-in --wf-filter-lan, поэтому явно исключаем
    // loopback и частные/Link-LAN подсети для конкретного направления.
    format!(
        "({f} < 10.0.0.0 or ({f} >= 11.0.0.0 and {f} < 127.0.0.0) or \
         ({f} >= 128.0.0.0 and {f} < 169.254.0.0) or \
         ({f} >= 169.255.0.0 and {f} < 172.16.0.0) or \
         ({f} >= 172.32.0.0 and {f} < 192.168.0.0) or {f} >= 192.169.0.0)",
        f = field
    )
}

/// Полный фильтр winws: destination-фильтры СЕКЦИЙ профиля при этом сохраняются.
pub fn windivert_raw_filter() -> String {
    #[cfg(not(test))]
    let (s, e) = (SRC_PORT_START, SRC_PORT_END);
    #[cfg(test)]
    let (s, e) = test_source_port_bounds();
    raw_filter_for(s, e)
}

/// Фильтр winws тест-стенда: тот же контур, но только порты 38400..=38415.
pub fn test_pool_filter() -> String {
    let (s, e) = test_pool_bounds();
    raw_filter_for(s, e)
}

/// Capture не должен перехватывать пробы тест-стенда (пока он активен).
pub(crate) fn capture_test_pool_exclusion() -> String {
    let (s, e) = test_pool_bounds();
    crate::packet_filter::capture_source_port_exclusion_predicate(s, e).render()
}

fn raw_filter_for(s: u16, e: u16) -> String {
    let outbound = format!(
        "(outbound and ((tcp.SrcPort >= {s} and tcp.SrcPort <= {e}) or (udp.SrcPort >= {s} and udp.SrcPort <= {e})))"
    );
    let inbound = format!(
        "(inbound and tcp and (tcp.Syn or tcp.Fin or tcp.Rst) and tcp.DstPort >= {s} and tcp.DstPort <= {e})"
    );
    format!(
        "!impostor and !loopback and (({outbound} and {remote_dst}) or ({inbound} and {remote_src}))",
        outbound = outbound,
        inbound = inbound,
        remote_dst = public_address("ip.DstAddr"),
        remote_src = public_address("ip.SrcAddr"),
    )
}

/// Лиз держит порт до окончательного Drop upstream-сокета. Новое поколение пула
/// никогда не получает чужой lease через pathological late Drop старой сессии.
struct TcpPortLease {
    socket: Option<Socket>,
    stream: Option<TcpStream>,
    source_port: u16,
    generation: u64,
    pool: PoolKind,
}

impl TcpPortLease {
    fn new(pool: PoolKind, socket: Socket, source_port: u16, generation: u64) -> Self {
        TCP_LEASES.fetch_add(1, Ordering::SeqCst);
        Self { socket: Some(socket), stream: None, source_port, generation, pool }
    }
}

impl Drop for TcpPortLease {
    fn drop(&mut self) {
        self.stream.take();
        self.socket.take();
        TCP_LEASES.fetch_sub(1, Ordering::SeqCst);
        replace_reservation(self.pool, self.source_port, self.generation, Type::STREAM, Protocol::TCP);
    }
}

pub struct DpiTcpStream {
    lease: Arc<TcpPortLease>,
}

impl std::fmt::Debug for DpiTcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DpiTcpStream")
    }
}

impl Deref for DpiTcpStream {
    type Target = TcpStream;
    fn deref(&self) -> &Self::Target {
        self.lease.stream.as_ref().expect("TCP stream жив до Drop")
    }
}

impl DpiTcpStream {
    pub fn try_clone_stream(&self) -> io::Result<Self> {
        Ok(Self { lease: Arc::clone(&self.lease) })
    }

    pub fn shutdown_write(&self) -> io::Result<()> { self.shutdown(std::net::Shutdown::Write) }
    pub fn shutdown_both(&self) -> io::Result<()> { self.shutdown(std::net::Shutdown::Both) }
    pub fn source_port(&self) -> u16 { self.lease.source_port }
}

impl Read for DpiTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> { (&**self).read(buf) }
}

impl Write for DpiTcpStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> { (&**self).write(buf) }
    fn flush(&mut self) -> io::Result<()> { (&**self).flush() }
}

/// Код ошибки «адрес уже занят» (WSAEADDRINUSE). На забинженном резервном
/// сокете connect возвращает его, когда конкретный 4-tuple
/// (local_ip:port → target) ещё живёт в TIME_WAIT после прошлого соединения.
pub(crate) const WSAEADDRINUSE: i32 = 10048;

/// Маркер структурированной ошибки «адрес уже занят» в строке `bound_socket`.
/// Проверять его, а не русский текст (P2, 02-ответ спеца).
pub(crate) const ADDR_IN_USE_MARK: &str = "[addr-in-use] ";

pub fn connect_tcp(target: SocketAddr) -> Result<DpiTcpStream, String> {
    connect_tcp_cancellable(target, &AtomicBool::new(false))
}

/// Cancellable-вариант (12-ответ): in-flight connect прерывается stop'ом с
/// шагом ≤200 мс. При отмене сокет закрывается ДО drop(lease) — тот же порядок,
/// что и при 10048: иначе резерв порта не вернётся.
pub fn connect_tcp_cancellable(
    target: SocketAddr,
    cancel: &AtomicBool,
) -> Result<DpiTcpStream, String> {
    connect_tcp_in(PoolKind::Live, target, cancel)
}

/// TCP через тест-пул (38400..=38415) — только для тест-стенда голосовых проб.
pub fn connect_tcp_test(target: SocketAddr) -> Result<DpiTcpStream, String> {
    connect_tcp_in(PoolKind::Test, target, &AtomicBool::new(false))
}

fn connect_tcp_in(
    pool_kind: PoolKind,
    target: SocketAddr,
    cancel: &AtomicBool,
) -> Result<DpiTcpStream, String> {
    if !target.is_ipv4() {
        return Err(format!("DPI direct pool IPv4-only, IPv6 {} не поддержан", target));
    }
    // Порт из TIME_WAIT (тот же local port → тот же target) нельзя переиспользовать:
    // connect на забинженном сокете отдаёт 10048. Раньше ошибка сразу уходила
    // вызывающему, lease при Drop пытался перебиндить ТОТ ЖЕ ещё открытый
    // сокет-кандидат (он оставался в lease.socket), снова ловил 10048 в
    // replace_reservation, и слот терялся. Теперь неудавшийся сокет сначала
    // закрывается явно, и только потом lease возвращает резерв; при 10048
    // connect_tcp пробует следующий свободный порт пула, исключая уже
    // испробованные в этом вызове (гарантированное завершение: не более
    // числа портов пула попыток).
    let mut excluded: Vec<u16> = Vec::new();
    let mut last_addr_in_use: Option<String> = None;
    let started = Instant::now();
    loop {
        // Общий deadline цикла (11-ответ п.3). Раньше blackhole-target мог
        // держать поток релея до 256×5с. Проверка ДО следующего take: если
        // бюджет истёк, возвращаем диагностику вместо ещё одного CONNECT.
        let Some(attempt_timeout) = remaining_attempt_timeout(started) else {
            return Err(format!(
                "DPI direct TCP {}: общий лимит 10 с исчерпан после {} попыток{}",
                target, excluded.len(),
                last_addr_in_use.map(|e| format!(", последний 10048: {}", e)).unwrap_or_default(),
            ));
        };
        let mut lease = with_pool_kind(pool_kind, |pool| {
            let (source_port, generation, socket) = pool.take_tcp_after(&excluded)?;
            // Регистрация lease происходит под pool mutex: release-счётчик
            // не может проскочить между take() и созданием guard.
            Ok(TcpPortLease::new(pool_kind, socket, source_port, generation))
        })
        .map_err(|e| {
            last_addr_in_use
                .take()
                .unwrap_or_else(|| e)
        })?;
        let source_port = lease.source_port;
        let socket = lease.socket.take().expect("TCP lease создан с reserve-сокетом");
        if cancel.load(Ordering::SeqCst) {
            drop(socket);
            drop(lease);
            return Err(format!("прямой TCP {} через DPI-порт {}: {}", target, source_port, CONNECT_CANCELLED));
        }
        match connect_bounded_cancellable(&socket, target, attempt_timeout, cancel) {
            Ok(()) => {
                lease.stream = Some(TcpStream::from(socket));
                let source = lease.stream.as_ref().expect("TCP записан")
                    .local_addr().map_err(|e| format!("DPI TCP local_addr после connect: {}", e))?.port();
                if source != source_port {
                    return Err(format!("DPI TCP: пул назначил {}, фактический порт {}", source_port, source));
                }
                let _ = lease.stream.as_ref().expect("TCP записан").set_nodelay(true);
                return Ok(DpiTcpStream { lease: Arc::new(lease) });
            }
            Err(e) => {
                let code = e.raw_os_error().unwrap_or(0);
                // Сначала закрыть неудавшийся сокет, иначе его ещё живой
                // descriptor мешает Drop-lease вернуть резерв того же порта.
                drop(socket);
                if code == WSAEADDRINUSE {
                    last_addr_in_use = Some(format!(
                        "прямой TCP {} через DPI-порт {}: {}", target, source_port, e
                    ));
                    excluded.push(source_port);
                    drop(lease);
                    continue;
                }
                drop(lease);
                return Err(format!("прямой TCP {} через DPI-порт {}: {}", target, source_port, e));
            }
        }
    }
}

struct UdpPortLease {
    socket: Option<UdpSocket>,
    source_port: u16,
    generation: u64,
    pool: PoolKind,
}

impl UdpPortLease {
    fn new(pool: PoolKind, socket: UdpSocket, source_port: u16, generation: u64) -> Self {
        UDP_LEASES.fetch_add(1, Ordering::SeqCst);
        Self { socket: Some(socket), source_port, generation, pool }
    }
}

impl Drop for UdpPortLease {
    fn drop(&mut self) {
        // Важен порядок: исходный UDP descriptor должен закрыться ДО нового
        // exclusive bind резерва. Иначе bind того же порта вернёт WSAEADDRINUSE.
        drop(self.socket.take());
        UDP_LEASES.fetch_sub(1, Ordering::SeqCst);
        replace_reservation(self.pool, self.source_port, self.generation, Type::DGRAM, Protocol::UDP);
    }
}

pub struct DpiUdpSocket {
    lease: Arc<UdpPortLease>,
}

impl Clone for DpiUdpSocket {
    fn clone(&self) -> Self { Self { lease: Arc::clone(&self.lease) } }
}

impl Deref for DpiUdpSocket {
    type Target = UdpSocket;
    fn deref(&self) -> &Self::Target { self.lease.socket.as_ref().expect("UDP socket жив до Drop") }
}

impl DpiUdpSocket {
    /// Совместно владеет одним дескриптором/портом, не создаёт неучтённые raw-копии.
    pub fn try_clone(&self) -> io::Result<Self> { Ok(self.clone()) }
    pub fn source_port(&self) -> u16 { self.lease.source_port }
}

#[cfg(windows)]
fn disable_udp_connection_reset(socket: &UdpSocket) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::WSAIoctl;
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    let enabled: u32 = 0;
    let mut returned: u32 = 0;
    let result = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize, SIO_UDP_CONNRESET,
            (&enabled as *const u32).cast(), std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(), 0, &mut returned,
            std::ptr::null_mut(), None,
        )
    };
    if result != 0 { return Err(io::Error::last_os_error()); }
    Ok(())
}

pub fn bind_udp() -> Result<DpiUdpSocket, String> {
    bind_udp_in(PoolKind::Live)
}

/// UDP через тест-пул (38400..=38415) — только для тест-стенда голосовых проб.
pub fn bind_udp_test() -> Result<DpiUdpSocket, String> {
    bind_udp_in(PoolKind::Test)
}

fn bind_udp_in(pool_kind: PoolKind) -> Result<DpiUdpSocket, String> {
    let lease = with_pool_kind(pool_kind, |pool| {
        let (source_port, generation, socket) = pool.take_udp()?;
        // Guard и активный счётчик создаются ДО возможной ошибки SIO/timeout,
        // ещё под pool mutex, чтобы release не проскочил перед владельцем.
        Ok(UdpPortLease::new(pool_kind, socket.into(), source_port, generation))
    })?;
    let socket = lease.socket.as_ref().expect("UDP lease создан с сокетом");
    #[cfg(windows)]
    disable_udp_connection_reset(socket)
        .map_err(|e| format!("DPI UDP SIO_UDP_CONNRESET=false: {}", e))?;
    socket.set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|e| format!("DPI UDP read timeout: {}", e))?;
    let actual = socket.local_addr()
        .map_err(|e| format!("DPI UDP local_addr: {}", e))?.port();
    if actual != lease.source_port {
        return Err(format!("DPI UDP: пул назначил {}, фактический порт {}", lease.source_port, actual));
    }
    Ok(DpiUdpSocket { lease: Arc::new(lease) })
}

fn replace_reservation(pool_kind: PoolKind, port: u16, generation: u64, kind: Type, protocol: Protocol) {
    // Не создаём объект в новом пуле и не возвращаем порт после Off/restart.
    let slot_mutex = pool_kind.slot();
    let current_matches = slot_mutex.lock().ok().map(|guard| {
        guard.as_ref().is_some_and(|pool| pool.generation == generation)
    }).unwrap_or(false);
    if !current_matches { return; }
    let replacement = match bound_socket(port, kind, protocol) {
        Ok(socket) => socket,
        Err(e) => {
            // TCP-порт после закрытия соединения живёт в TIME_WAIT ~60с:
            // exclusive bind в этот период получает 10048. Это НЕ потеря порта
            // навсегда, а временная недоступность: слот остаётся пустым, а
            // take_tcp_after пропустит его и возьмёт следующий свободный.
            // Раньше пустой слот снова был первым кандидатом — 10048 повторялся
            // на каждом CONNECT (живой инцидент 14.12, порт 38100).
            if protocol == Protocol::TCP
                && e.contains(ADDR_IN_USE_MARK)
            {
                log::debug!("[DPI] {}-порт {} в TIME_WAIT, временно недоступен: {}", protocol_name(protocol), port, e);
                // 11-ответ п.3: 65-секундный cooldown и ленивый rebind позже,
                // чтобы слот не терялся безвозвратно после ухода TIME_WAIT.
                if let Ok(mut guard) = slot_mutex.lock() {
                    if let Some(pool) = guard.as_mut().filter(|p| p.generation == generation) {
                        pool.ports.entry(port).or_default()
                            .tcp_cooldown_until = Some(Instant::now() + TCP_TIME_WAIT_COOLDOWN);
                    }
                }
            } else {
                log::warn!("[DPI] {}-порт {} не возвращён в pool: {}", protocol_name(protocol), port, e);
            }
            return;
        }
    };
    match slot_mutex.lock() {
        Ok(mut guard) => {
            if let Some(pool) = guard.as_mut().filter(|p| p.generation == generation) {
                let slot = pool.ports.entry(port).or_default();
                let target = if protocol == Protocol::TCP { &mut slot.tcp } else { &mut slot.udp };
                if target.is_none() {
                    *target = Some(replacement);
                } else {
                    log::warn!("[DPI] {}-порт {} уже занят при возврате lease", protocol_name(protocol), port);
                }
            }
        }
        Err(_) => log::error!("[DPI] освобождение {} {}: mutex повреждён", protocol_name(protocol), port),
    }
}

#[cfg(test)]
#[path = "dpi_direct_tests.rs"]
mod tests;
