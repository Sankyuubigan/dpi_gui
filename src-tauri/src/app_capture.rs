//! Ядро вкладки «Программы»: жизненный цикл NETWORK-перехватчика,
//! таблица redirect-флоу и gating `sc stop WinDivert`.
//!
//! Схема (решение спеца 29.11.26):
//!   WinDivert NETWORK (приоритет +1000, `not impostor`) →
//!   → локальный релей → SOCKS5 `127.0.0.1:7897` (mihomo).
//! Всё, что не совпало с правилом (и весь inbound от не-наших флоу),
//! реинжектится как есть. `Direct` — просто reinject.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

/// Один воркер transparent-релея (12-ответ Q3): владелец остановки обязан
/// отменять НЕ только accept-окно, но и уже идущий connect/pump. Поэтому
/// cancel доступен ДО upstream registration, а сам upstream публикуется
/// в слот сразу после connect — stop дёргает его shutdown точно так же,
/// как local. Callback вызывается вне mutex (клон из-под lock, I/O после).
impl std::fmt::Debug for RelayWorker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayWorker")
            .field("cancel", &self.cancel.load(Ordering::SeqCst))
            .field("has_job", &self.job.is_some())
            .finish_non_exhaustive()
    }
}

pub struct RelayWorker {
    pub cancel: Arc<AtomicBool>,
    pub local: Arc<TcpStream>,
    pub upstream_shutdown: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    pub job: Option<std::thread::JoinHandle<()>>,
}

impl RelayWorker {
    /// Worker без ещё-не-рождённого JoinHandle: публикуется в реестр ДО
    /// spawn, настоящий job подставляется после (см. serve).
    pub fn pending(local: Arc<TcpStream>, cancel: Arc<AtomicBool>) -> Self {
        Self {
            cancel,
            local,
            upstream_shutdown: Mutex::new(None),
            job: None,
        }
    }

    pub fn new(local: Arc<TcpStream>, job: std::thread::JoinHandle<()>) -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            local,
            upstream_shutdown: Mutex::new(None),
            job: Some(job),
        }
    }

    /// Отмена воркера: флаг всегда; local закрывается безусловно; upstream —
    /// если он уже зарегистрирован (окно connect закрыто флагом, не слотом).
    pub fn cancel_and_close(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        let _ = self.local.shutdown(std::net::Shutdown::Both);
        let callback = self.upstream_shutdown.lock().ok().and_then(|slot| slot.clone());
        if let Some(callback) = callback { callback(); }
    }

    /// Публикация upstream-shutdown после успешного connect; возвращает
    /// false, если воркер уже отменён (вызывающий НЕ стартует pump).
    pub fn register_upstream(&self, shutdown: Arc<dyn Fn() + Send + Sync>) -> bool {
        if self.cancel.load(Ordering::SeqCst) { return false; }
        if let Ok(mut slot) = self.upstream_shutdown.lock() {
            *slot = Some(shutdown);
        }
        !self.cancel.load(Ordering::SeqCst)
    }

    pub fn clear_upstream(&self) {
        if let Ok(mut slot) = self.upstream_shutdown.lock() { *slot = None; }
    }

    pub fn is_finished(&self) -> bool {
        // job=None = pending-публикация ДО spawn (serve): воркер ещё не
        // завершён — обязан считаться живым, иначе cleanup/stop могли бы
        // удалить запись до подстановки настоящего JoinHandle.
        self.job.as_ref().map(|job| job.is_finished()).unwrap_or(false)
    }
}

/// Порт релея. Диапазон 58000–58999 зарезервирован под per-process редирект;
/// v1 использует один слушатель на `RELAY_PORT`.
pub const RELAY_PORT: u16 = 58000;
/// Idle-таймаут записи таблицы (секунды). QUIC idle — 60–120 с.
pub const FLOW_IDLE_SECS: u64 = 120;

/// Ключ TCP/UDP-потока: proto, src_ip, src_port, dst_ip, dst_port.
pub type FlowKey = (u8, [u8; 4], u16, [u8; 4], u16);

/// Оригинальный клиент обязателен в записи: NAT отражает пакеты на адрес
/// сетевого адаптера, а не на универсальный 127.0.0.1.
#[derive(Debug, Clone)]
pub struct RelayFlow {
    pub client_ipv4: [u8; 4],
    pub local_port: u16,
    pub remote_ip: [u8; 4],
    pub remote_port: u16,
    pub channel: String,
    /// Basename exe-владельца потока (13-ответ §5.3): relay-close WARN должен
    /// называть приложение, а не только target — иначе по логу не понять,
    /// чей звонок/поток оборвался.
    pub exe: String,
    pub last_seen: Instant,
}

/// Политика обработки IPv6 для проксируемых приложений (11-ответ Q3:
/// Passthrough по умолчанию ничего не дропает; Suppress включается явно).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Policy {
    /// Дефолт: замер ipv6_exes, весь IPv6 пропускается как есть.
    Passthrough,
    /// Подавлять исходящий IPv6 ТОЛЬКО для процессов, совпавших с правилом
    /// активного IPv4-only канала (DPI/прокси), чтобы Happy Eyeballs ушёл в IPv4.
    SuppressForMatchedApps,
}

impl Default for Ipv6Policy {
    fn default() -> Self { Self::Passthrough }
}

impl Ipv6Policy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passthrough => "passthrough",
            Self::SuppressForMatchedApps => "suppress_for_matched_apps",
        }
    }
    fn as_u8(self) -> u8 {
        match self {
            Self::Passthrough => 0,
            Self::SuppressForMatchedApps => 1,
        }
    }
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::SuppressForMatchedApps,
            _ => Self::Passthrough,
        }
    }
    /// Разбор значения config.json: неизвестное/отсутствующее — безопасный
    /// дефолт Passthrough (никогда не включаем drop из-за опечатки).
    pub fn from_config_value(value: Option<&serde_json::Value>) -> Self {
        match value.and_then(|v| v.as_str()).map(|s| s.trim().to_ascii_lowercase()) {
            Some(ref s)
                if s == "suppress_for_matched_apps" || s == "suppressformatchedapps" =>
            {
                Self::SuppressForMatchedApps
            }
            _ => Self::Passthrough,
        }
    }
}

pub const CFG_IPV6_POLICY: &str = "ipv6_policy";

static IPV6_POLICY_CACHE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Текущая политика IPv6 (кэш в памяти — без чтения файла на каждом пакете).
pub fn current_ipv6_policy() -> Ipv6Policy {
    Ipv6Policy::from_u8(IPV6_POLICY_CACHE.load(Ordering::Relaxed))
}

pub fn set_ipv6_policy_all(policy: Ipv6Policy) {
    IPV6_POLICY_CACHE.store(policy.as_u8(), Ordering::Relaxed);
    for (_, st) in active_states() {
        st.set_ipv6_policy(policy);
    }
}

pub fn refresh_ipv6_policy_from_config() {
    let policy = match crate::config::read_config() {
        Ok(cfg) => {
            let raw = cfg.get(CFG_IPV6_POLICY).and_then(|v| v.as_str());
            let parsed = Ipv6Policy::from_config_value(cfg.get(CFG_IPV6_POLICY));
            if let Some(raw) = raw {
                let lowered = raw.trim().to_ascii_lowercase();
                if !lowered.is_empty()
                    && lowered != "passthrough"
                    && lowered != "suppress_for_matched_apps"
                    && lowered != "suppressformatchedapps"
                {
                    log::warn!(
                        "[AppRouting] неизвестный ipv6_policy={:?} — используется безопасный passthrough",
                        raw
                    );
                }
            }
            parsed
        }
        Err(_) => Ipv6Policy::Passthrough,
    };
    let changed = current_ipv6_policy() != policy;
    set_ipv6_policy_all(policy);
    if changed {
        log::info!("[AppRouting] ipv6_policy={}", policy.as_str());
    }
}

/// Владелец IPv6-пакета, атрибутированный по AF_INET6 (без повторного lookup).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv6Owner {
    pub pid: u32,
    /// Полный путь exe (нужен `app_routing::match_route`); None если путь недоступен.
    pub exe: Option<String>,
}

#[derive(Debug)]
pub struct CaptureState {
    pub running: AtomicBool,
    pub stop: AtomicBool,
    pub own_pid: u32,
    pub mihomo_pid: AtomicU32,
    pub mihomo_pids: Mutex<Vec<u32>>,
    pub relay_port: u16,
    /// Подтверждён ли фактический bind TCP-релея (ready-handshake, 23.12.26).
    pub tcp_running: AtomicBool,
    /// Подтверждён ли фактический bind/prepare UDP-релея.
    pub udp_running: AtomicBool,
    /// Причина, по которой UDP-релей не поднялся (bind 10048 и т.п.).
    pub udp_error: Mutex<Option<String>>,
    /// Владелец UDP relay-порта из IP Helper (для диагноза мёртвого PID).
    pub udp_owner: Mutex<Option<crate::port_owner::PortOwner>>,
    pub flows: Mutex<HashMap<FlowKey, RelayFlow>>,
    pub stats: Mutex<CaptureStats>,
    pub relay_connections: Mutex<HashMap<u64, RelayWorker>>,
    next_relay_id: AtomicU64,
    pending_flow_events: AtomicU32,
    summary_started: Mutex<Instant>,
    matched_example: Mutex<Option<(String, String)>>,
    /// Уже залогированные пары (exe_basename, канал) для first-match/first-reply.
    /// Bounded: после 64 элементов новые пары не логируются (07-Q1).
    first_logged: Mutex<std::collections::HashSet<(String, String)>>,
    /// Совпавшие-но-без-маршрута exe (09-Q4): ограниченный набор basename'ов
    /// (cap 32), печатается в flow-summary — видно, КАКИЕ программы летят мимо.
    unmatched_exes: Mutex<std::collections::HashSet<String>>,
    /// Число завершённых TCP relay-соединений (11-ответ §2 п.1) — bounded
    /// close-лог первых 16 + ошибок в app_tcp_relay::handle_connection.
    relay_closed: AtomicU64,
    /// Первые 16 пропусков owner_pid_missing с tuple (proto/sport/dst/dport),
    /// чтобы видеть ЧТО именно мимо (11-ответ §2 п.4) без лога на каждый пакет.
    owner_missing_samples: Mutex<Vec<String>>,
    /// IPv6-пакеты без атрибуции owner (exe basename), cap 16 (11-ответ Q3).
    unmatched_ipv6_exes: Mutex<std::collections::HashSet<String>>,
    /// IPv6-пакеты, где owner-PID не найден вовсе (H, 22-ответ): отдельно от
    /// exe-набора, чтобы не мусорить его строками «pid=17:…».
    ipv6_unresolved: Mutex<std::collections::HashSet<String>>,
    /// Короткий кэш атрибуции AF_INET6 по (proto,sport): полные таблицы TCP6/UDP6
    /// не опрашиваем на каждый IPv6-пакет одного потока (TTL 1с).
    /// Значение: (время, pid, полный путь exe).
    ipv6_owner_cache: Mutex<HashMap<(u8, u16), (Instant, Option<u32>, Option<String>)>>,
    /// Полные пути IPv6-владельцев (bounded 16) для честного `ipv6_split_risk`
    /// (сверка с активными правилами маршрутизации, включая Dir-правила).
    ipv6_exe_paths: Mutex<std::collections::HashSet<String>>,
    /// Кэш политики IPv6 (AtomicU8, без чтения config.json на пакет).
    ipv6_policy: std::sync::atomic::AtomicU8,
}

#[derive(Debug, Clone, Default)]
pub struct CaptureStats {
    pub passthrough: u64,
    pub redirected: u64,
    pub reinjected: u64,
    pub direct: u64,
    pub errors: u64,
    pub redirected_tcp: u64,
    pub redirected_udp: u64,
    pub relay_reply_tcp: u64,
    pub relay_reply_udp: u64,
    pub relay_unknown: u64,
    pub owner_pid_missing: u64,
    pub process_path_unavailable: u64,
    pub no_matching_route: u64,
    pub matched_route_tcp: u64,
    pub matched_route_udp: u64,
    pub ipv6_passthrough: u64,
    pub ipv6_suppressed: u64,
    pub parse_failure: u64,
    /// Тихие ветки (09-Q4): пакеты, отсечённые фильтром до разбора.
    pub pre_filter_impostor: u64,
    pub pre_filter_loopback: u64,
    /// Входящие не-релейные пакеты, пропущенные как есть.
    pub inbound_passthrough: u64,
    /// TCP-пакет середины потока без записи flow: реинжект как есть, НЕ в релей
    /// (11-ответ §2 п.4) — mid-stream redirect в 58001 Windows убивает RST.
    pub tcp_midstream_passthrough: u64,
    /// Отказы upstream: DPI connect_tcp / SOCKS CONNECT / UDP open/send
    /// (11-ответ Q10). Показывается в Panels рядом с matched_route/relay_reply.
    pub upstream_errors: u64,
    /// Отказы SOCKS5 UDP ASSOCIATE (13-ответ §5.4 п.5): mihomo-канал не поднял
    /// UDP-релей или датаграмма не ушла. >0 = голос Discord/QUIC через этот
    /// канал не работают — UI обязан сказать это явно, а не молчать.
    pub udp_associate_errors: u64,
}

impl CaptureState {
    pub fn new() -> Self { Self::new_with_port(RELAY_PORT) }

    pub fn new_with_port(relay_port: u16) -> Self {
        Self {
            running: AtomicBool::new(false), stop: AtomicBool::new(false),
            own_pid: std::process::id(), mihomo_pid: AtomicU32::new(0),
            mihomo_pids: Mutex::new(Vec::new()), relay_port,
            tcp_running: AtomicBool::new(false),
            udp_running: AtomicBool::new(false),
            udp_error: Mutex::new(None),
            udp_owner: Mutex::new(None),
            flows: Mutex::new(HashMap::new()), stats: Mutex::new(CaptureStats::default()),
            relay_connections: Mutex::new(HashMap::new()), next_relay_id: AtomicU64::new(1),
            pending_flow_events: AtomicU32::new(0), summary_started: Mutex::new(Instant::now()),
            matched_example: Mutex::new(None),
            first_logged: Mutex::new(std::collections::HashSet::new()),
            unmatched_exes: Mutex::new(std::collections::HashSet::new()),
            relay_closed: AtomicU64::new(0),
            owner_missing_samples: Mutex::new(Vec::new()),
            unmatched_ipv6_exes: Mutex::new(std::collections::HashSet::new()),
            ipv6_unresolved: Mutex::new(std::collections::HashSet::new()),
            ipv6_owner_cache: Mutex::new(HashMap::new()),
            ipv6_exe_paths: Mutex::new(std::collections::HashSet::new()),
            ipv6_policy: std::sync::atomic::AtomicU8::new(Ipv6Policy::Passthrough.as_u8()),
        }
    }

    pub fn ipv6_policy(&self) -> Ipv6Policy {
        Ipv6Policy::from_u8(self.ipv6_policy.load(Ordering::Relaxed))
    }

    pub fn set_ipv6_policy(&self, policy: Ipv6Policy) {
        self.ipv6_policy.store(policy.as_u8(), Ordering::Relaxed);
    }

    pub fn refresh_mihomo_pid(&self) {
        use sysinfo::{ProcessesToUpdate, System};
        let mut sys = System::new();
        sys.refresh_processes(ProcessesToUpdate::All, false);
        let mut pids: Vec<u32> = sys.processes().iter()
            .filter(|(_, p)| p.name().eq_ignore_ascii_case(crate::proxy_core::MIHOMO_EXE))
            .map(|(pid, _)| pid.as_u32()).collect();
        pids.sort_unstable();
        self.mihomo_pid.store(pids.first().copied().unwrap_or(0), Ordering::Relaxed);
        if let Ok(mut set) = self.mihomo_pids.lock() { *set = pids; }
    }

    pub fn is_own_process(&self, pid: u32) -> bool {
        pid == self.own_pid
            || (pid != 0 && pid == self.mihomo_pid.load(Ordering::Relaxed))
            || self.mihomo_pids.lock().map(|s| s.contains(&pid)).unwrap_or(false)
    }

    pub fn remember_flow(&self, key: FlowKey, local_port: u16, remote: (IpAddr, u16)) -> RelayFlow {
        self.remember_flow_ch(key, local_port, remote, String::new())
    }

    pub fn remember_flow_ch(
        &self, key: FlowKey, local_port: u16, remote: (IpAddr, u16), channel: String,
    ) -> RelayFlow {
        self.remember_flow_full(key, local_port, remote, channel, String::new())
    }

    /// Полная запись потока: канал + basename exe-владельца (для relay-close).
    pub fn remember_flow_full(
        &self, key: FlowKey, local_port: u16, remote: (IpAddr, u16), channel: String,
        exe: String,
    ) -> RelayFlow {
        let remote_port = remote.1;
        let IpAddr::V4(remote) = remote.0 else { return RelayFlow {
            client_ipv4: key.1, local_port, remote_ip: [0; 4], remote_port,
            channel, exe, last_seen: Instant::now(),
        }; };
        let flow = RelayFlow {
            client_ipv4: key.1, local_port, remote_ip: remote.octets(), remote_port,
            channel, exe, last_seen: Instant::now(),
        };
        if let Ok(mut map) = self.flows.lock() {
            let cutoff = Instant::now() - Duration::from_secs(FLOW_IDLE_SECS);
            map.retain(|_, v| v.last_seen > cutoff);
            map.insert(key, flow.clone());
        }
        flow
    }

    /// Точное соответствие TCP/UDP identity + remote endpoint. Особенно важно
    /// для одного Chromium UDP-сокета с STUN, QUIC и voice одновременно.
    ///
    /// ОГРАНИЧЕНИЕ NAT (P1, 02-ответ спеца): ключ строится по адресу/порту,
    /// которые видел перехватчик ДО NAT. Если пакет уже прошёл NAT (или
    /// приложение сменило локальный порт между записью и ответом), точного
    /// совпадения не будет — вызывающий код обязан иметь фолбэк
    /// (`find_by_client`), а не считать None фатальной ошибкой.
    pub fn find_exact_flow(
        &self, proto: u8, client_ip: [u8; 4], client_port: u16, remote_ip: [u8; 4],
    ) -> Option<RelayFlow> {
        // Помечаем найденный flow свежим (07-Q2): без этого долгая WS-сессия
        // молчащего клиента вымывается retain'ом, и ответы идут в relay_unknown.
        let mut map = self.flows.lock().ok()?;
        let key = map.keys()
            .filter(|key| key.0 == proto && key.1 == client_ip
                && key.2 == client_port && key.3 == remote_ip)
            .max_by_key(|key| map[key].last_seen).cloned()?;
        let flow = map.get_mut(&key)?;
        flow.last_seen = Instant::now();
        Some(flow.clone())
    }

    pub fn find_relay_reply(&self, proto: u8, client_ip: [u8; 4], client_port: u16, remote_ip: [u8; 4]) -> Option<RelayFlow> {
        self.find_exact_flow(proto, client_ip, client_port, remote_ip)
    }

    pub fn find_by_client(&self, proto: u8, client_ip: [u8; 4], client_port: u16) -> Option<RelayFlow> {
        self.flows.lock().ok()?.iter()
            .filter(|(key, _)| key.0 == proto && key.1 == client_ip && key.2 == client_port)
            .max_by_key(|(_, flow)| flow.last_seen).map(|(_, flow)| flow.clone())
    }

    pub fn touch_flow(&self, key: &FlowKey) -> Option<RelayFlow> {
        let mut map = self.flows.lock().ok()?;
        let flow = map.get_mut(key)?;
        flow.last_seen = Instant::now();
        Some(flow.clone())
    }

    pub fn has_flow(&self, key: &FlowKey) -> bool {
        self.flows.lock().map(|map| map.contains_key(key)).unwrap_or(false)
    }

    /// 11-ответ Q9: новый SYN для уже существующего TCP-ключа — сбросить flow:
    /// клиентский порт переиспользован после рестарта процесса (4-tuple тот
    /// же? порт клиента освобождён и выдан заново), старая запись вела бы на
    /// чужой/истёкший канал. Следующий owner-lookup создаст flow заново.
    pub fn remove_flow(&self, key: &FlowKey) -> Option<RelayFlow> {
        self.flows.lock().ok()?.remove(key)
    }

    /// Завершённые relay-соединения для bounded close-лога (11-ответ Q1).
    pub fn relay_closed_counter(&self) -> u64 {
        self.relay_closed.fetch_add(1, Ordering::Relaxed)
    }

    /// Первые 16 пропущенных owner-пакетов (счётчик + tuple), без шума в логе.
    pub fn note_owner_missing_sample(&self, proto: u8, sport: u16, dst: [u8; 4], dport: u16) {
        if let Ok(mut samples) = self.owner_missing_samples.lock() {
            if samples.len() < 16 {
                let text = format!(
                    "{}:{}->{}.{}.{}.{}:{}",
                    if proto == 6 { "tcp" } else { "udp" }, sport,
                    dst[0], dst[1], dst[2], dst[3], dport,
                );
                samples.push(text);
                // Отдельная точная запись в лог, bounded самим samples.len()<16.
                log::debug!("[AppRouting] owner_pid_missing sample #{} {}", samples.len(), samples.last().unwrap());
            }
        }
    }

    /// Атрибуция IPv6-владельца по AF_INET6 (11-ответ Q3 шаг 1): полные таблицы
    /// опрашиваются не чаще TTL=1с на (proto,sport); exe (basename) попадает в
    /// bounded-набор и flow-summary, а найденный владелец возвращается для
    /// решения suppress без повторного lookup.
    pub fn note_ipv6_packet(
        &self, proto: u8, sport: u16, src: [u8; 16], dport: u16, dst: [u8; 16],
    ) -> Option<Ipv6Owner> {
        let key = (proto, sport);
        let cached = self.ipv6_owner_cache.lock().ok()
            .and_then(|c| c.get(&key).cloned());
        let (pid, full_exe) = match cached {
            Some((at, pid, exe)) if at.elapsed() < Duration::from_secs(1) => (pid, exe),
            _ => {
                let pid = match proto {
                    6 => crate::process_owner::find_ipv6_pid(sport, src, dst, dport),
                    17 => crate::process_owner::find_udp_ipv6_pid(sport),
                    _ => None,
                };
                let exe = pid.and_then(crate::process_owner::exe_path_by_pid);
                if let Ok(mut c) = self.ipv6_owner_cache.lock() {
                    c.insert(key, (Instant::now(), pid, exe.clone()));
                    // Bounded кэш: у Vesktop десятки портов, не растим бесконечно.
                    if c.len() > 128 { c.clear(); }
                }
                (pid, exe)
            }
        };
        // H (22-ответ): метка протокола — tcp/udp, а не номер (раньше `pid={:?}`
        // печатал proto). Без PID — отдельный набор ipv6_unresolved, чтобы
        // ipv6_exes не забивался строками «pid=17:…».
        let p = if proto == 6 { "tcp" } else if proto == 17 { "udp" } else { "?" };
        match pid {
            Some(pid) => {
                let exe_display = full_exe.as_deref()
                    .map(|exe| exe.replace('/', "\\").rsplit('\\').next().unwrap_or("?").to_string())
                    .unwrap_or_else(|| format!("pid={}(no_path):{}:{}:{}", pid, p, sport, dport));
                if let Ok(mut set) = self.unmatched_ipv6_exes.lock() {
                    if set.len() < 16 || set.contains(&exe_display) { set.insert(exe_display); }
                }
                if let Some(full) = full_exe.as_ref() {
                    if let Ok(mut set) = self.ipv6_exe_paths.lock() {
                        if set.len() < 16 || set.contains(full) { set.insert(full.clone()); }
                    }
                }
                Some(Ipv6Owner { pid, exe: full_exe })
            }
            None => {
                let key = format!("no_pid:{}:{}:{}", p, sport, dport);
                if let Ok(mut set) = self.ipv6_unresolved.lock() {
                    if set.len() < 16 || set.contains(&key) { set.insert(key); }
                }
                None
            }
        }
    }

    /// Риск split-brain IPv4/IPv6: политика Passthrough, но среди реально
    /// замеченных IPv6-процессов есть тот, чей маршрут ведёт в активный
    /// не-Direct канал (его IPv6 уходит мимо DPI/прокси).
    pub fn ipv6_split_risk(&self) -> bool {
        if current_ipv6_policy() != Ipv6Policy::Passthrough { return false; }
        let paths: Vec<String> = self.ipv6_exe_paths.lock()
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        paths.iter().any(|exe| {
            crate::app_routing::match_route(exe)
                .is_some_and(|(_, route)| route.target != crate::app_routing::RouteTarget::Direct)
        })
    }

    pub fn unmatched_ipv6_exes(&self) -> Vec<String> {
        self.unmatched_ipv6_exes.lock().map(|set| {
            let mut v: Vec<String> = set.iter().cloned().collect();
            v.sort_unstable();
            v
        }).unwrap_or_default()
    }

    pub fn ipv6_unresolved(&self) -> Vec<String> {
        self.ipv6_unresolved.lock().map(|set| {
            let mut v: Vec<String> = set.iter().cloned().collect();
            v.sort_unstable();
            v
        }).unwrap_or_default()
    }

    fn owner_missing_suffix(&self) -> String {
        self.owner_missing_samples.lock().map(|samples| {
            if samples.is_empty() { String::new() }
            else { format!(" owner_miss_samples=[{}]", samples.join(",")) }
        }).unwrap_or_default()
    }

    fn ipv6_suffix(&self) -> String {
        let exes = self.unmatched_ipv6_exes();
        let unresolved = self.ipv6_unresolved();
        let mut out = String::new();
        if !exes.is_empty() { out.push_str(&format!(" ipv6_exes=[{}]", exes.join(","))); }
        if !unresolved.is_empty() { out.push_str(&format!(" ipv6_unresolved=[{}]", unresolved.join(","))); }
        out
    }

    /// Для UDP ответ с реального source создаёт exact reverse mapping; не
    /// подменяется условным primary destination одной клиентской identity.
    pub fn remember_udp_reply(&self, client: [u8; 4], client_port: u16, from: std::net::SocketAddr, channel: String) {
        if let IpAddr::V4(ip) = from.ip() {
            // local_port = РЕАЛЬНЫЙ порт клиента, не релея (07-Q2, баг №1).
            self.remember_flow_ch(
                (17, client, client_port, ip.octets(), from.port()),
                client_port, (IpAddr::V4(ip), from.port()), channel,
            );
        }
    }

    pub fn bump_stat<F: FnOnce(&mut CaptureStats)>(&self, f: F) {
        if let Ok(mut s) = self.stats.lock() { f(&mut s); }
    }

    /// Вызывается только на новых candidate/relay flows, не на каждом пакете.
    /// Один summary за 30 секунд или каждые 32 новых flow — без packet storm.
    pub fn note_flow(&self, reason: &str) { self.note_flow_with_route(reason, None, None); }

    /// Однократный лог первого события на пару (basename, канал), bounded 64
    /// (07-Q1). Возвращает true, если пара новая и её надо залогировать.
    pub(crate) fn note_first_once(&self, kind: &str, exe_basename: &str, channel: &str) -> bool {
        let key = (format!("{kind}:{exe_basename}"), channel.to_string());
        if let Ok(mut set) = self.first_logged.lock() {
            if set.len() >= 64 { return false; }
            return set.insert(key);
        }
        false
    }

    /// Печать накопленной summary принудительно (07-Q1: при stop канала и по
    /// таймеру). Сбрасывает pending-счётчик; только для диагностики, без payload.
    pub fn flush_flow_summary(&self) {
        let remaining = self.pending_flow_events.swap(0, Ordering::Relaxed);
        if let Ok(mut at) = self.summary_started.lock() { *at = Instant::now(); }
        let s = self.stats.lock().map(|s| s.clone()).unwrap_or_default();
        let example = self.matched_example.lock().ok().and_then(|e| e.clone())
            .map(|(exe, channel)| format!(" example={} channel={}", exe, channel)).unwrap_or_default();
        let unmatched = self.unmatched_exes.lock().map(|set| {
            if set.is_empty() { String::new() } else {
                let mut v: Vec<&str> = set.iter().map(|s| s.as_str()).collect();
                v.sort_unstable();
                format!(" unmatched_exes=[{}]", v.join(","))
            }
        }).unwrap_or_default();
        log::info!(
            "[AppRouting] flow-summary(flush) new_events={} owner_pid_missing={} process_path_unavailable={} no_matching_route={} matched_route_tcp={} matched_route_udp={} ipv6_passthrough={} ipv6_suppressed={} parse_failure={} relay_unknown={} redirected_tcp={} redirected_udp={} relay_reply_tcp={} relay_reply_udp={} pre_filter_impostor={} pre_filter_loopback={} inbound_passthrough={} tcp_midstream={} upstream_errors={}{}{}{}{}",
            remaining, s.owner_pid_missing, s.process_path_unavailable, s.no_matching_route,
            s.matched_route_tcp, s.matched_route_udp, s.ipv6_passthrough, s.ipv6_suppressed,
            s.parse_failure, s.relay_unknown, s.redirected_tcp, s.redirected_udp,
            s.relay_reply_tcp, s.relay_reply_udp, s.pre_filter_impostor,
            s.pre_filter_loopback, s.inbound_passthrough, s.tcp_midstream_passthrough,
            s.upstream_errors, self.owner_missing_suffix(), self.ipv6_suffix(), example,
            unmatched,
        );
    }

    pub fn note_flow_with_route(&self, reason: &str, exe: Option<&str>, channel: Option<&str>) {
        // Unmatched-набор (09-Q4): exe без маршрута, bounded 32, basename only.
        if reason == "no_matching_route" {
            if let Some(exe) = exe {
                let basename = exe.replace('/', "\\")
                    .rsplit('\\').next().unwrap_or(exe).to_string();
                if let Ok(mut set) = self.unmatched_exes.lock() {
                    if set.len() < 32 { set.insert(basename); }
                }
            }
        }
        if let (Some(exe), Some(channel)) = (exe, channel) {
            let basename = exe.replace('/', "\\").rsplit('\\').next().unwrap_or(exe).to_string();
            if let Ok(mut slot) = self.matched_example.lock() { *slot = Some((basename.clone(), channel.to_string())); }
            // Первый матч приложения на канал — сразу в лог (07-Q1): без этого
            // при падении Vesktop за 2–3с summary-порог не достигается и лог пуст.
            if reason.starts_with("matched_route")
                && self.note_first_once("first-match", &basename, channel) {
                log::info!("[AppRouting] first-match exe={} channel={} proto={}",
                    basename, channel, if reason.ends_with("tcp") { "tcp" } else { "udp" });
            }
        }
        self.bump_stat(|s| match reason {
            "owner_pid_missing" => s.owner_pid_missing = s.owner_pid_missing.saturating_add(1),
            "process_path_unavailable" => s.process_path_unavailable = s.process_path_unavailable.saturating_add(1),
            "no_matching_route" => s.no_matching_route = s.no_matching_route.saturating_add(1),
            "matched_route_tcp" => s.matched_route_tcp = s.matched_route_tcp.saturating_add(1),
            "matched_route_udp" => s.matched_route_udp = s.matched_route_udp.saturating_add(1),
            "ipv6_passthrough" => s.ipv6_passthrough = s.ipv6_passthrough.saturating_add(1),
            "parse_failure" => s.parse_failure = s.parse_failure.saturating_add(1),
            "relay_unknown" => s.relay_unknown = s.relay_unknown.saturating_add(1),
            "pre_filter_impostor" => s.pre_filter_impostor = s.pre_filter_impostor.saturating_add(1),
            "pre_filter_loopback" => s.pre_filter_loopback = s.pre_filter_loopback.saturating_add(1),
            "inbound_passthrough" => s.inbound_passthrough = s.inbound_passthrough.saturating_add(1),
            "tcp_midstream_passthrough" => s.tcp_midstream_passthrough = s.tcp_midstream_passthrough.saturating_add(1),
            _ => {}
        });
        let count = self.pending_flow_events.fetch_add(1, Ordering::Relaxed) + 1;
        let elapsed = self.summary_started.lock().map(|at| at.elapsed()).unwrap_or(Duration::from_secs(30));
        // G (22-ответ): строгий рейт-лимит 60с — summary съедало лог
        // (наблюдение: 4900/4999 строк за 11 минут). Уровень остаётся INFO:
        // при LevelFilter::Info DEBUG-строки в файл не попадают вообще.
        if elapsed < Duration::from_secs(60) || count == 0 { return; }
        let remaining = self.pending_flow_events.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |_| Some(0)).unwrap_or(count);
        if let Ok(mut at) = self.summary_started.lock() { *at = Instant::now(); }
        let s = self.stats.lock().map(|s| s.clone()).unwrap_or_default();
        let example = self.matched_example.lock().ok().and_then(|e| e.clone())
            .map(|(exe, channel)| format!(" example={} channel={}", exe, channel)).unwrap_or_default();
        let unmatched = self.unmatched_exes.lock().map(|set| {
            if set.is_empty() { String::new() } else {
                let mut v: Vec<&str> = set.iter().map(|s| s.as_str()).collect();
                v.sort_unstable();
                format!(" unmatched_exes=[{}]", v.join(","))
            }
        }).unwrap_or_default();
        log::info!(
            "[AppRouting] flow-summary new_events={} owner_pid_missing={} process_path_unavailable={} no_matching_route={} matched_route_tcp={} matched_route_udp={} ipv6_passthrough={} ipv6_suppressed={} parse_failure={} relay_unknown={} redirected_tcp={} redirected_udp={} relay_reply_tcp={} relay_reply_udp={} pre_filter_impostor={} pre_filter_loopback={} inbound_passthrough={} tcp_midstream={} upstream_errors={}{}{}{}{}",
            remaining, s.owner_pid_missing, s.process_path_unavailable, s.no_matching_route,
            s.matched_route_tcp, s.matched_route_udp, s.ipv6_passthrough, s.ipv6_suppressed,
            s.parse_failure, s.relay_unknown, s.redirected_tcp, s.redirected_udp,
            s.relay_reply_tcp, s.relay_reply_udp, s.pre_filter_impostor,
            s.pre_filter_loopback, s.inbound_passthrough, s.tcp_midstream_passthrough,
            s.upstream_errors, self.owner_missing_suffix(), self.ipv6_suffix(), example,
            unmatched,
        );
    }

    pub fn stats_json(&self) -> serde_json::Value {
        let s = self.stats.lock().map(|g| g.clone()).unwrap_or_default();
        let flows = self.flows.lock().map(|g| g.len()).unwrap_or(0);
        let mut unmatched_exes = self.unmatched_exes.lock()
            .map(|set| set.iter().cloned().collect::<Vec<String>>()).unwrap_or_default();
        unmatched_exes.sort_unstable();
        let udp_error = self.udp_error.lock().ok().and_then(|g| g.clone());
        let udp_owner = self.udp_owner.lock().ok().and_then(|g| g.clone());
        let udp_owner_json = udp_owner
            .as_ref()
            .map(|o| serde_json::to_value(o).unwrap_or(serde_json::Value::Null))
            .unwrap_or(serde_json::Value::Null);
        serde_json::json!({
            "running": self.running.load(Ordering::Relaxed), "relay_port": self.relay_port,
            "tcp_running": self.tcp_running.load(Ordering::Relaxed),
            "udp_running": self.udp_running.load(Ordering::Relaxed),
            "udp_error": udp_error,
            "udp_owner": udp_owner_json,
            "flows": flows, "passthrough": s.passthrough, "redirected": s.redirected,
            "reinjected": s.reinjected, "direct": s.direct, "errors": s.errors,
            "redirected_tcp": s.redirected_tcp, "redirected_udp": s.redirected_udp,
            "relay_reply_tcp": s.relay_reply_tcp, "relay_reply_udp": s.relay_reply_udp,
            "relay_unknown": s.relay_unknown, "owner_pid_missing": s.owner_pid_missing,
            "process_path_unavailable": s.process_path_unavailable,
            "no_matching_route": s.no_matching_route, "matched_route_tcp": s.matched_route_tcp,
            "matched_route_udp": s.matched_route_udp, "ipv6_passthrough": s.ipv6_passthrough,
            "ipv6_suppressed": s.ipv6_suppressed,
            "parse_failure": s.parse_failure,
            "pre_filter_impostor": s.pre_filter_impostor,
            "pre_filter_loopback": s.pre_filter_loopback,
            "inbound_passthrough": s.inbound_passthrough,
            "tcp_midstream_passthrough": s.tcp_midstream_passthrough,
            "upstream_errors": s.upstream_errors,
            "udp_associate_errors": s.udp_associate_errors,
            "unmatched_exes": unmatched_exes,
            "unmatched_ipv6_exes": self.unmatched_ipv6_exes(),
            "ipv6_unresolved": self.ipv6_unresolved(),
        })
    }

    pub fn allocate_relay_id(&self) -> u64 { self.next_relay_id.fetch_add(1, Ordering::Relaxed) }

    /// Публикация upstream-shutdown воркера после connect (12-ответ).
    /// false = воркер уже отменён/отсутствует: pump НЕ запускать.
    pub fn register_relay_upstream(
        &self, id: u64, shutdown: Arc<dyn Fn() + Send + Sync>,
    ) -> bool {
        let jobs = match self.relay_connections.lock() { Ok(g) => g, Err(_) => return false };
        jobs.get(&id).map(|w| w.register_upstream(shutdown)).unwrap_or(false)
    }

    pub fn clear_relay_upstream(&self, id: u64) {
        if let Ok(jobs) = self.relay_connections.lock() {
            if let Some(worker) = jobs.get(&id) { worker.clear_upstream(); }
        }
    }

    pub fn relay_worker_cancel(&self, id: u64) -> Option<Arc<AtomicBool>> {
        self.relay_connections.lock().ok()
            .and_then(|jobs| jobs.get(&id).map(|w| Arc::clone(&w.cancel)))
    }

    pub fn finish_failed_relay_spawn(&self, id: u64) {
        let worker = self.relay_connections.lock().ok()
            .and_then(|mut jobs| jobs.remove(&id));
        if let Some(worker) = worker { worker.cancel_and_close(); }
    }

    /// Чистка завершённых TCP-воркеров (07-Q7): вызывается из accept-цикла.
    /// Guard в Drop воркера НЕ может удалить свой handle (is_finished на себе
    /// всегда false) — удаление делает владелец-поток, который join'ит finished.
    pub fn cleanup_finished_relays(&self) {
        let finished: Vec<RelayWorker> = {
            let mut jobs = match self.relay_connections.lock() { Ok(g) => g, Err(_) => return };
            let ids: Vec<u64> = jobs.iter()
                .filter(|(_, worker)| worker.is_finished())
                .map(|(id, _)| *id).collect();
            ids.into_iter().filter_map(|id| jobs.remove(&id)).collect()
        };
        for mut worker in finished {
            worker.clear_upstream();
            if let Some(job) = worker.job.take() {
                if job.join().is_err() { log::warn!("[AppRouting] TCP relay worker завершился panic"); }
            }
        }
    }

    /// Число ещё живых воркеров (12-ответ pending_workers): drain не завершён,
    /// пока реестр не пуст. Finished-воркеры НЕ учитываются — их добивает
    /// cleanup/stop-join; иначе status показывал бы pending на мёртвых.
    pub fn pending_relay_workers(&self) -> usize {
        self.relay_connections.lock()
            .map(|jobs| jobs.values().filter(|w| !w.is_finished()).count())
            .unwrap_or(0)
    }

    /// Отмена всех воркеров с bounded drain ≤2 с (12-ответ Q5). Недожившие
    /// записи ВОЗВРАЩАЮТСЯ в реестр и считаются ошибкой — вызывающий обязан
    /// показать stop_failed, а не освобождать пул. Accept-поток к этому
    /// моменту обязан быть остановлен (stop_channel_inner делает join ДО
    /// drain), поэтому новых записей после drain появляться не может.
    pub fn stop_relay_connections(&self) -> Result<(), String> {
        let drained: Vec<(u64, RelayWorker)> = self.relay_connections.lock()
            .map(|mut jobs| jobs.drain().map(|(id, w)| (id, w)).collect())
            .unwrap_or_default();
        for (_, worker) in &drained { worker.cancel_and_close(); }
        let deadline = Instant::now() + Duration::from_secs(2);
        while drained.iter().any(|(_, w)| !w.is_finished()) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut remaining = 0usize;
        if let Ok(mut pending) = self.relay_connections.lock() {
            for (id, mut worker) in drained {
                if worker.is_finished() {
                    worker.clear_upstream();
                    if let Some(job) = worker.job.take() {
                        if job.join().is_err() { log::warn!("[AppRouting] TCP relay worker завершился panic"); }
                    }
                } else {
                    remaining += 1;
                    pending.insert(id, worker);
                }
            }
        }
        if remaining > 0 {
            Err(format!("TCP relay workers ещё завершаются: {}", remaining))
        } else {
            Ok(())
        }
    }
}

/// Одно отражённое TCP-соединение. Stop закрывает реальный socket, а не просто
/// ждёт idle timeout. Handle никогда не join-ится из своего рабочего потока.
pub struct RelayConnectionGuard {
    state: Weak<CaptureState>, control: Arc<TcpStream>,
}

impl RelayConnectionGuard {
    pub fn new(state: Arc<CaptureState>, control: Arc<TcpStream>) -> Self {
        Self { state: Arc::downgrade(&state), control }
    }
    pub fn state_for_worker(&self) -> Option<Arc<CaptureState>> {
        self.state.upgrade()
    }
    pub fn close_stream(&self) {
        let _ = self.control.shutdown(std::net::Shutdown::Both);
    }
}

impl Drop for RelayConnectionGuard {
    fn drop(&mut self) {
        // Только shutdown control-стрима. Удаление/join JoinHandle из своего же
        // потока невозможно (07-Q7): handle удаляет accept-цикл через
        // cleanup_finished_relays(), а stop — через stop_relay_connections().
        let _ = self.control.shutdown(std::net::Shutdown::Both);
    }
}

/// Per-channel перехватчики (11.12.26): у КАЖДОГО канала свой CaptureState
/// (свой relay-порт, таблица флоу, статистика) и свой чекбокс в карточке.
/// NETWORK-хендл WinDivert — ОДИН общий диспетчер (`app_capture_loop::run`).
/// WinDivert допускает несколько хендлов с разными приоритетами; общий
/// диспетчер +1000 выбран чтобы не размножать таблицы и правила reinject.
/// Диспетчер жив, пока жив хотя бы один включённый релей канала.
/// BTreeMap, а не HashMap (P1, 02-ответ спеца): `active_states()` отдаёт
/// детерминированный порядок, и диспетчерские счётчики (`agg_state`) больше
/// не уезжают в случайный канал от итерации к итерации.
pub static CAPTURES: std::sync::LazyLock<Mutex<std::collections::BTreeMap<String, Arc<CaptureState>>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::BTreeMap::new()));

/// Поток релея канала (по одному на канал), чтобы `stop_channel` дождался
/// закрытия слушателя; диспетчер — отдельно (DISPATCH_THREAD).
static RELAY_THREADS: std::sync::LazyLock<Mutex<std::collections::HashMap<String, std::thread::JoinHandle<()>>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

/// Сериализует lifecycle перехвата (09-Q2): конкурентные start/stop каналов
/// не должны гонять ensure/stop диспетчера и таблицу CAPTURES по кругу.
/// Иерархия локов: CHANNEL_CONFIG_TX -> DPI_RUNTIME -> WINWS_LIFECYCLE ->
/// CAPTURE_LIFECYCLE. Публичные функции берут лок один раз и зовут *_inner
/// (Mutex не рекурсивен: start_persisted_except вызывает start_channel).
static CAPTURE_LIFECYCLE: Mutex<()> = Mutex::new(());

/// Здоровье диспетчер-потока (09-Q3): generation отличает потоки разных
/// сессий; ensure_dispatcher считает поток живым только при
/// !stopping && handle_open — зависший recv на закрытом хендле старой
/// генерации больше не маскируется одним лишь живым JoinHandle.
pub struct DispatcherHealth {
    pub generation: u64,
    pub stopping: AtomicBool,
    pub handle_open: AtomicBool,
    pub packets_seen: AtomicU64,
    /// first-packet-addr печатается один раз за сессию диспетчера (09-Q5).
    pub first_packet_logged: AtomicBool,
    /// Fail-open предохранитель (10-ответ Q6): подряд идущие ошибки
    /// WinDivertSend. Сброс на первой успешной отправке.
    pub consecutive_send_errors: AtomicU32,
    /// Подряд идущие критические коды (998/5/6): триггер fail-open раньше,
    /// чем общий порог из 16.
    pub critical_send_errors: AtomicU32,
    /// Последняя ошибка инжекта человеческим текстом — видна в UI, а не
    /// только в логе (10-ответ Q8).
    pub last_error: Mutex<Option<String>>,
    /// Rate-limit лога инжект-ошибок: 1-я сразу, далее ≤1/10с.
    pub send_log: Mutex<SendLogState>,
}

/// Состояние rate-limited лога ошибок WinDivertSend (10-ответ Q6).
#[derive(Debug, Default)]
pub struct SendLogState {
    pub last_logged_at: Option<Instant>,
    pub suppressed: u32,
}

/// Порог fail-open: серия ошибок инжекта подряд.
pub const SEND_FAIL_OPEN_THRESHOLD: u32 = 16;
/// Критические коды доступа/невалидности: fail-open уже после 3 подряд.
pub const SEND_CRITICAL_CODES: [u32; 3] = [998, 5, 6];
pub const SEND_CRITICAL_FAIL_OPEN_THRESHOLD: u32 = 3;

/// Записывает результат одной отправки в предохранитель диспетчера.
/// Возвращает true, если сработал fail-open (run() обязан выйти из цикла и
/// закрыть CaptureHandle — сеть Windows освобождается мгновенно).
pub fn note_send_result(
    health: &DispatcherHealth,
    result: &Result<(), crate::win_divert::WinDivertError>,
    context: &str,
) -> bool {
    match result {
        Ok(()) => {
            health.consecutive_send_errors.store(0, Ordering::Relaxed);
            health.critical_send_errors.store(0, Ordering::Relaxed);
            false
        }
        Err(e) => {
            let consecutive = health
                .consecutive_send_errors
                .fetch_add(1, Ordering::Relaxed)
                + 1;
            let critical = if SEND_CRITICAL_CODES.contains(&e.code) {
                health.critical_send_errors.fetch_add(1, Ordering::Relaxed) + 1
            } else {
                health.critical_send_errors.load(Ordering::Relaxed)
            };
            let message = format!("{context}: {e}");
            // Rate-limit: первая ошибка и далее не чаще раза в 10с, с числом
            // подавленных между записями (39k одинаковых WARN — инцидент 14.12).
            if let Ok(mut log_state) = health.send_log.lock() {
                let now = Instant::now();
                let due = log_state
                    .last_logged_at
                    .map(|t| now.duration_since(t) >= Duration::from_secs(10))
                    .unwrap_or(true);
                if due {
                    let suppressed = log_state.suppressed;
                    log_state.last_logged_at = Some(now);
                    log_state.suppressed = 0;
                    if suppressed > 0 {
                        log::warn!(
                            "[AppRouting] WinDivertSend: {message} (повторов подавлено: {suppressed})"
                        );
                    } else {
                        log::warn!("[AppRouting] WinDivertSend: {message}");
                    }
                } else {
                    log_state.suppressed = log_state.suppressed.saturating_add(1);
                }
            }
            if let Ok(mut slot) = health.last_error.lock() {
                *slot = Some(message);
            }
            let fail_open = consecutive >= SEND_FAIL_OPEN_THRESHOLD
                || critical >= SEND_CRITICAL_FAIL_OPEN_THRESHOLD;
            if fail_open {
                health.stopping.store(true, Ordering::SeqCst);
            }
            fail_open
        }
    }
}

impl DispatcherHealth {
    /// Fail-open сработал? (stopping выставлен предохранителем до выхода).
    pub fn send_failing_out(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
            && (self.consecutive_send_errors.load(Ordering::Relaxed)
                >= SEND_FAIL_OPEN_THRESHOLD
                || self.critical_send_errors.load(Ordering::Relaxed)
                    >= SEND_CRITICAL_FAIL_OPEN_THRESHOLD)
    }

    pub fn send_last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }
}

impl DispatcherHealth {
    fn new(generation: u64) -> Self {
        Self {
            generation,
            stopping: AtomicBool::new(false),
            handle_open: AtomicBool::new(false),
            packets_seen: AtomicU64::new(0),
            first_packet_logged: AtomicBool::new(false),
            consecutive_send_errors: AtomicU32::new(0),
            critical_send_errors: AtomicU32::new(0),
            last_error: Mutex::new(None),
            send_log: Mutex::new(SendLogState::default()),
        }
    }
}

static NEXT_DISPATCHER_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Snapshot raw для WinDivertShutdown живет рядом с JoinHandle и не переживает
/// владельца CaptureHandle: после завершения thread сначала join, потом take.
struct DispatcherThread {
    raw: usize,
    join: std::thread::JoinHandle<()>,
    health: Arc<DispatcherHealth>,
}
static DISPATCH_THREAD: Mutex<Option<DispatcherThread>> = Mutex::new(None);

fn dispatcher_is_alive(d: &DispatcherThread) -> bool {
    !d.join.is_finished()
        && !d.health.stopping.load(Ordering::SeqCst)
        && d.health.handle_open.load(Ordering::SeqCst)
}

/// Bounded join потока диспетчера: зависший recv не должен держать
/// DISPATCH_THREAD/CAPTURE_LIFECYCLE бесконечно.
fn join_bounded(join: std::thread::JoinHandle<()>, what: &str) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(2);
    while !join.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    if !join.is_finished() {
        return Err(format!("{}: поток не завершился за 2 секунды", what));
    }
    join.join().map_err(|_| format!("{}: поток завершился panic", what))
}

/// Relay-порт по стабильному слоту ячейки: RELAY_PORT + slot (0..31).
/// Канонические слоты 0..6 сохраняют прежние порты 58000..58006.
pub fn relay_port_for_slot(slot: u16) -> u16 {
    RELAY_PORT + slot.min(crate::channels::MAX_SLOTS - 1)
}

/// Relay-порт канала (ячейки): слот берётся из реестра channels.json.
pub fn relay_port_for(channel: &str) -> u16 {
    crate::channels::relay_port_of(channel)
}

/// Живой CaptureState канала (None = перехват канала выключен).
pub fn state_for(channel: &str) -> Option<Arc<CaptureState>> {
    CAPTURES.lock().ok().and_then(|m| m.get(channel).cloned())
}

/// Все включённые каналы перехвата (id + состояние) — диспетчеру и статусу.
pub fn active_states() -> Vec<(String, Arc<CaptureState>)> {
    CAPTURES
        .lock()
        .map(|m| m.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
        .unwrap_or_default()
}

fn relay_firewall_args(relay_port: u16) -> Result<Vec<(&'static str, Vec<String>)>, String> {
    let exe = std::env::current_exe().map_err(|e| format!("текущий exe: {}", e))?;
    let program = exe.to_string_lossy().into_owned();
    let mut groups = Vec::new();
    for protocol in ["TCP", "UDP"] {
        let name = format!(
            "{} per-app relay[{}] {}",
            crate::branding::APP_NAME, relay_port, protocol
        );
        groups.push((protocol, vec![
            "advfirewall".into(), "firewall".into(), "add".into(), "rule".into(),
            format!("name={name}"), "dir=in".into(), "action=allow".into(),
            format!("protocol={protocol}"), format!("program={program}"),
            format!("localport={relay_port}"), "profile=any".into(), "enable=yes".into(),
        ]));
    }
    Ok(groups)
}

/// Firewall scoped только на отражённые relay-пакеты (07-Q3). Раньше query по
/// ИМЕНИ принимался за «правило ок», включая правило от другой сборки/пути
/// exe — текущий бинарь молча блокировался. Теперь: delete по имени (ошибка
/// «нет такого правила» игнорируется), затем add строго для current_exe.
/// Сбой фиксируется честно в логе, но не маскирует relay локально (caller warn).
fn ensure_relay_firewall_rule(relay_port: u16) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        for (protocol, args) in relay_firewall_args(relay_port)? {
            let name = format!(
                "{} per-app relay[{relay_port}] {}",
                crate::branding::APP_NAME, protocol
            );
            let _ = std::process::Command::new("netsh.exe")
                .args(["advfirewall", "firewall", "delete", "rule", &format!("name={name}")])
                .creation_flags(0x08000000).output();
            let add = std::process::Command::new("netsh.exe").args(&args)
                .creation_flags(0x08000000).output()
                .map_err(|e| format!("netsh add {} rule: {}", protocol, e))?;
            if !add.status.success() {
                return Err(format!("netsh добавил {} правило: {}", protocol,
                    String::from_utf8_lossy(&add.stderr).trim()));
            }
        }
    }
    Ok(())
}

/// Запустить перехват КАНАЛА: свой релей (свой порт) + общий диспетчер, если
/// ещё не жив. Идемпотентно: повторный вызов при running — честный Ok(false).
/// Гейты: у канала есть включённые правила и его proxy-инстанс поднят —
/// иначе честная ошибка (UI покажет, релей впустую не крутим).
pub fn start_channel(channel: &str) -> Result<bool, String> {
    let _lifecycle = CAPTURE_LIFECYCLE.lock().map_err(|_| "capture lifecycle mutex повреждён".to_string())?;
    start_channel_inner(channel)
}

fn start_channel_inner(channel: &str) -> Result<bool, String> {
    if let Some(existing) = state_for(channel) {
        if existing.running.load(Ordering::Relaxed) {
            return Ok(false);
        }
        // Stopping/failed state ещё в CAPTURES (12-ответ): молча не заменять —
        // сначала честный повторный stop до чистого drain.
        let pending = existing.pending_relay_workers();
        if existing.stop.load(Ordering::Relaxed) || pending > 0 {
            return Err(format!(
                "перехват канала «{}» ещё останавливается (pending={}) — повтори старт после чистой остановки",
                channel, pending,
            ));
        }
    }
    if !crate::app_routing::has_enabled_rules_for(channel) {
        return Err(format!(
            "у канала «{}» нет включённых правил перехвата — добавь правило в карточке канала",
            channel
        ));
    }
    if channel == crate::channels::DPI {
        if !crate::process::is_winws_for_apps_running() {
            return Err("DPI-перехват требует scoped winws — включи канал и перехват через карточку DPI".into());
        }
        crate::dpi_direct::ensure_source_port_pool()?;
    } else if crate::proxy_core::instance_port(channel).is_none() {
        return Err(format!(
            "канал «{}» не включён как прокси — сначала включи канал, потом перехват",
            channel
        ));
    }
    let state = Arc::new(CaptureState::new_with_port(relay_port_for(channel)));
    state.running.store(true, Ordering::Relaxed);
    state.stop.store(false, Ordering::Relaxed);
    state.set_ipv6_policy(current_ipv6_policy());
    state.refresh_mihomo_pid();

    if let Err(error) = ensure_relay_firewall_rule(state.relay_port) {
        log::warn!("[AppRouting] firewall правило relay {} не установлено: {}", state.relay_port, error);
    }

    // Релей канала ДО диспетчера: иначе SYN придёт в никуда. ready-канал
    // подтверждает фактический bind: при 10048 старт канала — честная ошибка
    // с диагнозом владельца, а не «зелёный» перехват в пустоту (23.12.26).
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    let relay_state = Arc::clone(&state);
    let relay = std::thread::Builder::new()
        .name(format!("dpi-app-relay-{}", channel))
        .spawn(move || {
            if let Err(e) = crate::app_tcp_relay::serve(relay_state, Some(ready_tx)) {
                log::warn!("[AppRouting] релей остановлен: {}", e);
            }
        })
        .map_err(|e| format!("релей-тред канала «{}» не стартовал: {}", channel, e))?;
    match ready_rx.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            state.stop.store(true, Ordering::Relaxed);
            state.running.store(false, Ordering::Relaxed);
            state.tcp_running.store(false, Ordering::Relaxed);
            state.udp_running.store(false, Ordering::Relaxed);
            let _ = relay.join();
            return Err(format!("релей канала «{}» не запущен: {}", channel, e));
        }
        Err(_) => {
            state.stop.store(true, Ordering::Relaxed);
            state.running.store(false, Ordering::Relaxed);
            state.tcp_running.store(false, Ordering::Relaxed);
            state.udp_running.store(false, Ordering::Relaxed);
            let _ = relay.join();
            return Err(format!(
                "релей канала «{}» не подтвердил запуск за 5 с",
                channel
            ));
        }
    }

    if let Ok(mut m) = CAPTURES.lock() {
        m.insert(channel.to_string(), Arc::clone(&state));
    }
    if let Ok(mut m) = RELAY_THREADS.lock() {
        m.insert(channel.to_string(), relay);
    }
    if let Err(e) = ensure_dispatcher() {
        state.stop.store(true, Ordering::Relaxed);
        state.running.store(false, Ordering::Relaxed);
        if let Ok(mut captures) = CAPTURES.lock() { captures.remove(channel); }
        if let Ok(mut relay_threads) = RELAY_THREADS.lock() {
            if let Some(relay) = relay_threads.remove(channel) { let _ = relay.join(); }
        }
        if active_states().is_empty() {
            if let Err(stop_error) = stop_dispatcher() { log::warn!("[AppRouting] {}", stop_error); }
        }
        return Err(format!("NETWORK-диспетчер канала «{}» не запущен: {}", channel, e));
    }
    log::info!("[AppRouting] перехват канала «{}» запущен (релей порт {})", channel, state.relay_port);
    // Диагностика обхода канала: если системный PAC настроен, браузеры/Electron
    // могут ходить через 7897 мимо этого перехвата (07-Q1/Q5).
    match crate::pac_server::pac_configured() {
        Some(url) => log::info!("[AppRouting] системный PAC настроен: {} (приложения могут ходить мимо перехвата)", url),
        None => log::info!("[AppRouting] системный PAC: не настроен"),
    }
    Ok(true)
}

/// Поднять общий NETWORK-диспетчер, если не жив. Один хендл на всех —
/// см. комментарий у CAPTURES.
///
/// 09-Q3: поток считается живым только при !stopping && handle_open.
/// DispatcherThread кладётся в карту ТОЛЬКО после Ok(Ok(raw != 0)) —
/// раньше JoinHandle с raw=0 навсегда маскировал неудавшийся старт, а
/// та же проверка «guard.is_some()» пропускала висящий на мёртвом хендле
/// поток старой сессии.
fn ensure_dispatcher() -> Result<(), String> {
    let mut guard = DISPATCH_THREAD.lock().map_err(|_| "dispatcher mutex повреждён".to_string())?;
    if guard.as_ref().is_some_and(|d| !dispatcher_is_alive(d) && d.join.is_finished()) {
        if let Some(old) = guard.take() {
            if old.join.join().is_err() { log::warn!("[AppRouting] прежний NETWORK поток завершился panic"); }
        }
    }
    if guard.as_ref().is_some_and(|d| dispatcher_is_alive(d)) { return Ok(()); }
    // Поток жив, но health мёртв (stopping/handle закрыт): shutdown RECV по
    // raw снимку, bounded join, только потом новый поток.
    if let Some(old) = guard.take() {
        old.health.stopping.store(true, Ordering::SeqCst);
        if !old.join.is_finished() && old.raw != 0 {
            match crate::win_divert::get_sniff_syms() {
                Ok(syms) if !syms.shutdown_read(old.raw as *mut std::ffi::c_void) => {
                    log::warn!("[AppRouting] WinDivertShutdown(RECV) вернул false");
                }
                Err(e) => log::warn!("[AppRouting] WinDivertShutdown(RECV): {}", e),
                _ => {}
            }
        }
        if let Err(e) = join_bounded(old.join, "прежний NETWORK диспетчер") {
            log::warn!("[AppRouting] {}", e);
        }
    }

    let generation = NEXT_DISPATCHER_GENERATION.fetch_add(1, Ordering::Relaxed);
    let health = Arc::new(DispatcherHealth::new(generation));
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let thread_health = Arc::clone(&health);
    let join = std::thread::Builder::new()
        .name("dpi-app-capture".into())
        .spawn(move || {
            if let Err(e) = crate::app_capture_loop::run(thread_health, Some(ready_tx)) {
                log::warn!("[AppRouting] NETWORK-диспетчер остановлен: {}", e);
            }
        })
        .map_err(|e| format!("NETWORK-диспетчер не стартовал: {}", e))?;
    match ready_rx.recv_timeout(Duration::from_secs(2)) {
        Ok(Ok(raw)) if raw != 0 => {
            *guard = Some(DispatcherThread { raw, join, health });
            log::info!("[AppRouting] NETWORK-диспетчер generation={} поднят", generation);
            Ok(())
        }
        Ok(Ok(_)) => {
            if let Err(e) = join_bounded(join, "NETWORK диспетчер (raw=0)") { log::warn!("[AppRouting] {}", e); }
            Err("NETWORK-диспетчер: handle raw=0".into())
        }
        Ok(Err(e)) => {
            if let Err(je) = join_bounded(join, "NETWORK диспетчер") { log::warn!("[AppRouting] {}", je); }
            Err(e)
        }
        Err(e) => {
            health.stopping.store(true, Ordering::SeqCst);
            if let Err(je) = join_bounded(join, "NETWORK диспетчер") { log::warn!("[AppRouting] {}", je); }
            Err(format!("NETWORK-диспетчер: нет подтверждения открытия handle: {}", e))
        }
    }
}

/// stop_winws обязан закрыть все WinDivert-хендлы. Восстановить сохранённые
/// чекбоксы прокси-каналов после запуска нового winws (DPI запускает caller).
pub fn start_persisted_except(exclude: &str) {
    // Лок один раз (09-Q2): внутри — start_channel_inner, иначе deadlock.
    let _lifecycle = match CAPTURE_LIFECYCLE.lock() {
        Ok(g) => g,
        Err(e) => { log::warn!("[AppRouting] capture lifecycle mutex повреждён: {}", e); return; }
    };
    for channel in crate::channels::instance_ids(&crate::channels::load_state()) {
        if channel == exclude || !crate::channels::intercept_enabled(&channel) {
            continue;
        }
        if let Err(e) = start_channel_inner(&channel) {
            log::warn!("[AppRouting] не восстановить перехват «{}»: {}", channel, e);
        }
    }
}


/// Остановить перехват ОДНОГО канала. Общий диспетчер останавливается,
/// только когда ни одного активного канала не осталось. Возвращает честный
/// результат drain'а (12-ответ): недожившие workers — Err, а не молчаливый Ok.
pub fn stop_channel(channel: &str) -> Result<(), String> {
    let _lifecycle = CAPTURE_LIFECYCLE.lock()
        .map_err(|_| "capture lifecycle mutex повреждён".to_string())?;
    stop_channel_inner(channel)
}

fn stop_channel_inner(channel: &str) -> Result<(), String> {
    // State НЕ удаляем из CAPTURES до чистого drain (12-ответ Q5): пока
    // workers живы, state остаётся видимым owner'ом pending-записи, а
    // active_states() продолжает удерживать общий диспетчер.
    let state = state_for(channel);
    let Some(st) = state else { return Ok(()); };
    st.stop.store(true, Ordering::Relaxed);
    st.running.store(false, Ordering::Relaxed);
    st.tcp_running.store(false, Ordering::Relaxed);
    st.udp_running.store(false, Ordering::Relaxed);
    let mut errors: Vec<String> = Vec::new();

    // Сначала join accept-потока: новые записи в registry после этого
    // физически невозможны (insert выполняет только accept-поток). Окно
    // ≤250 мс: accept спит не больше 25 мс (WouldBlock) / 100 мс (Err).
    if let Ok(mut m) = RELAY_THREADS.lock() {
        if let Some(t) = m.remove(channel) {
            let deadline = Instant::now() + Duration::from_millis(250);
            while !t.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            if t.is_finished() {
                if t.join().is_err() {
                    errors.push(format!("relay «{}» завершился panic", channel));
                }
            } else {
                errors.push(format!("relay «{}» не завершился за 250 мс при остановке приёма", channel));
                m.insert(channel.to_string(), t);
            }
        }
    }

    // Финальная summary при остановке (07-Q1): иначе события последних
    // секунд (падений Vesktop) терялись, не достигая порога 32/30с.
    st.flush_flow_summary();
    if let Err(e) = st.stop_relay_connections() { errors.push(e); }

    // Диспетчер общий: гасим, только когда НИ ОДНА ячейка не running.
    // Сравнивать `id == channel` нельзя (22-ответ): недодренированный state
    // ДРУГОГО канала (running=false, но ещё в CAPTURES) навсегда держал бы
    // диспетчер живым — смотрим только флаг running, безотносительно id.
    if active_states()
        .iter()
        .all(|(_, s)| !s.running.load(Ordering::Relaxed))
    {
        if let Err(e) = stop_dispatcher() {
            log::warn!("[AppRouting] NETWORK-диспетчер ещё завершается: {}", e);
        }
    }
    if errors.is_empty() {
        if let Ok(mut m) = CAPTURES.lock() { m.remove(channel); }
        // Пул принадлежит DpiRuntime, а не чекбоксу transparent capture. Там его
        // освобождают только ПОСЛЕ закрытия SOCKS-сессий и bounded-join.
        log::info!("[AppRouting] перехват канала «{}» остановлен", channel);
        Ok(())
    } else {
        Err(format!("перехват канала «{}» не остановлен полностью: {}", channel, errors.join("; ")))
    }
}

fn stop_dispatcher() -> Result<(), String> {
    let mut guard = DISPATCH_THREAD.lock().map_err(|_| "dispatcher mutex повреждён".to_string())?;
    let Some(dispatch) = guard.as_ref() else { return Ok(()); };
    // Health (09-Q3): stopping виден потоку и ensure_dispatcher сразу.
    dispatch.health.stopping.store(true, Ordering::SeqCst);
    if !dispatch.join.is_finished() && dispatch.raw != 0 {
        // Snapshot существует, пока Option владеет живым JoinHandle. После
        // завершения thread raw не вызываем: сначала join, только потом take.
        match crate::win_divert::get_sniff_syms() {
            Ok(syms) if !syms.shutdown_read(dispatch.raw as *mut std::ffi::c_void) => {
                log::warn!("[AppRouting] WinDivertShutdown(RECV) вернул false");
            }
            Err(e) => log::warn!("[AppRouting] WinDivertShutdown(RECV): {}", e),
            _ => {}
        }
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while !dispatch.join.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    if !dispatch.join.is_finished() {
        return Err("NETWORK recv не завершился за 2 секунды".into());
    }
    let dispatch = guard.take().expect("dispatcher проверен выше");
    dispatch.join.join().map_err(|_| "NETWORK поток завершился panic".into())
}

/// ПОЛНАЯ остановка всех перехватчиков (stop_winws зовёт перед
/// `sc stop WinDivert`): все каналы + диспетчер, дождаться закрытия хендлов.
/// Только после этого `can_stop_windivert()` даст зелёный свет.
pub fn stop() {
    let _lifecycle = match CAPTURE_LIFECYCLE.lock() {
        Ok(g) => g,
        Err(e) => { log::warn!("[AppRouting] capture lifecycle mutex повреждён: {}", e); return; }
    };
    stop_inner();
}

fn stop_inner() {
    let channels: Vec<String> = CAPTURES
        .lock()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    let mut errors = Vec::new();
    for ch in channels {
        if let Err(e) = stop_channel_inner(&ch) { errors.push(e); }
    }
    if errors.is_empty() {
        if let Err(e) = stop_dispatcher() {
            log::warn!("[AppRouting] полное закрытие NETWORK не подтверждено: {}", e);
        }
        log::info!("[AppRouting] остановка перехватчиков запрошена");
    } else {
        log::warn!("[AppRouting] остановка перехватчиков не завершена: {}", errors.join("; "));
    }
}

/// Compat: старый вызов start() без канала = старт ПЕРВОГО канала с правилами
/// (легаси-вызовы). Новый UI зовёт start_channel(id) напрямую.
pub fn start() -> Result<bool, String> {
    let candidate = crate::channels::instance_ids(&crate::channels::load_state())
        .into_iter()
        .find(|id| {
            crate::channels::descriptor_of(id).is_some_and(|d| d.supports_intercept)
                && crate::app_routing::has_enabled_rules_for(id)
        });
    match candidate {
        Some(id) => start_channel(&id),
        None => Ok(false),
    }
}

/// Чистое решение suppress для одного IPv6-пакета (инъекция зависимостей —
/// тестируется без глобального config.json и живых сокетов).
fn suppress_decision(
    policy: Ipv6Policy,
    owner: &Ipv6Owner,
    is_own_pid: impl Fn(u32) -> bool,
    route_of: impl Fn(&str) -> Option<(crate::app_routing::RouteTarget, String)>,
    channel_running: impl Fn(&str) -> bool,
) -> bool {
    if policy != Ipv6Policy::SuppressForMatchedApps { return false; }
    if is_own_pid(owner.pid) { return false; }
    let Some(exe) = owner.exe.as_deref().filter(|s| !s.trim().is_empty()) else {
        return false;
    };
    let Some((target, channel)) = route_of(exe) else { return false; };
    if target == crate::app_routing::RouteTarget::Direct { return false; }
    if channel.is_empty() { return false; }
    channel_running(&channel)
}

/// Подавлять ли исходящий IPv6 данного владельца (условия 11-ответ Q3:
/// политика SuppressForMatchedApps; не own/mihomo; маршрут не Direct; канал
/// активен и running). Все остальные случаи — passthrough без изменений.
pub fn should_suppress_ipv6_with(
    policy: Ipv6Policy,
    active: &[(String, Arc<CaptureState>)],
    owner: &Ipv6Owner,
) -> bool {
    suppress_decision(
        policy,
        owner,
        |pid| active.iter().any(|(_, st)| st.is_own_process(pid)),
        |exe| crate::app_routing::match_route(exe)
            .map(|(_, route)| (route.target, route.channel)),
        |channel| state_for(channel).is_some_and(|s| s.running.load(Ordering::Relaxed)),
    )
}

pub fn should_suppress_ipv6(
    active: &[(String, Arc<CaptureState>)],
    owner: &Ipv6Owner,
) -> bool {
    should_suppress_ipv6_with(current_ipv6_policy(), active, owner)
}

/// Статус для UI: per-channel массив + суммарные поля (compat со старым фронтом:
/// running = хоть один канал активен, счётчики = сумма по каналам).
pub fn status_json() -> serde_json::Value {
    let states = active_states();
    let mut channels = Vec::new();
    let (mut tot_redir, mut tot_err, mut tot_reinj, mut tot_flow) = (0u64, 0u64, 0u64, 0usize);
    let mut tot_ipv6_suppressed = 0u64;
    let mut split_risk = false;
    for (id, st) in &states {
        let mut v = st.stats_json();
        let rules = crate::app_routing::rules_for_channel_count(id);
        if let Some(o) = v.as_object_mut() {
            o.insert("id".into(), serde_json::json!(id));
            o.insert("rules".into(), serde_json::json!(rules));
        }
        tot_redir += st.stats.lock().map(|g| g.redirected).unwrap_or(0);
        tot_err += st.stats.lock().map(|g| g.errors).unwrap_or(0);
        tot_reinj += st.stats.lock().map(|g| g.reinjected).unwrap_or(0);
        tot_flow += st.flows.lock().map(|g| g.len()).unwrap_or(0);
        tot_ipv6_suppressed += st.stats.lock().map(|g| g.ipv6_suppressed).unwrap_or(0);
        if st.ipv6_split_risk() { split_risk = true; }
        channels.push(v);
    }
    let running = channels.iter().any(|v| v.get("running").and_then(|r| r.as_bool()).unwrap_or(false));
    let any_tcp_running = channels.iter().any(|v| v.get("tcp_running").and_then(|r| r.as_bool()).unwrap_or(false));
    let all_udp_running = !channels.is_empty() && channels.iter().all(|v| v.get("udp_running").and_then(|r| r.as_bool()).unwrap_or(false));
    let first_udp_error = channels.iter().find_map(|v| v.get("udp_error").and_then(|e| e.as_str()).map(str::to_string));
    let first_udp_owner = channels.iter().find_map(|v| {
        v.get("udp_owner").filter(|o| !o.is_null()).cloned()
    });
    // Здоровье диспетчера (10-ответ Q8): живой поток ≠ флаг канала. Снимок из
    // DISPATCH_THREAD; без потока — alive=false, generation=0.
    let (dispatcher_alive, dispatcher_generation, packets_seen, last_error) = {
        let guard = DISPATCH_THREAD.lock();
        match guard {
            Ok(ref g) => match g.as_ref() {
                Some(d) => (
                    dispatcher_is_alive(d),
                    d.health.generation,
                    d.health.packets_seen.load(Ordering::Relaxed),
                    d.health.send_last_error(),
                ),
                None => (false, 0u64, 0u64, None),
            },
            Err(_) => (false, 0u64, 0u64, None),
        }
    };
    serde_json::json!({
        "running": running,
        "tcp_running": any_tcp_running,
        "udp_running": all_udp_running,
        "udp_error": first_udp_error,
        "udp_owner": first_udp_owner,
        "relay_port": RELAY_PORT,
        "flows": tot_flow,
        "passthrough": 0, "redirected": tot_redir,
        "reinjected": tot_reinj, "direct": 0, "errors": tot_err,
        "mihomo_pid": states.first().map(|(_, s)| s.mihomo_pid.load(Ordering::Relaxed)).unwrap_or(0),
        "rules": crate::app_routing::rules_total_count(),
        "channels": channels,
        "ipv6_policy": current_ipv6_policy().as_str(),
        "ipv6_suppressed": tot_ipv6_suppressed,
        "ipv6_split_risk": split_risk,
        "dispatcher_alive": dispatcher_alive,
        "dispatcher_generation": dispatcher_generation,
        "packets_seen": packets_seen,
        "last_error": last_error,
    })
}

/// Сколько WinDivert-хендлов приложения сейчас открыто. `sc stop WinDivert`
/// вызывается только когда счётчик == 0 (иначе STOP_PENDING — замечание спеца).
pub static WINDIVERT_HANDLES: AtomicU32 = AtomicU32::new(0);

/// Можно ли звать `sc stop WinDivert`: все хендлы закрыты.
pub fn can_stop_windivert() -> bool {
    WINDIVERT_HANDLES.load(Ordering::SeqCst) == 0
}

/// Фильтр NETWORK-хендла: только TCP/UDP, не impostor, без loopback и
/// служебных портов (наш релей, mihomo proxy/API, winws-фильтр не ломаем).
pub fn network_filter() -> String {
    let mut f = network_filter_for_pool_state(crate::dpi_direct::source_port_pool_is_active());
    // Тест-стенд голосовых проб (38400..=38415) — отдельный пул: пока он
    // активен, его пакеты не должны попадать в перехват программ, иначе
    // проба видит двойную обработку и врёт.
    if crate::dpi_direct::test_pool_active() {
        f.push_str(&format!(" and ({})", crate::dpi_direct::capture_test_pool_exclusion()));
    }
    f
}

pub(crate) fn network_filter_for_pool_state(pool_active: bool) -> String {
    // Мульти-инстанс: исключаем служебные порты ВСЕХ живых ядер (proxy+api
    // каждого канала), боевые 7897/9097 — всегда (сирота дорестартной GUI).
    let mut ports: Vec<u16> = vec![
        crate::proxy_core::PROXY_PORT,
        crate::proxy_core::API_PORT,
    ];
    for p in crate::proxy_core::live_service_ports() {
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    // 10-ответ Q5: ТОЛЬКО outbound. Inbound из интернета перехватчик не
    // обрабатывает вообще (relay-ответы тоже outbound от релея) — им незачем
    // покидать ядро: меньше нагрузки и весь входящий поток защищён от потерь.
    let mut f = String::from("outbound and (tcp or udp) and not impostor and not loopback");
    for p in &ports {
        // НЕ плоский `and tcp.X != p and udp.X != p`: WinDivert-поле чужого
        // протокола ложно, поэтому конъюнкт tcp∧udp ложен для КАЖДОГО пакета
        // (живой зонд 14.12: наш фильтр = 0 пакетов, `tcp` = 580). Исключаем
        // порт внутри своей протокольной группы: packet_filter AST-рендер.
        let exclusion = crate::packet_filter::PacketPredicate::from_expression(
            crate::packet_filter::any_expr(vec![
                crate::packet_filter::all_expr(vec![
                    crate::packet_filter::test_expr("tcp"),
                    crate::packet_filter::test_expr(format!("tcp.DstPort != {}", p)),
                    crate::packet_filter::test_expr(format!("tcp.SrcPort != {}", p)),
                ]),
                crate::packet_filter::all_expr(vec![
                    crate::packet_filter::test_expr("udp"),
                    crate::packet_filter::test_expr(format!("udp.DstPort != {}", p)),
                    crate::packet_filter::test_expr(format!("udp.SrcPort != {}", p)),
                ]),
            ]),
        )
        .render();
        f.push_str(&format!(" and ({})", exclusion));
    }
    if pool_active {
        f.push_str(&format!(" and ({})", crate::dpi_direct::capture_source_port_exclusion()));
    }
    f
}

/// Приватный/loopback/link-local адрес — не трогаем (референс ProxiFyre).
pub fn is_lan_target(ip: [u8; 4]) -> bool {
    crate::app_packet::is_lan_or_special(ip)
}

/// Биндинг на всех локальных IPv4: WinDivert возвращает отражённый пакет
/// на ИСХОДНЫЙ адрес клиента, Windows не отправит fake 127.0.0.1 наружу.
pub fn relay_ip() -> [u8; 4] {
    Ipv4Addr::UNSPECIFIED.octets()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_excludes_service_ports_and_impostor() {
        let f = network_filter();
        assert!(f.contains("not impostor"));
        assert!(f.contains("7897"));
        assert!(f.contains("9097"));
    }

    #[test]
    fn scoped_pool_adds_atomic_exclusion_without_changing_capture_base() {
        let inactive = network_filter_for_pool_state(false);
        let active = network_filter_for_pool_state(true);
        for port in [crate::proxy_core::PROXY_PORT, crate::proxy_core::API_PORT] {
            let exclusion = format!(
                "((tcp and tcp.DstPort != {port} and tcp.SrcPort != {port}) or (udp and udp.DstPort != {port} and udp.SrcPort != {port}))"
            );
            assert!(inactive.contains(&exclusion), "{inactive}");
            assert!(active.contains(&exclusion), "{active}");
        }
        assert!(active.starts_with(&(inactive.clone() + " and ")), "{active}");
        assert!(active.ends_with(&format!("({})", crate::dpi_direct::capture_source_port_exclusion())));
        let (pool_s, pool_e) = crate::dpi_direct::test_source_port_bounds();
        assert!(!active.contains("not ("), "{active}");
        assert!(!active.contains("!("), "{active}");
        // 10-ответ Q5: outbound-only + протокол-группированное исключение пула
        // (НЕ render_negated: `not tcp.SrcPort >= ...` под чужим протоколом
        // режет весь outbound — инцидент 14.12).
        assert!(active.starts_with("outbound and (tcp or udp) and not impostor and not loopback"), "{active}");
        assert!(!inactive.contains(&pool_s.to_string()), "{inactive}");
        assert!(active.contains(&format!("((tcp and (tcp.SrcPort < {pool_s} or tcp.SrcPort > {pool_e})) or (udp and (udp.SrcPort < {pool_s} or udp.SrcPort > {pool_e})))")), "{active}");
        assert!(!active.contains("not tcp.SrcPort >="), "{active}");
        assert!(!active.contains("not udp.SrcPort >="), "{active}");
        assert!(!active.contains("not tcp.Syn"), "{active}");
    }

    #[test]
    fn state_own_pid_is_self() {
        let s = CaptureState::new();
        assert!(s.is_own_process(std::process::id()));
        assert!(!s.is_own_process(std::process::id() + 12345));
    }

    #[test]
    fn firewall_args_are_scoped_to_relay_and_current_exe() {
        let args = relay_firewall_args(58001).expect("args");
        assert_eq!(args.len(), 2);
        let exe = std::env::current_exe().expect("exe").to_string_lossy().into_owned();
        for (protocol, values) in args {
            let text = values.join(" ");
            assert!(text.contains(&format!(
                "name={} per-app relay[58001] {}",
                crate::branding::APP_NAME, protocol
            )));
            assert!(text.contains(&format!("program={}", exe)));
            assert!(text.contains("localport=58001"));
            assert!(text.contains("dir=in action=allow"));
            assert!(!text.contains("remoteport="));
        }
    }

    #[test]
    fn remember_and_find_flow_by_local_port() {
        let s = CaptureState::new();
        let key: FlowKey = (6, [192, 168, 1, 5], 51000, [8, 8, 8, 8], 443);
        s.remember_flow(key, 58001, (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443));
        let (found_key, flow) = (key, s.find_exact_flow(6, key.1, key.2, key.3).unwrap());
        assert_eq!(found_key, key);
        assert_eq!(flow.remote_port, 443);
    }

    fn ipv6_owner(pid: u32, exe: Option<&str>) -> Ipv6Owner {
        Ipv6Owner { pid, exe: exe.map(String::from) }
    }

    #[test]
    fn ipv6_policy_default_is_passthrough_never_suppresses() {
        assert_eq!(Ipv6Policy::default(), Ipv6Policy::Passthrough);
        assert!(!suppress_decision(
            Ipv6Policy::Passthrough,
            &ipv6_owner(4242, Some("C:/Apps/vesktop.exe")),
            |_| false,
            |_| Some((crate::app_routing::RouteTarget::ActiveChannel, "paid-1".to_string())),
            |_| true,
        ));
        // Любое незнакомое/пустое значение конфига деградирует в passthrough.
        assert_eq!(Ipv6Policy::from_config_value(None), Ipv6Policy::Passthrough);
        assert_eq!(
            Ipv6Policy::from_config_value(Some(&serde_json::json!("bogus"))),
            Ipv6Policy::Passthrough
        );
    }

    #[test]
    fn suppress_only_matched_running_non_direct_non_own_process() {
        let policy = Ipv6Policy::SuppressForMatchedApps;
        let owner = ipv6_owner(4242, Some("C:/Apps/vesktop.exe"));
        let matched = |_: &str| Some((
            crate::app_routing::RouteTarget::ActiveChannel,
            "paid-1".to_string(),
        ));
        let running = |ch: &str| ch == "paid-1";
        assert!(suppress_decision(policy, &owner, |_| false, matched, running));
        // Direct-маршрут не подавляется.
        assert!(!suppress_decision(
            policy,
            &owner,
            |_| false,
            |_| Some((crate::app_routing::RouteTarget::Direct, String::new())),
            running,
        ));
        // Неизвестный процесс без правила не подавляется.
        assert!(!suppress_decision(policy, &owner, |_| false, |_| None, running));
        // Владелец без exe не подавляется.
        assert!(!suppress_decision(
            policy,
            &ipv6_owner(4242, None),
            |_| false,
            matched,
            running,
        ));
    }

    #[test]
    fn suppress_never_touches_own_pid_or_direct_or_stopped_channel() {
        let policy = Ipv6Policy::SuppressForMatchedApps;
        let owner = ipv6_owner(4242, Some("C:/Apps/vesktop.exe"));
        let matched = |_: &str| Some((
            crate::app_routing::RouteTarget::ActiveChannel,
            "paid-1".to_string(),
        ));
        // own_pid (наш процесс или mihomo) защищён всегда.
        assert!(!suppress_decision(policy, &owner, |pid| pid == 4242, matched, |_| true));
        // Остановленный канал — IPv6 не трогаем.
        assert!(!suppress_decision(policy, &owner, |_| false, matched, |_| false));
    }
}
