//! Ядро вкладки «Программы»: жизненный цикл NETWORK-перехватчика,
//! таблица redirect-флоу и gating `sc stop WinDivert`.
//!
//! Схема (решение спеца 29.11.26):
//!   WinDivert NETWORK (приоритет +1000, `not impostor`) →
//!   → локальный релей → SOCKS5 `127.0.0.1:7897` (mihomo).
//! Всё, что не совпало с правилом (и весь inbound от не-наших флоу),
//! реинжектится как есть. `Direct` — просто reinject.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Порт релея. Диапазон 58000–58999 зарезервирован под per-process редирект;
/// v1 использует один слушатель на `RELAY_PORT`.
pub const RELAY_PORT: u16 = 58000;
/// Idle-таймаут записи таблицы (секунды). QUIC idle — 60–120 с.
pub const FLOW_IDLE_SECS: u64 = 120;

/// Ключ TCP/UDP-потока: proto, src_ip, src_port, dst_ip, dst_port.
pub type FlowKey = (u8, [u8; 4], u16, [u8; 4], u16);

/// Запись о перенаправленном флоу. Обратный путь: пакеты от релея
/// (src=127.0.0.1:local_port → исходный источник) подменяются на
/// (remote_ip:remote_port → исходный источник) и инжектируются как inbound.
#[derive(Debug, Clone)]
pub struct RelayFlow {
    pub local_port: u16,
    pub remote_ip: [u8; 4],
    pub remote_port: u16,
    /// Канал правила, породившего флоу (мульти-инстанс): релею нужен ЕГО порт.
    pub channel: String,
    pub last_seen: Instant,
}

/// Разрешённый результат сопоставления пакета с правилом.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteDecision {
    /// Пакет не подпадает под активные правила — reinject без изменений.
    Passthrough,
    /// Правило `Direct` — честно reinject без изменений.
    Direct,
    /// Правило `ActiveChannel` — редирект в SOCKS5-релей.
    Proxy,
}

/// Разделяемое состояние перехватчика (один экземпляр на процесс).
#[derive(Debug)]
pub struct CaptureState {
    /// Держать ли NETWORK-хендл (есть активные правила и канал active).
    pub running: AtomicBool,
    /// Сигнал stop для recv-цикла.
    pub stop: AtomicBool,
    /// PIDы, которые никогда не редиректим.
    pub own_pid: u32,
    pub mihomo_pid: AtomicU32,
    /// Все PID процессов mihomo.exe (мульти-инстанс: по процессу на канал).
    pub mihomo_pids: Mutex<Vec<u32>>,
    /// Порт слушателя нашего TCP-релея.
    pub relay_port: u16,
    /// SYN-флоу, уже отправленные в релей: ключ → запись.
    pub flows: Mutex<HashMap<FlowKey, RelayFlow>>,
    /// Сколько пакетов реинжектировано / редиректнуто / дропнуто (для UI).
    pub stats: Mutex<CaptureStats>,
}

#[derive(Debug, Clone, Default)]
pub struct CaptureStats {
    pub passthrough: u64,
    pub redirected: u64,
    pub reinjected: u64,
    pub direct: u64,
    pub errors: u64,
}

impl CaptureState {
    pub fn new() -> Self {
        Self::new_with_port(RELAY_PORT)
    }

    pub fn new_with_port(relay_port: u16) -> Self {
        Self {
            running: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            own_pid: std::process::id(),
            mihomo_pid: AtomicU32::new(0),
            mihomo_pids: Mutex::new(Vec::new()),
            relay_port,
            flows: Mutex::new(HashMap::new()),
            stats: Mutex::new(CaptureStats::default()),
        }
    }

    /// Найти mihomo PID по имени процесса (грубый, но честный способ исключить
    /// его трафик без привязки к конкретному config-файлу).
    pub fn refresh_mihomo_pid(&self) {
        use sysinfo::{ProcessesToUpdate, System};
        let mut sys = System::new();
        sys.refresh_processes(ProcessesToUpdate::All, false);
        // Мульти-инстанс: mihomo-процессов может быть НЕСКОЛЬКО (по одному на
        // канал) — исключаем из захвата все. mihomo_pid (статус JSON) = первый.
        let mut pids: Vec<u32> = sys
            .processes()
            .iter()
            .filter(|(_, p)| p.name().eq_ignore_ascii_case(crate::proxy_core::MIHOMO_EXE))
            .map(|(pid, _)| pid.as_u32())
            .collect();
        pids.sort_unstable();
        self.mihomo_pid.store(pids.first().copied().unwrap_or(0), Ordering::Relaxed);
        if let Ok(mut set) = self.mihomo_pids.lock() {
            *set = pids;
        }
    }

    /// Наш ли это PID (или mihomo) — первая проверка в обработчике; иначе
    /// получим бесконечную петлю recv→send.
    pub fn is_own_process(&self, pid: u32) -> bool {
        if pid == self.own_pid {
            return true;
        }
        if pid != 0 && pid == self.mihomo_pid.load(Ordering::Relaxed) {
            return true;
        }
        self.mihomo_pids
            .lock()
            .map(|s| s.contains(&pid))
            .unwrap_or(false)
    }

    /// Запомнить/обновить redirect-флоу; старые (>120 с) вычищаем, чтобы не
    /// выжечь память и порты на QUIC.
    pub fn remember_flow(&self, key: FlowKey, local_port: u16, remote: (IpAddr, u16)) -> RelayFlow {
        self.remember_flow_ch(key, local_port, remote, String::new())
    }

    pub fn remember_flow_ch(
        &self,
        key: FlowKey,
        local_port: u16,
        remote: (IpAddr, u16),
        channel: String,
    ) -> RelayFlow {
        let remote_ip = match remote.0 {
            IpAddr::V4(v4) => v4.octets(),
            IpAddr::V6(_) => [0; 4], // v1: IPv6 не маршрутизируется
        };
        let flow = RelayFlow {
            local_port,
            remote_ip,
            remote_port: remote.1,
            channel,
            last_seen: Instant::now(),
        };
        if let Ok(mut map) = self.flows.lock() {
            let cutoff = Instant::now() - Duration::from_secs(FLOW_IDLE_SECS);
            map.retain(|_, v| v.last_seen > cutoff);
            map.insert(key, flow.clone());
        }
        flow
    }

    pub fn find_udp_by_client_port(&self, client_port: u16) -> Option<RelayFlow> {
        self.flows.lock().ok()?.iter()
            .filter(|(key, _)| key.0 == 17 && key.2 == client_port)
            .max_by_key(|(_, flow)| flow.last_seen)
            .map(|(_, flow)| flow.clone())
    }

    pub fn touch_flow(&self, key: &FlowKey) -> Option<RelayFlow> {
        let mut map = self.flows.lock().ok()?;
        let flow = map.get_mut(key)?;
        flow.last_seen = Instant::now();
        Some(flow.clone())
    }

    /// Найти redirect-флоу по локальному порту релея (обратный путь).
    pub fn find_by_local_port(&self, local_port: u16) -> Option<(FlowKey, RelayFlow)> {
        let map = self.flows.lock().ok()?;
        map.iter().find(|(_, v)| v.local_port == local_port)
            .map(|(k, v)| (*k, v.clone()))
    }

    /// Найти redirect-флоу по конечной точке клиента (обратный inbound-путь).
    /// Все флоу используют один relay-порт, поэтому одного local_port мало —
    /// обязательно сверяем IP и порт исходного клиента.
    pub fn find_by_client(&self, proto: u8, client_ip: [u8; 4], client_port: u16) -> Option<RelayFlow> {
        let map = self.flows.lock().ok()?;
        map.iter()
            .filter(|(k, _)| k.0 == proto && k.1 == client_ip && k.2 == client_port)
            .max_by_key(|(_, flow)| flow.last_seen)
            .map(|(_, v)| v.clone())
    }
    /// Найти конкретный флоу без обновления last_seen (диагностика/тесты).
    pub fn find_by_flow_key(&self, key: &FlowKey) -> Option<RelayFlow> {
        let map = self.flows.lock().ok()?;
        map.get(key).cloned()
    }

    pub fn bump_stat<F: FnOnce(&mut CaptureStats)>(&self, f: F) {
        if let Ok(mut s) = self.stats.lock() {
            f(&mut s);
        }
    }

    pub fn stats_json(&self) -> serde_json::Value {
        let s = self.stats.lock().map(|g| g.clone()).unwrap_or_default();
        let flows = self.flows.lock().map(|g| g.len()).unwrap_or(0);
        serde_json::json!({
            "running": self.running.load(Ordering::Relaxed),
            "relay_port": self.relay_port,
            "flows": flows,
            "passthrough": s.passthrough,
            "redirected": s.redirected,
            "reinjected": s.reinjected,
            "direct": s.direct,
            "errors": s.errors,
        })
    }
}

/// Per-channel перехватчики (11.12.26): у КАЖДОГО канала свой CaptureState
/// (свой relay-порт, таблица флоу, статистика) и свой чекбокс в карточке.
/// NETWORK-хендл WinDivert — ОДИН общий диспетчер (`app_capture_loop::run`).
/// WinDivert допускает несколько хендлов с разными приоритетами; общий
/// диспетчер +1000 выбран чтобы не размножать таблицы и правила reinject.
/// Диспетчер жив, пока жив хотя бы один включённый релей канала.
pub static CAPTURES: std::sync::LazyLock<Mutex<std::collections::HashMap<String, Arc<CaptureState>>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

/// Поток релея канала (по одному на канал), чтобы `stop_channel` дождался
/// закрытия слушателя; диспетчер — отдельно (DISPATCH_THREAD).
static RELAY_THREADS: std::sync::LazyLock<Mutex<std::collections::HashMap<String, std::thread::JoinHandle<()>>>> =
    std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

/// Snapshot raw для WinDivertShutdown живет рядом с JoinHandle и не переживает
/// владельца CaptureHandle: после завершения thread сначала join, потом take.
struct DispatcherThread {
    raw: usize,
    join: std::thread::JoinHandle<()>,
}
static DISPATCH_THREAD: Mutex<Option<DispatcherThread>> = Mutex::new(None);

/// Relay-порт канала: RELAY_PORT + индекс в channels::CHANNELS (paid=58000,
/// wg=58002, warp=58003, awg=58004, pawg=58005, psiphon=58006; dpi порта нет).
pub fn relay_port_for(channel: &str) -> u16 {
    let idx = crate::channels::CHANNELS
        .iter()
        .position(|d| d.id == channel)
        .unwrap_or(0) as u16;
    RELAY_PORT + idx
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

/// Запустить перехват КАНАЛА: свой релей (свой порт) + общий диспетчер, если
/// ещё не жив. Идемпотентно: повторный вызов при running — честный Ok(false).
/// Гейты: у канала есть включённые правила и его proxy-инстанс поднят —
/// иначе честная ошибка (UI покажет, релей впустую не крутим).
pub fn start_channel(channel: &str) -> Result<bool, String> {
    if state_for(channel).map(|st| st.running.load(Ordering::Relaxed)).unwrap_or(false) {
        return Ok(false);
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
    state.refresh_mihomo_pid();

    // Релей канала ДО диспетчера: иначе SYN придёт в никуда.
    let relay_state = Arc::clone(&state);
    let relay = std::thread::Builder::new()
        .name(format!("dpi-app-relay-{}", channel))
        .spawn(move || {
            if let Err(e) = crate::app_tcp_relay::serve(relay_state) {
                log::warn!("[AppRouting] релей остановлен: {}", e);
            }
        })
        .map_err(|e| format!("релей-тред канала «{}» не стартовал: {}", channel, e))?;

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
    Ok(true)
}

/// Поднять общий NETWORK-диспетчер, если не жив. Один хендл на всех —
/// см. комментарий у CAPTURES.
fn ensure_dispatcher() -> Result<(), String> {
    let mut guard = DISPATCH_THREAD.lock().map_err(|_| "dispatcher mutex повреждён".to_string())?;
    if guard.as_ref().is_some_and(|d| d.join.is_finished()) {
        if let Some(old) = guard.take() {
            if old.join.join().is_err() { log::warn!("[AppRouting] прежний NETWORK поток завершился panic"); }
        }
    }
    if guard.is_some() { return Ok(()); }

    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let join = std::thread::Builder::new()
        .name("dpi-app-capture".into())
        .spawn(move || {
            if let Err(e) = crate::app_capture_loop::run(Some(ready_tx)) {
                log::warn!("[AppRouting] NETWORK-диспетчер остановлен: {}", e);
            }
        })
        .map_err(|e| format!("NETWORK-диспетчер не стартовал: {}", e))?;
    *guard = Some(DispatcherThread { raw: 0, join });
    match ready_rx.recv_timeout(Duration::from_secs(2)) {
        Ok(Ok(raw)) => {
            guard.as_mut().expect("dispatcher создан выше").raw = raw;
            Ok(())
        }
        Ok(Err(e)) => Err(e),
        Err(e) => Err(format!("NETWORK-диспетчер: нет подтверждения открытия handle: {}", e)),
    }
}

/// stop_winws обязан закрыть все WinDivert-хендлы. Восстановить сохранённые
/// чекбоксы прокси-каналов после запуска нового winws (DPI запускает caller).
pub fn start_persisted_except(exclude: &str) {
    for channel in crate::channels::CHANNELS {
        if channel.id == exclude || !crate::channels::intercept_enabled(channel.id) {
            continue;
        }
        if let Err(e) = start_channel(channel.id) {
            log::warn!("[AppRouting] не восстановить перехват «{}»: {}", channel.id, e);
        }
    }
}


/// Остановить перехват ОДНОГО канала. Общий диспетчер останавливается,
/// только когда ни одного активного канала не осталось.
pub fn stop_channel(channel: &str) {
    let state = CAPTURES
        .lock()
        .ok()
        .and_then(|mut m| m.remove(channel));
    if let Some(st) = state {
        st.stop.store(true, Ordering::Relaxed);
        st.running.store(false, Ordering::Relaxed);
    }
    if let Ok(mut m) = RELAY_THREADS.lock() {
        if let Some(t) = m.remove(channel) {
            let deadline = Instant::now() + Duration::from_secs(2);
            while !t.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            if t.is_finished() {
                if t.join().is_err() { log::warn!("[AppRouting] relay «{}» завершился panic", channel); }
            } else {
                log::warn!("[AppRouting] relay «{}» не завершился за 2 секунды", channel);
                m.insert(channel.to_string(), t);
            }
        }
    }
    if active_states().is_empty() {
        if let Err(e) = stop_dispatcher() {
            log::warn!("[AppRouting] NETWORK-диспетчер ещё завершается: {}", e);
        }
    }
    // Пул принадлежит DpiRuntime, а не чекбоксу transparent capture. Там его
    // освобождают только ПОСЛЕ закрытия SOCKS-сессий и bounded-join.
    log::info!("[AppRouting] перехват канала «{}» остановлен", channel);
}

fn stop_dispatcher() -> Result<(), String> {
    let mut guard = DISPATCH_THREAD.lock().map_err(|_| "dispatcher mutex повреждён".to_string())?;
    let Some(dispatch) = guard.as_ref() else { return Ok(()); };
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
    let channels: Vec<String> = CAPTURES
        .lock()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    for ch in channels {
        stop_channel(&ch);
    }
    if let Err(e) = stop_dispatcher() {
        log::warn!("[AppRouting] полное закрытие NETWORK не подтверждено: {}", e);
    }
    log::info!("[AppRouting] остановка перехватчиков запрошена");
}

/// Compat: старый вызов start() без канала = старт ПЕРВОГО канала с правилами
/// (легаси-вызовы). Новый UI зовёт start_channel(id) напрямую.
pub fn start() -> Result<bool, String> {
    let candidate = crate::channels::CHANNELS
        .iter()
        .find(|d| d.supports_intercept && crate::app_routing::has_enabled_rules_for(d.id))
        .map(|d| d.id.to_string());
    match candidate {
        Some(id) => start_channel(&id),
        None => Ok(false),
    }
}

/// Статус для UI: per-channel массив + суммарные поля (compat со старым фронтом:
/// running = хоть один канал активен, счётчики = сумма по каналам).
pub fn status_json() -> serde_json::Value {
    let states = active_states();
    let mut channels = Vec::new();
    let (mut tot_redir, mut tot_err, mut tot_reinj, mut tot_flow) = (0u64, 0u64, 0u64, 0usize);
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
        channels.push(v);
    }
    let running = channels.iter().any(|v| v.get("running").and_then(|r| r.as_bool()).unwrap_or(false));
    serde_json::json!({
        "running": running,
        "relay_port": RELAY_PORT,
        "flows": tot_flow,
        "passthrough": 0, "redirected": tot_redir,
        "reinjected": tot_reinj, "direct": 0, "errors": tot_err,
        "mihomo_pid": states.first().map(|(_, s)| s.mihomo_pid.load(Ordering::Relaxed)).unwrap_or(0),
        "rules": crate::app_routing::load().map(|c| c.rules.len()).unwrap_or(0),
        "channels": channels,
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
    network_filter_for_pool_state(crate::dpi_direct::source_port_pool_is_active())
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
    let mut f = String::from("(tcp or udp) and not impostor and not loopback");
    for p in &ports {
        f.push_str(&format!(
            " and tcp.DstPort != {} and udp.DstPort != {} and tcp.SrcPort != {} and udp.SrcPort != {}",
            p, p, p, p
        ));
    }
    if pool_active {
        f.push_str(&format!(" and {}", crate::dpi_direct::capture_source_port_exclusion()));
    }
    f
}

/// Приватный/loopback/link-local адрес — не трогаем (референс ProxiFyre).
pub fn is_lan_target(ip: [u8; 4]) -> bool {
    crate::app_packet::is_lan_or_special(ip)
}

/// IPv4-адрес релея (всегда loopback в v1).
pub fn relay_ip() -> [u8; 4] {
    Ipv4Addr::LOCALHOST.octets()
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
                "tcp.DstPort != {port} and udp.DstPort != {port} and tcp.SrcPort != {port} and udp.SrcPort != {port}"
            );
            assert!(inactive.contains(&exclusion), "{inactive}");
            assert!(active.contains(&exclusion), "{active}");
        }
        assert!(active.starts_with(&(inactive.clone() + " and ")), "{active}");
        assert!(active.ends_with(&crate::dpi_direct::capture_source_port_exclusion()));
        assert!(!inactive.contains("38100"), "{inactive}");
        assert!(!active.contains("not ("), "{active}");
        assert!(!active.contains("!("), "{active}");
        assert!(active.contains("not tcp.SrcPort >= 38100 or not tcp.SrcPort <= 38355"), "{active}");
        assert!(active.contains("not udp.SrcPort >= 38100 or not udp.SrcPort <= 38355"), "{active}");
        assert!(active.contains("not tcp.Syn and not tcp.Fin and not tcp.Rst"), "{active}");
    }

    #[test]
    fn state_own_pid_is_self() {
        let s = CaptureState::new();
        assert!(s.is_own_process(std::process::id()));
        assert!(!s.is_own_process(std::process::id() + 12345));
    }

    #[test]
    fn remember_and_find_flow_by_local_port() {
        let s = CaptureState::new();
        let key: FlowKey = (6, [192, 168, 1, 5], 51000, [8, 8, 8, 8], 443);
        s.remember_flow(key, 58001, (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443));
        let (found_key, flow) = s.find_by_local_port(58001).unwrap();
        assert_eq!(found_key, key);
        assert_eq!(flow.remote_port, 443);
    }
}
