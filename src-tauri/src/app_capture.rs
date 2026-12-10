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
const FLOW_IDLE_SECS: u64 = 120;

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
        Self {
            running: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            own_pid: std::process::id(),
            mihomo_pid: AtomicU32::new(0),
            mihomo_pids: Mutex::new(Vec::new()),
            relay_port: RELAY_PORT,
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
        map.iter().find(|(k, _)| k.0 == proto && k.1 == client_ip && k.2 == client_port)
            .map(|(_, v)| v.clone())
    }

    /// Найти redirect-флоу по исходному 5-tuple (диагностика/тесты).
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

/// Глобальное состояние перехватчика. `Mutex` — один writer за раз (recv-цикл),
/// остальные только читают флаги/статистику.
pub static CAPTURE: Mutex<Option<Arc<CaptureState>>> = Mutex::new(None);

/// Потоки перехватчика (recv-цикл + релей), чтобы `stop()` дождался закрытия
/// WinDivert-хендла перед тем, как разрешить `sc stop WinDivert`.
static THREADS: Mutex<Vec<std::thread::JoinHandle<()>>> = Mutex::new(Vec::new());

/// Запустить перехватчик. Идемпотентно: повторный вызов при уже running —
/// честный `Ok(false)`, без второго WinDivert-хендла.
pub fn start() -> Result<bool, String> {
    if !crate::app_routing::has_enabled_rules() {
        return Ok(false); // нечего перехватывать — лишний хендл не открываем
    }
    if let Ok(guard) = CAPTURE.lock() {
        if let Some(st) = guard.as_ref() {
            if st.running.load(Ordering::Relaxed) {
                return Ok(false);
            }
        }
    }
    let state = Arc::new(CaptureState::new());
    state.running.store(true, Ordering::Relaxed);
    state.stop.store(false, Ordering::Relaxed);

    // Релей поднимаем ДО NETWORK-хендла: иначе SYN придёт в никуда.
    let relay_state = Arc::clone(&state);
    let relay = std::thread::Builder::new()
        .name("dpi-app-relay".into())
        .spawn(move || {
            if let Err(e) = crate::app_tcp_relay::serve(relay_state) {
                log::warn!("[AppRouting] релей остановлен: {}", e);
            }
        })
        .map_err(|e| format!("релей-тред не стартовал: {}", e))?;

    let cap_state = Arc::clone(&state);
    let capture = std::thread::Builder::new()
        .name("dpi-app-capture".into())
        .spawn(move || {
            if let Err(e) = crate::app_capture_loop::run(cap_state) {
                log::warn!("[AppRouting] NETWORK-цикл остановлен: {}", e);
            }
        })
        .map_err(|e| format!("capture-тред не стартовал: {}", e))?;

    if let Ok(mut t) = THREADS.lock() {
        t.push(relay);
        t.push(capture);
    }
    if let Ok(mut guard) = CAPTURE.lock() {
        *guard = Some(state);
    }
    log::info!("[AppRouting] перехватчик запущен");
    Ok(true)
}

/// Остановить перехватчик и ДОЖДАТЬСЯ закрытия WinDivert-хендла.
/// Только после этого `can_stop_windivert()` даст зелёный свет `sc stop`.
pub fn stop() {
    let state = CAPTURE.lock().ok().and_then(|g| g.clone());
    if let Some(st) = state {
        st.stop.store(true, Ordering::Relaxed);
        st.running.store(false, Ordering::Relaxed);
    }
    if let Ok(mut threads) = THREADS.lock() {
        for t in threads.drain(..) {
            let _ = t.join();
        }
    }
    if let Ok(mut guard) = CAPTURE.lock() {
        *guard = None;
    }
    log::info!("[AppRouting] перехватчик остановлен, хендлы закрыты");
}

/// Статус для UI (running/счётчики/пид mihomo).
pub fn status_json() -> serde_json::Value {
    let state = CAPTURE.lock().ok().and_then(|g| g.clone());
    match state {
        Some(st) => {
            let mut v = st.stats_json();
            if let Some(m) = v.as_object_mut() {
                m.insert("mihomo_pid".into(), serde_json::json!(st.mihomo_pid.load(Ordering::Relaxed)));
                m.insert("rules".into(), serde_json::json!(crate::app_routing::load().map(|c| c.rules.len()).unwrap_or(0)));
            }
            v
        }
        None => serde_json::json!({
            "running": false, "relay_port": RELAY_PORT,
            "flows": 0, "passthrough": 0, "redirected": 0,
            "reinjected": 0, "direct": 0, "errors": 0,
            "mihomo_pid": 0, "rules": 0,
        }),
    }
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
