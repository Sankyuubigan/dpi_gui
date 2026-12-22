//! Голосовой транспорт Discord (Этап 3, 02-ответ спеца).
//!
//! Что здесь есть и чего НЕТ — честно:
//! - ЕСТЬ строгие пробы транспорта: STUN Binding Request (RFC 5389, сверка
//!   96-битного Transaction ID), Discord IP Discovery (74 байта, сверка SSRC),
//!   TCP+TLS `gateway.discord.gg` (через пул тест-стенда, ловит большой
//!   PQ/ML-KEM ClientHello как у Vesktop) и STUN через SOCKS5 UDP ASSOCIATE
//!   прокси-ячейки (доказывает, что цепочка реально пропускает UDP).
//! - НЕТ реального аудиопотока SRTP/Opus и нет синтетического «RTP»: фильтр
//!   `filter-l7=discord,stun` медиа-SRTP не матчит, поэтому обещать «голос
//!   проверен» нельзя. UI обязан писать это словами.
//!
//! Фейки winws (`--dpi-desync-repeats`) приходят копиями с чужим Transaction
//! ID/SSRC — валидация их отбрасывает, RTT/потери считаются только по
//! настоящему ответу сервера.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// Шаг проб в «долгом замере» (deep soak) — 10с, как в ТЗ спеца.
pub const SOAK_STEP_SECS: u64 = 10;

/// Куда идут пробы: тест-стенд (пул 38400..=38415 + свой winws), живой DPI-пул
/// или SOCKS5 UDP ASSOCIATE прокси-ячейки.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbePath {
    TestStand,
    LiveDpi,
    Socks(u16),
}

impl ProbePath {
    pub fn label(self) -> &'static str {
        match self {
            ProbePath::TestStand => "тест-стенд",
            ProbePath::LiveDpi => "DPI-пул",
            ProbePath::Socks(_) => "SOCKS5 UDP",
        }
    }
}

// ===================== Кодирование/разбор кадров =====================

fn put_u16(out: &mut [u8], off: usize, value: u16) {
    out[off..off + 2].copy_from_slice(&value.to_be_bytes());
}

fn put_u32(out: &mut [u8], off: usize, value: u32) {
    out[off..off + 4].copy_from_slice(&value.to_be_bytes());
}

fn get_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// STUN Binding Request, 20 байт: type=0x0001, length=0, magic cookie, txid.
pub fn stun_binding_request(txid: [u8; 12]) -> [u8; 20] {
    let mut out = [0u8; 20];
    put_u16(&mut out, 0, 0x0001);
    put_u16(&mut out, 2, 0x0000);
    put_u32(&mut out, 4, STUN_MAGIC_COOKIE);
    out[8..20].copy_from_slice(&txid);
    out
}

/// Валидация STUN-ответа: 0x0101, magic cookie и ТОЧНОЕ совпадение txid.
/// Всё остальное (фейк winws, чужой ответ) — не наш ответ.
pub fn parse_stun_response(buf: &[u8], txid: &[u8; 12]) -> Result<(), String> {
    if buf.len() < 20 {
        return Err(format!("STUN-ответ {} байт < 20", buf.len()));
    }
    let msg_type = get_u16(buf, 0);
    if msg_type != 0x0101 {
        return Err(format!("STUN: тип 0x{:04X}, ожидался 0x0101", msg_type));
    }
    if get_u32(buf, 4) != STUN_MAGIC_COOKIE {
        return Err("STUN: неверный magic cookie".to_string());
    }
    if buf[8..20] != txid[..] {
        return Err("STUN: Transaction ID не совпал".to_string());
    }
    Ok(())
}

/// Discord IP Discovery Request, 74 байта:
/// type=0x0001, length=0x0046, ssrc, 64 нулевых байта адреса, 2 нулевых порта.
pub fn ip_discovery_request(ssrc: u32) -> [u8; 74] {
    let mut out = [0u8; 74];
    put_u16(&mut out, 0, 0x0001);
    put_u16(&mut out, 2, 0x0046);
    put_u32(&mut out, 4, ssrc);
    // out[8..72] — address, out[72..74] — port: уже нули.
    out
}

/// Валидация IP Discovery-ответа: ровно 74 байта, type=0x0002, length=0x0046,
/// совпадение SSRC. Иначе это не наш ответ (фейк/эхо).
pub fn parse_ip_discovery_response(buf: &[u8], ssrc: u32) -> Result<(), String> {
    if buf.len() != 74 {
        return Err(format!("IP Discovery: {} байт, ожидалось 74", buf.len()));
    }
    let msg_type = get_u16(buf, 0);
    if msg_type != 0x0002 {
        return Err(format!("IP Discovery: тип 0x{:04X}, ожидался 0x0002", msg_type));
    }
    if get_u16(buf, 2) != 0x0046 {
        return Err("IP Discovery: неверная длина 0x0046".to_string());
    }
    let got = get_u32(buf, 4);
    if got != ssrc {
        return Err(format!("IP Discovery: SSRC 0x{:08X} != 0x{:08X}", got, ssrc));
    }
    Ok(())
}

// ===================== Метрики и пороги =====================

#[derive(Clone, Debug, Default)]
pub struct VoiceMetrics {
    pub sent: u64,
    pub received: u64,
    pub rtts_ms: Vec<u64>,
    pub max_consec_loss: u64,
    consec_loss: u64,
    pub last_error: String,
}

impl VoiceMetrics {
    pub fn push_ok(&mut self, rtt_ms: u64) {
        self.sent += 1;
        self.received += 1;
        self.consec_loss = 0;
        self.rtts_ms.push(rtt_ms);
    }

    pub fn push_loss(&mut self, error: &str) {
        self.sent += 1;
        self.consec_loss += 1;
        self.max_consec_loss = self.max_consec_loss.max(self.consec_loss);
        if !error.is_empty() {
            self.last_error = error.to_string();
        }
    }

    pub fn loss_pct(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        ((self.sent - self.received) as f64) * 100.0 / (self.sent as f64)
    }

    /// Перцентиль RTT (p50/p95), nearest-rank; пустой список — 0.
    pub fn percentile(&self, p: f64) -> u64 {
        if self.rtts_ms.is_empty() {
            return 0;
        }
        let mut sorted = self.rtts_ms.clone();
        sorted.sort_unstable();
        let p = p.clamp(1.0, 100.0);
        let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
        sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
    }

    /// Джиттер = среднее |RTT_i - RTT_{i-1}| по успешным ответам.
    pub fn jitter_ms(&self) -> f64 {
        if self.rtts_ms.len() < 2 {
            return 0.0;
        }
        let mut sum = 0u64;
        for pair in self.rtts_ms.windows(2) {
            sum += pair[0].abs_diff(pair[1]);
        }
        sum as f64 / (self.rtts_ms.len() - 1) as f64
    }

    pub fn to_json(&self) -> Value {
        json!({
            "sent": self.sent,
            "received": self.received,
            "loss_pct": (self.loss_pct() * 10.0).round() / 10.0,
            "rtt_p50_ms": self.percentile(50.0),
            "rtt_p95_ms": self.percentile(95.0),
            "jitter_ms": (self.jitter_ms() * 10.0).round() / 10.0,
            "max_consec_loss": self.max_consec_loss,
            "last_error": self.last_error,
        })
    }
}

/// Вердикт «быстрого скана» (5 проб): 5/5 OK, 3–4 нестабильно, 0–2 не проходит.
pub fn quick_verdict(received: u64, sent: u64) -> &'static str {
    if sent == 0 {
        return "нет проб";
    }
    match received {
        5.. => "OK",
        3 | 4 => "Нестабильно",
        _ => "Не проходит",
    }
}

/// Вердикт «долгого замера» по порогам спеца:
/// стабилен: loss<=2%, consec<=1, p95<250, jitter<40;
/// нестабилен: loss<=10%, consec<=2, p95<500; иначе — плохо.
pub fn deep_verdict(m: &VoiceMetrics) -> &'static str {
    if m.sent == 0 {
        return "нет данных";
    }
    let loss = m.loss_pct();
    let p95 = m.percentile(95.0);
    let jitter = m.jitter_ms();
    if loss <= 2.0 && m.max_consec_loss <= 1 && p95 < 250 && jitter < 40.0 {
        "Стабилен"
    } else if loss <= 10.0 && m.max_consec_loss <= 2 && p95 < 500 {
        "Нестабилен"
    } else {
        "Плохо / не держит"
    }
}

/// Обязательная честная оговорка для UI и API (не «голос проверен»!).
pub const HONEST_NOTE: &str = "Проверен транспорт голоса (STUN / IP Discovery / TCP gateway), \
но не реальный аудиопоток SRTP и кодек Opus. Финальная проверка — короткий голосовой вызов.";

// ===================== Случайность (txid/ssrc) =====================

fn random_u64() -> u64 {
    // Не криптография: txid/ssrc нужны только для сверки своего ответа.
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut x = nanos ^ (std::process::id() as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ SEQ.fetch_add(1, Ordering::Relaxed).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    // xorshift64*
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

fn random_txid() -> [u8; 12] {
    let mut txid = [0u8; 12];
    txid[..8].copy_from_slice(&random_u64().to_le_bytes());
    txid[8..].copy_from_slice(&(random_u64() as u32).to_le_bytes());
    txid
}

fn random_ssrc() -> u32 {
    (random_u64() as u32) | 1 // 0/near-0 SSRC не используем
}

// ===================== UDP-раунд-трип =====================

/// Один UDP-раунд-трип: отправка + ожидание ПЕРВОГО валидного ответа.
/// Фейки winws отбрасываются валидатором, а не считаются ответом.
fn udp_roundtrip_direct(
    socket: &UdpSocket,
    target: SocketAddr,
    payload: &[u8],
    validate: impl Fn(&[u8]) -> Result<(), String>,
) -> Result<u64, String> {
    socket
        .send_to(payload, target)
        .map_err(|e| format!("UDP send: {}", e))?;
    let start = Instant::now();
    let mut buf = [0u8; 2048];
    let mut last_reject = String::new();
    loop {
        let left = PROBE_TIMEOUT.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(timeout_error(&last_reject));
        }
        socket
            .set_read_timeout(Some(left.min(Duration::from_millis(300))))
            .map_err(|e| format!("UDP timeout: {}", e))?;
        match socket.recv_from(&mut buf) {
            Ok((n, _from)) => match validate(&buf[..n]) {
                Ok(()) => return Ok(start.elapsed().as_millis() as u64),
                Err(reason) => last_reject = reason,
            },
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(format!("UDP recv: {}", e)),
        }
    }
}

fn timeout_error(last_reject: &str) -> String {
    if last_reject.is_empty() {
        "UDP-ответ не получен (таймаут)".to_string()
    } else {
        format!("нет валидного ответа (последний отброшен: {})", last_reject)
    }
}

fn udp_roundtrip_socks(
    port: u16,
    target: SocketAddr,
    payload: &[u8],
    validate: impl Fn(&[u8]) -> Result<(), String>,
) -> Result<u64, String> {
    let client_udp = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let associate = crate::app_socks::UdpAssociate::open_with_port(client_udp, port)?;
    associate.send_payload(payload, target)?;
    let start = Instant::now();
    let mut buf = [0u8; 2048];
    let mut last_reject = String::new();
    loop {
        if PROBE_TIMEOUT.saturating_sub(start.elapsed()).is_zero() {
            return Err(timeout_error(&last_reject));
        }
        match associate.recv_payload(&mut buf) {
            Ok(Some((data, _src))) => match validate(&data) {
                Ok(()) => return Ok(start.elapsed().as_millis() as u64),
                Err(reason) => last_reject = reason,
            },
            Ok(None) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(e) => return Err(format!("SOCKS5 UDP recv: {}", e)),
        }
    }
}

fn udp_roundtrip(
    path: ProbePath,
    target: SocketAddr,
    payload: &[u8],
    validate: impl Fn(&[u8]) -> Result<(), String>,
) -> Result<u64, String> {
    match path {
        ProbePath::Socks(port) => udp_roundtrip_socks(port, target, payload, validate),
        ProbePath::TestStand => {
            let socket = crate::dpi_direct::bind_udp_test()?;
            udp_roundtrip_direct(&socket, target, payload, validate)
        }
        ProbePath::LiveDpi => {
            let socket = crate::dpi_direct::bind_udp()?;
            udp_roundtrip_direct(&socket, target, payload, validate)
        }
    }
}

// ===================== Резолв и цели =====================

/// IPv4-only резолв (dpi_direct обслуживает только IPv4) с коротким дедлайном.
pub fn resolve_v4(host_port: &str) -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = host_port
        .to_socket_addrs()
        .map_err(|e| format!("DNS {}: {}", host_port, e))?
        .filter(SocketAddr::is_ipv4)
        .collect();
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| format!("DNS {}: нет IPv4-адреса", host_port))
}

/// STUN-цели по умолчанию (нейтральные, не сайты обхода).
pub const DEFAULT_STUN_TARGETS: [&str; 2] = ["stun.cloudflare.com:3478", "stun.l.google.com:19302"];
/// Discord-шлюз (TLS/HTTPS-проба большого ClientHello).
pub const DISCORD_GATEWAY: &str = "gateway.discord.gg:443";

/// Опциональные цели из config.json: `voice_ipd_endpoint` (IP:port голосового
/// сервера из Discord Debug) и `voice_high_port_endpoint` (эхо/сервер на порту
/// >50100). Без них проба честно помечается skipped, результат не выдумывается.
pub fn optional_endpoint(key: &str) -> Option<SocketAddr> {
    let cfg = crate::config::read_config().ok()?;
    let raw = cfg.get(key)?.as_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    resolve_v4(raw).ok()
}

// ===================== Пробы =====================

/// STUN Binding через выбранный путь. Возврат — RTT в мс.
pub fn probe_stun(path: ProbePath, target: SocketAddr) -> Result<u64, String> {
    let txid = random_txid();
    let payload = stun_binding_request(txid);
    udp_roundtrip(path, target, &payload, |buf| parse_stun_response(buf, &txid))
}

/// Одна STUN-проба по первой доступной цели (для 60-секундного пробера
/// стабильности DPI, Этап 4). Возврат — RTT в мс.
pub fn probe_stun_once(path: ProbePath) -> Result<u64, String> {
    let targets = stun_targets();
    let target = targets
        .first()
        .copied()
        .ok_or_else(|| "ни одна STUN-цель не резолвится".to_string())?;
    probe_stun(path, target)
}

/// Discord IP Discovery через выбранный путь. Возврат — RTT в мс.
pub fn probe_ip_discovery(path: ProbePath, endpoint: SocketAddr) -> Result<u64, String> {
    let ssrc = random_ssrc();
    let payload = ip_discovery_request(ssrc);
    udp_roundtrip(path, endpoint, &payload, |buf| parse_ip_discovery_response(buf, ssrc))
}

/// TCP+TLS `gateway.discord.gg` через тест-пул (или живой DPI-пул).
/// SOCKS-путь для TCP здесь не реализуем: цель — проверить, что scoped winws
/// пропускает настоящий ClientHello, а не работу mihomo.
pub fn probe_tcp_gateway(path: ProbePath) -> Result<u64, String> {
    if matches!(path, ProbePath::Socks(_)) {
        return Err("TCP-проба gateway идёт только через DPI-пул".to_string());
    }
    let target = resolve_v4(DISCORD_GATEWAY)?;
    let start = Instant::now();
    let stream = match path {
        ProbePath::TestStand => crate::dpi_direct::connect_tcp_test(target)?,
        ProbePath::LiveDpi => crate::dpi_direct::connect_tcp(target)?,
        ProbePath::Socks(_) => unreachable!(),
    };
    let connector = native_tls::TlsConnector::builder()
        .build()
        .map_err(|e| format!("TLS: {}", e))?;
    let mut tls = connector
        .connect("gateway.discord.gg", stream)
        .map_err(|e| format!("TLS-рукопожатие gateway.discord.gg: {}", e))?;
    // Ответ шлюза не нужен: рукопожатие уже доказывает проходимость ClientHello.
    let _ = tls.write(&[]);
    Ok(start.elapsed().as_millis() as u64)
}

// ===================== Сценарии =====================

fn stun_targets() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for host in DEFAULT_STUN_TARGETS {
        match resolve_v4(host) {
            Ok(addr) => out.push(addr),
            Err(e) => log::warn!("[Голос] цель {} недоступна: {}", host, e),
        }
    }
    out
}

fn run_stun_series(path: ProbePath, count: u64, metrics: &mut VoiceMetrics) {
    let targets = stun_targets();
    if targets.is_empty() {
        for _ in 0..count {
            metrics.push_loss("ни одна STUN-цель не резолвится");
        }
        return;
    }
    for i in 0..count {
        if crate::cancel::is_cancelled(crate::cancel::PROFILE_TEST) {
            metrics.push_loss("отменено");
            return;
        }
        let target = targets[(i as usize) % targets.len()];
        match probe_stun(path, target) {
            Ok(rtt) => metrics.push_ok(rtt),
            Err(e) => metrics.push_loss(&e),
        }
        if i + 1 < count {
            std::thread::sleep(Duration::from_millis(300));
        }
    }
}

fn run_ipd_series(path: ProbePath, endpoint: Option<SocketAddr>, count: u64, metrics: &mut VoiceMetrics) {
    let Some(endpoint) = endpoint else { return };
    for i in 0..count {
        if crate::cancel::is_cancelled(cancel_key()) {
            metrics.push_loss("отменено");
            return;
        }
        match probe_ip_discovery(path, endpoint) {
            Ok(rtt) => metrics.push_ok(rtt),
            Err(e) => metrics.push_loss(&e),
        }
        if i + 1 < count {
            std::thread::sleep(Duration::from_millis(300));
        }
    }
}

fn cancel_key() -> &'static str {
    crate::cancel::PROFILE_TEST
}

/// Быстрый скан: TCP gateway + 5×STUN + 5×IP Discovery (если задан endpoint).
pub fn quick_scan(path: ProbePath) -> Value {
    let tcp = match probe_tcp_gateway(path) {
        Ok(rtt) => json!({ "ok": true, "rtt_ms": rtt }),
        Err(e) => json!({ "ok": false, "error": e }),
    };

    let mut stun = VoiceMetrics::default();
    run_stun_series(path, 5, &mut stun);

    let ipd_endpoint = optional_endpoint("voice_ipd_endpoint");
    let mut ipd = VoiceMetrics::default();
    run_ipd_series(path, ipd_endpoint, 5, &mut ipd);
    let ipd_json = if ipd_endpoint.is_some() {
        json!({
            "status": "probed",
            "endpoint": ipd_endpoint.map(|a| a.to_string()),
            "received": ipd.received,
            "sent": ipd.sent,
            "verdict": quick_verdict(ipd.received, ipd.sent),
            "metrics": ipd.to_json(),
        })
    } else {
        json!({
            "status": "skipped",
            "reason": "no_discord_voice_endpoint",
            "hint": "Укажите IP:port голосового сервера Discord (Discord → Настройки → Голос и видео → Отладка) в config.json: voice_ipd_endpoint",
        })
    };

    let high_port = match optional_endpoint("voice_high_port_endpoint") {
        Some(addr) => {
            let ok = probe_stun(path, addr);
            json!({
                "status": "probed",
                "endpoint": addr.to_string(),
                "ok": ok.is_ok(),
                "rtt_ms": ok.as_ref().ok().copied(),
                "error": ok.err(),
            })
        }
        None => json!({
            "status": "skipped",
            "reason": "port_range_50101_untested",
            "hint": "Нет эхо-сервера на порту >50100 (config.json: voice_high_port_endpoint). Результат не выдумывается.",
        }),
    };

    json!({
        "mode": "quick",
        "path": path.label(),
        "tcp": tcp,
        "stun": {
            "received": stun.received,
            "sent": stun.sent,
            "verdict": quick_verdict(stun.received, stun.sent),
            "metrics": stun.to_json(),
        },
        "ipd": ipd_json,
        "high_port": high_port,
        "note": HONEST_NOTE,
    })
}

/// Долгий замер (deep soak): `probes` проб STUN с шагом `step_secs` секунд.
/// `progress(sent, received)` вызывается после каждой пробы (для UI-статуса).
pub fn deep_soak(
    path: ProbePath,
    probes: u64,
    step_secs: u64,
    mut progress: impl FnMut(u64, u64),
) -> Value {
    let probes = probes.clamp(1, 360);
    let step = step_secs.clamp(1, 60);
    let mut m = VoiceMetrics::default();
    let targets = stun_targets();
    if targets.is_empty() {
        return json!({
            "mode": "deep",
            "path": path.label(),
            "verdict": "нет данных",
            "metrics": m.to_json(),
            "error": "ни одна STUN-цель не резолвится",
            "note": HONEST_NOTE,
        });
    }
    let mut index = 0usize;
    let mut since_last_ok = 0u64;
    for i in 0..probes {
        if crate::cancel::is_cancelled(cancel_key()) {
            m.push_loss("отменено");
            break;
        }
        let target = targets[index % targets.len()];
        index += 1;
        match probe_stun(path, target) {
            Ok(rtt) => {
                m.push_ok(rtt);
                since_last_ok = 0;
            }
            Err(e) => {
                since_last_ok += 1;
                m.push_loss(&e);
            }
        }
        progress(m.sent, m.received);
        if i + 1 < probes {
            // Сон кусками: «Стоп» не должен ждать полный шаг.
            let mut left = step;
            while left > 0 {
                if crate::cancel::is_cancelled(cancel_key()) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
                left = left.saturating_sub(1);
            }
        }
    }
    let verdict = deep_verdict(&m);
    json!({
        "mode": "deep",
        "path": path.label(),
        "verdict": verdict,
        "metrics": m.to_json(),
        "note": HONEST_NOTE,
    })
}

// ===================== Тесты (без сети) =====================

#[cfg(test)]
mod tests {
    use super::*;

    const TXID: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    fn stun_response(txid: &[u8; 12]) -> Vec<u8> {
        let mut buf = vec![0u8; 32];
        put_u16(&mut buf, 0, 0x0101);
        put_u16(&mut buf, 2, 12);
        put_u32(&mut buf, 4, STUN_MAGIC_COOKIE);
        buf[8..20].copy_from_slice(txid);
        buf
    }

    fn ipd_response(ssrc: u32) -> Vec<u8> {
        let mut buf = vec![0u8; 74];
        put_u16(&mut buf, 0, 0x0002);
        put_u16(&mut buf, 2, 0x0046);
        put_u32(&mut buf, 4, ssrc);
        buf
    }

    #[test]
    fn stun_request_layout_and_response_validation() {
        let req = stun_binding_request(TXID);
        assert_eq!(req.len(), 20);
        assert_eq!(get_u16(&req, 0), 0x0001);
        assert_eq!(get_u16(&req, 2), 0);
        assert_eq!(get_u32(&req, 4), STUN_MAGIC_COOKIE);
        assert_eq!(&req[8..20], &TXID);

        let ok = stun_response(&TXID);
        assert!(parse_stun_response(&ok, &TXID).is_ok());
        // Чужой Transaction ID (фейк winws) обязан отбрасываться.
        let mut other = TXID;
        other[11] ^= 0xFF;
        assert!(parse_stun_response(&ok, &other).is_err());
        // Не Binding Success.
        let mut bad_type = ok.clone();
        put_u16(&mut bad_type, 0, 0x0102);
        assert!(parse_stun_response(&bad_type, &TXID).is_err());
        // Битый cookie.
        let mut bad_cookie = ok.clone();
        put_u32(&mut bad_cookie, 4, 0);
        assert!(parse_stun_response(&bad_cookie, &TXID).is_err());
        assert!(parse_stun_response(&[0u8; 8], &TXID).is_err());
    }

    #[test]
    fn ip_discovery_layout_and_response_validation() {
        let ssrc = 0xDEAD_BEEF;
        let req = ip_discovery_request(ssrc);
        assert_eq!(req.len(), 74);
        assert_eq!(get_u16(&req, 0), 0x0001);
        assert_eq!(get_u16(&req, 2), 0x0046);
        assert_eq!(get_u32(&req, 4), ssrc);
        assert!(req[8..72].iter().all(|b| *b == 0));
        assert_eq!(&req[72..74], &[0, 0]);

        let ok = ipd_response(ssrc);
        assert!(parse_ip_discovery_response(&ok, ssrc).is_ok());
        // Чужой SSRC (эхо/фейк) — не наш ответ.
        assert!(parse_ip_discovery_response(&ok, ssrc ^ 1).is_err());
        // Неверная длина.
        assert!(parse_ip_discovery_response(&ok[..73], ssrc).is_err());
        // Не ответ (0x0001).
        let mut bad_type = ok.clone();
        put_u16(&mut bad_type, 0, 0x0001);
        assert!(parse_ip_discovery_response(&bad_type, ssrc).is_err());
        let mut bad_len = ok.clone();
        put_u16(&mut bad_len, 2, 0x0026);
        assert!(parse_ip_discovery_response(&bad_len, ssrc).is_err());
    }

    #[test]
    fn metrics_loss_percentile_and_jitter() {
        let mut m = VoiceMetrics::default();
        assert_eq!(m.percentile(50.0), 0);
        assert_eq!(m.jitter_ms(), 0.0);
        assert_eq!(m.loss_pct(), 0.0);

        for rtt in [10, 20, 30, 40, 100] {
            m.push_ok(rtt);
        }
        m.push_loss("таймаут");
        assert_eq!(m.sent, 6);
        assert_eq!(m.received, 5);
        assert!((m.loss_pct() - 16.666).abs() < 0.01);
        assert_eq!(m.percentile(50.0), 30);
        assert_eq!(m.percentile(95.0), 100);
        // |20-10|+|30-20|+|40-30|+|100-40| = 90 / 4 = 22.5
        assert!((m.jitter_ms() - 22.5).abs() < 0.001);
        assert_eq!(m.max_consec_loss, 1);
    }

    #[test]
    fn consecutive_losses_are_counted() {
        let mut m = VoiceMetrics::default();
        m.push_ok(10);
        m.push_loss("a");
        m.push_loss("b");
        m.push_loss("c");
        m.push_ok(12);
        m.push_loss("d");
        assert_eq!(m.max_consec_loss, 3);
        assert_eq!(m.received, 2);
        assert_eq!(m.sent, 6);
    }

    #[test]
    fn quick_and_deep_verdicts_match_spec_thresholds() {
        assert_eq!(quick_verdict(5, 5), "OK");
        assert_eq!(quick_verdict(4, 5), "Нестабильно");
        assert_eq!(quick_verdict(3, 5), "Нестабильно");
        assert_eq!(quick_verdict(2, 5), "Не проходит");
        assert_eq!(quick_verdict(0, 5), "Не проходит");
        assert_eq!(quick_verdict(0, 0), "нет проб");

        let mut stable = VoiceMetrics::default();
        for _ in 0..20 {
            stable.push_ok(80);
        }
        assert_eq!(deep_verdict(&stable), "Стабилен");

        // 2 потери из 20 = 10% (порог «нестабилен: loss<=10%»), серия 1, p95 120.
        let mut unstable = VoiceMetrics::default();
        for i in 0..20 {
            if i % 10 == 0 {
                unstable.push_loss("loss");
            } else {
                unstable.push_ok(120);
            }
        }
        assert_eq!(deep_verdict(&unstable), "Нестабилен");

        let mut bad = VoiceMetrics::default();
        for i in 0..20 {
            if i % 2 == 0 {
                bad.push_loss("loss");
            } else {
                bad.push_ok(700);
            }
        }
        assert_eq!(deep_verdict(&bad), "Плохо / не держит");
        assert_eq!(deep_verdict(&VoiceMetrics::default()), "нет данных");
    }

    #[test]
    fn random_txid_and_ssrc_are_not_constant() {
        let a = random_txid();
        let b = random_txid();
        assert_ne!(a, b);
        assert_ne!(random_ssrc(), 0);
    }
}