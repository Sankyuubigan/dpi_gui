//! Стабильность НОД платного канала (Этап 5, 02-ответ спеца).
//!
//! Источник — `history` из REST mihomo `/proxies`: ядро само гоняет healthcheck
//! нод (url-test/fallback), и каждая точка `{time, delay}` — честный результат
//! его пробы. Свой трафик к нодам мы не создаём.
//!
//! Правила:
//! - ингест раз в 60с на ЖИВУЮ paid-ячейку (вызывается из пробера стабильности);
//! - дедуп по `time > last_seen` на каждую ноду — core отдаёт накопительную
//!   историю, повторно уже учтённые точки не считаются;
//! - окно 24ч по часовым бакетам (как `stability.rs`);
//! - вердикт ноды: `probes>=15 && (fail_rate>20% || consec_fail>=5)` →
//!   «нестабильна». Меньше 15 проб — «мало данных», не ярлык;
//! - персистентность `AppData/Local/DPI_GUI/proxy/node_stability.json`
//!   (tmp+rename, троттл 60с + принудительно при выходе).
//!
//! Exclude-filter (авто-исключение нестабильных нод из конфига) — НЕ в этой
//! итерации (прямое требование PRP): сначала честная метрика и список худших.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Окно агрегации — сутки.
pub const WINDOW_HOURS: u64 = 24;
/// Минимум проб ноды для вердикта.
pub const MIN_PROBES: u64 = 15;
/// Порог доли сбоев (%), выше которого нода «нестабильна».
pub const FAIL_RATE_PCT: f64 = 20.0;
/// Порог серии подряд идущих сбоев.
pub const CONSEC_FAIL_LIMIT: u64 = 5;
/// Таймаут запроса `/proxies` (локальный REST ядра).
pub const INGEST_TIMEOUT: Duration = Duration::from_secs(4);
/// Троттл записи на диск.
pub const SAVE_THROTTLE_SECS: u64 = 60;
/// Сколько худших нод показываем в карточке.
const WORST_LIMIT: usize = 5;

/// Ряд одной ноды: часовые бакеты + хвост серии сбоев.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct NodeSeries {
    /// Время (unix) последней УЧТЁННОЙ точки mihomo.
    pub last_seen: u64,
    /// Сколько новых подряд сбоев пришло в конце серии.
    pub consec_fail: u64,
    /// Последняя задержка успешной пробы (мс), если была.
    pub last_delay: Option<u64>,
    /// Час (unix/3600) → (успехи, сбои).
    pub buckets: BTreeMap<u64, (u64, u64)>,
}

struct Store {
    instances: BTreeMap<String, BTreeMap<String, NodeSeries>>,
    dirty: bool,
    last_save: u64,
}

static STORE: Mutex<Option<Store>> = Mutex::new(None);

fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hour_of(ts: u64) -> u64 {
    ts / 3600
}

fn path() -> PathBuf {
    crate::proxy_core::proxy_dir().join("node_stability.json")
}

fn lock_store() -> std::sync::MutexGuard<'static, Option<Store>> {
    STORE.lock().unwrap_or_else(|e| e.into_inner())
}

// ===================== Чистые функции (тестируемые) =====================

/// Дни с 1970-01-01 по гражданской дате (алгоритм Говарда Хиннанта).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = ((m + 9) % 12) as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Разбор RFC3339 (`2026-12-22T13:00:00.123Z` / `+03:00`) в unix-секунды.
/// Нужен, потому что `time` в истории mihomo — строка; отдельный крейт ради
/// одной даты не тянем.
pub fn parse_iso8601_ts(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.len() < 19 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |a: usize, n: usize| -> Option<i64> {
        let part = s.get(a..a + n)?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    };
    let (y, mo, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (h, mi, se) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(stripped) = rest.strip_prefix('.') {
        let frac = stripped.bytes().take_while(|c| c.is_ascii_digit()).count();
        if frac == 0 {
            return None;
        }
        rest = &stripped[frac..];
    }
    let offset: i64 = match rest {
        "" | "Z" | "z" => 0,
        _ => {
            let sign = match rest.as_bytes().first() {
                Some(b'+') => 1,
                Some(b'-') => -1,
                _ => return None,
            };
            let body = &rest[1..];
            let (oh, om) = if let Some((a, b)) = body.split_once(':') {
                (a, b)
            } else if body.len() == 4 {
                (&body[..2], &body[2..])
            } else {
                return None;
            };
            if oh.len() != 2 || om.len() != 2 {
                return None;
            }
            let oh: i64 = oh.parse().ok()?;
            let om: i64 = om.parse().ok()?;
            sign * (oh * 3600 + om * 60)
        }
    };
    let days = days_from_civil(y, mo as u32, d as u32);
    let ts = days * 86400 + h * 3600 + mi * 60 + se - offset;
    if ts < 0 {
        None
    } else {
        Some(ts as u64)
    }
}

/// Группы mihomo — у них тоже есть `history`, но это агрегат стран/авто,
/// а не физическая нода; в «худшие ноды» они попадать не должны.
fn is_group_type(t: &str) -> bool {
    matches!(
        t,
        "Selector"
            | "URLTest"
            | "Fallback"
            | "LoadBalance"
            | "Relay"
            | "Direct"
            | "Reject"
            | "RejectDrop"
            | "Compatible"
            | "Pass"
    )
}

/// Разбор ответа `/proxies`: имя ноды → точки `(unix_ts, delay_ms)`.
/// `delay == 0` у mihomo = неуспешная проба. Точки сортируются по времени.
pub fn parse_proxy_history(v: &Value) -> Vec<(String, Vec<(u64, u64)>)> {
    let Some(proxies) = v.get("proxies").and_then(|p| p.as_object()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (name, p) in proxies {
        let kind = p.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if is_group_type(kind) {
            continue;
        }
        let Some(hist) = p.get("history").and_then(|h| h.as_array()) else {
            continue;
        };
        let mut pts = Vec::new();
        for item in hist {
            let Some(ts) = item
                .get("time")
                .and_then(|t| t.as_str())
                .and_then(parse_iso8601_ts)
            else {
                continue;
            };
            let delay = item
                .get("delay")
                .and_then(|d| d.as_i64())
                .map(|d| d.max(0) as u64)
                .unwrap_or(0);
            pts.push((ts, delay));
        }
        if pts.is_empty() {
            continue;
        }
        pts.sort_by_key(|p| p.0);
        out.push((name.clone(), pts));
    }
    out
}

/// Влить новые точки ноды: только `ts > last_seen`, вперёд часов не пишем.
/// Хвост серии сбоев ведётся по НОВЫМ точкам в порядке времени.
pub fn apply_points(series: &mut NodeSeries, points: &[(u64, u64)], now: u64) {
    for &(ts, delay) in points {
        if ts <= series.last_seen || ts > now + 300 {
            continue;
        }
        series.last_seen = ts;
        let bucket = series.buckets.entry(hour_of(ts)).or_insert((0, 0));
        if delay > 0 {
            bucket.0 += 1;
            series.consec_fail = 0;
            series.last_delay = Some(delay);
        } else {
            bucket.1 += 1;
            series.consec_fail += 1;
        }
    }
    let min_hour = hour_of(now.saturating_sub(WINDOW_HOURS * 3600));
    series.buckets.retain(|h, _| *h >= min_hour);
}

/// Вердикт одной ноды по окну 24ч.
pub fn verdict(series: &NodeSeries, now: u64) -> Value {
    let min_hour = hour_of(now.saturating_sub(WINDOW_HOURS * 3600));
    let (ok, fail) = series
        .buckets
        .iter()
        .filter(|(h, _)| **h >= min_hour)
        .fold((0u64, 0u64), |(o, f), (_, (a, b))| (o + a, f + b));
    let probes = ok + fail;
    let fail_rate = if probes == 0 {
        0.0
    } else {
        fail as f64 * 100.0 / probes as f64
    };
    let unstable =
        probes >= MIN_PROBES && (fail_rate > FAIL_RATE_PCT || series.consec_fail >= CONSEC_FAIL_LIMIT);
    let label = if probes < MIN_PROBES {
        "мало данных"
    } else if unstable {
        "нестабильна"
    } else {
        "ок"
    };
    json!({
        "probes": probes,
        "ok": ok,
        "fail": fail,
        "fail_rate": (fail_rate * 10.0).round() / 10.0,
        "consec_fail": series.consec_fail,
        "last_delay": series.last_delay,
        "unstable": unstable,
        "label": label,
    })
}

/// Худшие нестабильные ноды: сначала по доле сбоев, затем по серии.
fn worst_of(nodes: &BTreeMap<String, NodeSeries>, now: u64, limit: usize) -> Vec<Value> {
    let mut items: Vec<(f64, u64, Value)> = nodes
        .iter()
        .filter_map(|(name, series)| {
            let mut v = verdict(series, now);
            if v.get("unstable").and_then(|u| u.as_bool()) != Some(true) {
                return None;
            }
            v["node"] = json!(name);
            let fr = v.get("fail_rate").and_then(|x| x.as_f64()).unwrap_or(0.0);
            Some((fr, series.consec_fail, v))
        })
        .collect();
    items.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(b.1.cmp(&a.1))
    });
    items.into_iter().take(limit).map(|(_, _, v)| v).collect()
}

// ===================== Персистентность =====================

fn series_to_json(s: &NodeSeries) -> Value {
    let buckets: Vec<Value> = s
        .buckets
        .iter()
        .map(|(hour, (ok, fail))| json!({"hour": hour, "ok": ok, "fail": fail}))
        .collect();
    json!({
        "last_seen": s.last_seen,
        "consec_fail": s.consec_fail,
        "last_delay": s.last_delay,
        "buckets": buckets,
    })
}

fn instances_to_json(
    instances: &BTreeMap<String, BTreeMap<String, NodeSeries>>,
) -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::new();
    for (id, nodes) in instances {
        let mut nm = serde_json::Map::new();
        for (name, series) in nodes {
            nm.insert(name.clone(), series_to_json(series));
        }
        map.insert(id.clone(), Value::Object(nm));
    }
    map
}

fn load_from(path: &Path) -> BTreeMap<String, BTreeMap<String, NodeSeries>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return BTreeMap::new(),
    };
    let v: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            log::warn!(
                "[Ноды] {} битый ({}), статистика нод сброшена",
                path.display(),
                e
            );
            return BTreeMap::new();
        }
    };
    let mut out: BTreeMap<String, BTreeMap<String, NodeSeries>> = BTreeMap::new();
    let Some(instances) = v.get("instances").and_then(|x| x.as_object()) else {
        return out;
    };
    for (id, nodes) in instances {
        let Some(nodes) = nodes.as_object() else { continue };
        let mut nm = BTreeMap::new();
        for (name, s) in nodes {
            let Some(buckets) = s.get("buckets").and_then(|b| b.as_array()) else {
                continue;
            };
            let mut series = NodeSeries {
                last_seen: s.get("last_seen").and_then(|x| x.as_u64()).unwrap_or(0),
                consec_fail: s.get("consec_fail").and_then(|x| x.as_u64()).unwrap_or(0),
                last_delay: s.get("last_delay").and_then(|x| x.as_u64()),
                buckets: BTreeMap::new(),
            };
            for b in buckets {
                let Some(hour) = b.get("hour").and_then(|x| x.as_u64()) else {
                    continue;
                };
                let ok = b.get("ok").and_then(|x| x.as_u64()).unwrap_or(0);
                let fail = b.get("fail").and_then(|x| x.as_u64()).unwrap_or(0);
                series.buckets.insert(hour, (ok, fail));
            }
            nm.insert(name.clone(), series);
        }
        if !nm.is_empty() {
            out.insert(id.clone(), nm);
        }
    }
    out
}

fn save_to(
    path: &Path,
    instances: &BTreeMap<String, BTreeMap<String, NodeSeries>>,
) -> Result<(), String> {
    let doc = json!({
        "version": 1,
        "instances": instances_to_json(instances),
    });
    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("каталог {}: {}", dir.display(), e))?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("запись {}: {}", tmp.display(), e))?;
    crate::atomic_file::replace(&tmp, path)
}

fn ensure_loaded(slot: &mut Option<Store>) {
    if slot.is_some() {
        return;
    }
    let instances = load_from(&path());
    *slot = Some(Store {
        instances,
        dirty: false,
        last_save: now_ts(),
    });
}

fn maybe_save(store: &mut Store, now: u64) {
    if !store.dirty || now.saturating_sub(store.last_save) < SAVE_THROTTLE_SECS {
        return;
    }
    if let Err(e) = save_to(&path(), &store.instances) {
        log::warn!("[Ноды] не сохранить статистику: {}", e);
        return;
    }
    store.dirty = false;
    store.last_save = now;
}

fn save_store_now(store: &mut Store, now: u64) {
    if !store.dirty {
        return;
    }
    if let Err(e) = save_to(&path(), &store.instances) {
        log::warn!("[Ноды] не сохранить статистику: {}", e);
        return;
    }
    store.dirty = false;
    store.last_save = now;
}

// ===================== Публичный API =====================

/// Влить ответ `/proxies` в статистику ячейки. Возврат — сколько нод
/// получили новые точки. Чистая часть (разбор/окно/вердикт) — в функциях выше.
pub fn ingest_json(id: &str, v: &Value, now: u64) -> usize {
    let parsed = parse_proxy_history(v);
    if parsed.is_empty() {
        return 0;
    }
    let mut guard = lock_store();
    ensure_loaded(&mut guard);
    let Some(store) = guard.as_mut() else {
        return 0;
    };
    let entry = store.instances.entry(id.to_string()).or_default();
    let mut updated = 0;
    for (name, pts) in &parsed {
        let series = entry.entry(name.clone()).or_default();
        let before = series.last_seen;
        apply_points(series, pts, now);
        if series.last_seen > before {
            updated += 1;
        }
    }
    store.dirty = true;
    maybe_save(store, now);
    updated
}

/// Один ингест живой paid-ячейки: GET `/proxies` у её mihomo.
/// Ошибка REST — тихий debug-лог: канал мог ещё греться, это не сбой ноды.
pub fn ingest_once(id: &str) {
    match crate::paid_countries::api_get(id, "/proxies", INGEST_TIMEOUT) {
        Ok(v) => {
            let n = ingest_json(id, &v, now_ts());
            if n == 0 {
                log::debug!("[Ноды] «{}»: новых точек в history нет", id);
            }
        }
        Err(e) => log::debug!("[Ноды] «{}»: /proxies недоступен: {}", id, e),
    }
}

/// Снимок для карточки канала: число наблюдаемых нод + худшие нестабильные.
pub fn snapshot(id: &str) -> Value {
    let now = now_ts();
    let mut guard = lock_store();
    ensure_loaded(&mut guard);
    let Some(store) = guard.as_ref() else {
        return json!({"window_hours": WINDOW_HOURS, "nodes": 0, "worst": []});
    };
    let nodes = store.instances.get(id);
    let total = nodes.map(|n| n.len()).unwrap_or(0);
    let worst = nodes
        .map(|n| worst_of(n, now, WORST_LIMIT))
        .unwrap_or_default();
    json!({
        "window_hours": WINDOW_HOURS,
        "nodes": total,
        "worst": worst,
    })
}

/// Сброс статистики одной ячейки (сразу на диск).
pub fn reset(id: &str) {
    let now = now_ts();
    let mut guard = lock_store();
    ensure_loaded(&mut guard);
    let Some(store) = guard.as_mut() else { return };
    if store.instances.remove(id).is_some() {
        store.dirty = true;
        save_store_now(store, now);
    }
}

/// Сброс всей статистики нод.
pub fn reset_all() {
    let now = now_ts();
    let mut guard = lock_store();
    ensure_loaded(&mut guard);
    let Some(store) = guard.as_mut() else { return };
    store.instances.clear();
    store.dirty = true;
    save_store_now(store, now);
}

/// Ячейка удалена / сменился конфиг — статистика нод к новой привязке
/// не относится (аналог `stability::forget`).
pub fn forget(id: &str) {
    reset(id);
}

/// Принудительная запись (выход из приложения).
pub fn save_now() {
    let now = now_ts();
    let mut guard = lock_store();
    ensure_loaded(&mut guard);
    let Some(store) = guard.as_mut() else { return };
    save_store_now(store, now);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_path(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "dpi_gui_node_stability_{}_{}_{}",
            std::process::id(),
            tag,
            n
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.join("node_stability.json")
    }

    fn proxies_fixture() -> Value {
        json!({"proxies": {
            "Германия 01": {
                "type": "Vless",
                "history": [
                    {"time": "2026-12-22T10:00:00Z", "delay": 120},
                    {"time": "2026-12-22T10:05:00.500Z", "delay": 0},
                    {"time": "2026-12-22T10:10:00+00:00", "delay": 90}
                ]
            },
            "Финляндия 02": {
                "type": "Trojan",
                "history": [{"time": "2026-12-22T10:00:00Z", "delay": 0}]
            },
            "ВЫХОД": {"type": "Selector", "history": [
                {"time": "2026-12-22T10:00:00Z", "delay": 120}
            ]},
            "Без истории": {"type": "Vless", "history": []}
        }})
    }

    #[test]
    fn iso_time_parses_fraction_and_offsets() {
        let base = 1_797_933_600u64; // 2026-12-22T10:00:00Z
        assert_eq!(parse_iso8601_ts("2026-12-22T10:00:00Z"), Some(base));
        assert_eq!(parse_iso8601_ts("2026-12-22T10:00:00.500Z"), Some(base));
        assert_eq!(parse_iso8601_ts("2026-12-22T13:00:00+03:00"), Some(base));
        assert_eq!(parse_iso8601_ts("2026-12-22T05:00:00-0500"), Some(base));
        assert_eq!(parse_iso8601_ts("2026-12-22"), None);
        assert_eq!(parse_iso8601_ts("not a date"), None);
    }

    #[test]
    fn parse_skips_groups_and_empty_history() {
        let parsed = parse_proxy_history(&proxies_fixture());
        let names: Vec<&str> = parsed.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["Германия 01", "Финляндия 02"]);
        let (_, pts) = &parsed[0];
        assert_eq!(pts.len(), 3);
        assert_eq!(pts[0].1, 120);
        assert_eq!(pts[1].1, 0);
    }

    #[test]
    fn apply_dedupes_by_time_and_tracks_consec_fail() {
        let now = 1_797_936_000u64; // 10:40Z
        let parsed = parse_proxy_history(&proxies_fixture());
        let (_, pts) = &parsed[0];
        let mut series = NodeSeries::default();
        apply_points(&mut series, pts, now);
        assert_eq!(series.last_seen, pts[2].0);
        assert_eq!(series.consec_fail, 0); // последняя точка успешна
        assert_eq!(series.last_delay, Some(90));
        let total: u64 = series
            .buckets
            .values()
            .map(|(o, f)| o + f)
            .sum();
        assert_eq!(total, 3);

        // Повторный ингест тех же точек не должен их задваивать.
        apply_points(&mut series, pts, now);
        let total_again: u64 = series
            .buckets
            .values()
            .map(|(o, f)| o + f)
            .sum();
        assert_eq!(total_again, 3);
        assert_eq!(series.last_seen, pts[2].0);
    }

    #[test]
    fn consec_fail_counts_new_failures_only() {
        let now = 1_797_936_000u64;
        let mut series = NodeSeries::default();
        let pts: Vec<(u64, u64)> = (0..6)
            .map(|i| (now - 600 + i * 60, 0))
            .collect();
        apply_points(&mut series, &pts, now);
        assert_eq!(series.consec_fail, 6);
        // Успешная точка обнуляет серию.
        apply_points(&mut series, &[(now, 55)], now);
        assert_eq!(series.consec_fail, 0);
        assert_eq!(series.last_delay, Some(55));
    }

    #[test]
    fn verdict_thresholds_are_honest() {
        let now = 1_797_936_000u64;
        // 14 проб (меньше MIN_PROBES) — «мало данных», даже если все сбои.
        let mut s = NodeSeries::default();
        s.buckets.insert(hour_of(now), (0, 14));
        s.consec_fail = 14;
        let v = verdict(&s, now);
        assert_eq!(v["label"], "мало данных");
        assert_eq!(v["unstable"], false);

        // 15 проб, 4 сбоя = 26.7% — нестабильна по доле.
        let mut s = NodeSeries::default();
        s.buckets.insert(hour_of(now), (11, 4));
        s.consec_fail = 1;
        let v = verdict(&s, now);
        assert_eq!(v["unstable"], true);
        assert_eq!(v["label"], "нестабильна");
        assert_eq!(v["probes"], 15);

        // 15 проб, 2 сбоя = 13.3%, но серия 5 — нестабильна.
        let mut s = NodeSeries::default();
        s.buckets.insert(hour_of(now), (13, 2));
        s.consec_fail = CONSEC_FAIL_LIMIT;
        assert_eq!(verdict(&s, now)["unstable"], true);

        // 15 проб, 2 сбоя, серия 2 — ок.
        let mut s = NodeSeries::default();
        s.buckets.insert(hour_of(now), (13, 2));
        s.consec_fail = 2;
        let v = verdict(&s, now);
        assert_eq!(v["unstable"], false);
        assert_eq!(v["label"], "ок");
    }

    #[test]
    fn old_buckets_are_pruned_out_of_window() {
        let now = 1_797_936_000u64;
        let mut series = NodeSeries::default();
        series.buckets.insert(hour_of(now - 30 * 3600), (5, 5));
        series.buckets.insert(hour_of(now - 2 * 3600), (3, 1));
        apply_points(&mut series, &[(now, 100)], now);
        assert!(!series.buckets.contains_key(&hour_of(now - 30 * 3600)));
        assert!(series.buckets.contains_key(&hour_of(now - 2 * 3600)));
        let v = verdict(&series, now);
        assert_eq!(v["probes"], 5); // 4 старых в окне + новая
    }

    #[test]
    fn worst_nodes_sorted_and_limited() {
        let now = 1_797_936_000u64;
        let mut nodes: BTreeMap<String, NodeSeries> = BTreeMap::new();
        for (i, fails) in [(0, 8u64), (1, 6), (2, 1)] {
            let mut s = NodeSeries::default();
            s.buckets.insert(hour_of(now), (10u64, fails));
            s.consec_fail = 1;
            nodes.insert(format!("node-{}", i), s);
        }
        let worst = worst_of(&nodes, now, 2);
        assert_eq!(worst.len(), 2);
        assert_eq!(worst[0]["node"], "node-0");
        assert_eq!(worst[1]["node"], "node-1");
        assert_eq!(worst[0]["label"], "нестабильна");
        // Проб мало (11) — node-2 не в списке ещё и из-за порога проб.
        assert!(worst.iter().all(|w| w["probes"].as_u64().unwrap() >= MIN_PROBES));
    }

    #[test]
    fn persistence_roundtrip() {
        let path = temp_path("roundtrip");
        let mut instances: BTreeMap<String, BTreeMap<String, NodeSeries>> = BTreeMap::new();
        let mut series = NodeSeries {
            last_seen: 1_797_936_000,
            consec_fail: 2,
            last_delay: Some(77),
            buckets: BTreeMap::new(),
        };
        series.buckets.insert(hour_of(1_797_936_000), (9, 2));
        let mut nodes = BTreeMap::new();
        nodes.insert("Германия 01".to_string(), series);
        instances.insert("paid-1".to_string(), nodes);

        save_to(&path, &instances).expect("save");
        let loaded = load_from(&path);
        assert_eq!(loaded, instances);
    }
}
