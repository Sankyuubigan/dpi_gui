//! SSOT учёта стабильности каналов (Этап 4, 02-ответ спеца).
//!
//! Считаем долю УСПЕШНЫХ ПРОБ через сам канал (1/мин), а не «долю запросов
//! пользователя»: это честная метрика доступности канала, но не SLA.
//! Окно — 24ч по часовым бакетам; процент показываем только при ≥20 пробах
//! и ≥1ч наблюдения (иначе «наблюдаем: N/20»). Ярлык «стабилен (24ч)» —
//! только при ≥99.5% И ≥20 непустых часовых бакетов (§9: сутки наблюдения).
//!
//! Источники событий (без лишнего трафика):
//! - WG/WARP/AWG/PAWG/PSIPHON — существующие гарды (`reserve`/`warp_ops`),
//!   ОДНО событие на раунд (не на каждый внутренний probe_204);
//! - PAID/DPI — собственный лёгкий пробер раз в 60с (у них гардов нет).
//!   DPI — ДВА раздельных ряда: TCP 204 через SOCKS5-listener ячейки и
//!   UDP STUN через живой DPI-пул (02-ответ: раздельные TCP/UDP для DPI).
//!
//! Персистентность: `AppData/Local/DPI_GUI/proxy/stability.json`, атомарная
//! запись (tmp+rename), троттл не чаще раза в 60с + принудительно при выходе.
//! Личных данных нет (только счётчики), но файл всё равно в AppData, не в репо.

use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::metrics_contract::{
    CHANNEL_MIN_PROBES as MIN_PROBES, CHANNEL_MIN_SPAN_SECS as MIN_SPAN_SECS,
    CHANNEL_PROBE_LABEL, CHANNEL_PROBE_URL, CHANNEL_STABLE_COVERED_HOURS as STABLE_COVERED_HOURS,
    CHANNEL_STABLE_PERCENT as STABLE_PERCENT, WINDOW_HOURS,
};

/// Окно агрегации — сутки (почасовые бакеты).
/// Интервал пробера PAID/DPI.
pub const PROBE_INTERVAL_SECS: u64 = 60;
/// Таймаут одной пробы.
pub const PROBE_TIMEOUT_SECS: u64 = 10;
/// Троттл записи на диск.
pub const SAVE_THROTTLE_SECS: u64 = 60;
/// Сколько последних проб держим для блока «сейчас» (10 = последние ~10 мин).
const RECENT_LIMIT: usize = 10;
/// Максимум ключей в разбивке по выходам.
const EXIT_KEYS_LIMIT: usize = 32;

#[derive(Clone, Debug, Default)]
struct Bucket {
    hour: u64,
    ok: u64,
    fail: u64,
}

#[derive(Clone, Debug, Default)]
struct ProbeSample {
    ts: u64,
    ok: bool,
    err: String,
    exit_group: String,
    exit_node: String,
}

#[derive(Clone, Debug, Default)]
struct History {
    buckets: Vec<Bucket>,
    ok_total: u64,
    fail_total: u64,
    last_ok_ts: u64,
    last_fail_ts: u64,
    last_error: String,
    config_epoch: String,
    first_ts: u64,
    last_ts: u64,
    recent: VecDeque<ProbeSample>,
    /// 24ч-бакеты по выбранному выходу (selected entry MATCH-группы).
    by_exit: BTreeMap<String, Vec<Bucket>>,
}

struct Store {
    instances: BTreeMap<String, History>,
    /// Второй ряд для DPI — UDP-пробы (STUN). Хранится отдельно от TCP,
    /// в вердикт TCP не подмешивается (раздельные TCP/UDP для DPI).
    udp: BTreeMap<String, History>,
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
    crate::proxy_core::proxy_dir().join("stability.json")
}

fn lock_store() -> std::sync::MutexGuard<'static, Option<Store>> {
    STORE.lock().unwrap_or_else(|e| e.into_inner())
}

// ===================== Чистые функции (тестируемые) =====================

/// Строгая классификация нейтральной пробы `generate_204` (правка 2 спеца):
/// успех ТОЛЬКО при HTTP 204. Заглушка 200/302, 403/451/CF 1009, 5xx и
/// отсутствие ответа — провал канала (на нейтральном эндпоинте это
/// вмешательство/битый выход, а не политика сайта).
pub fn classify_204(status: Option<u16>) -> (bool, String) {
    match status {
        Some(204) => (true, String::new()),
        Some(code) => (false, format!("HTTP {}", code)),
        None => (false, "нет ответа".to_string()),
    }
}

fn bump_buckets(buckets: &mut Vec<Bucket>, ok: bool, ts: u64) {
    let hour = hour_of(ts);
    if let Some(b) = buckets.last_mut().filter(|b| b.hour == hour) {
        if ok {
            b.ok += 1;
        } else {
            b.fail += 1;
        }
    } else {
        buckets.push(Bucket {
            hour,
            ok: u64::from(ok),
            fail: u64::from(!ok),
        });
    }
    buckets.retain(|b| b.hour + WINDOW_HOURS > hour);
}

/// Записать событие с атрибуцией выхода (чистая, без глобального состояния).
fn apply_probe_at(
    h: &mut History,
    ok: bool,
    err: &str,
    ts: u64,
    exit_group: &str,
    exit_node: &str,
) {
    let hour = hour_of(ts);
    if h.first_ts == 0 {
        h.first_ts = ts;
    }
    h.last_ts = ts;
    bump_buckets(&mut h.buckets, ok, ts);
    if ok {
        h.ok_total += 1;
        h.last_ok_ts = ts;
    } else {
        h.fail_total += 1;
        h.last_fail_ts = ts;
        h.last_error = err.to_string();
    }
    h.recent.push_back(ProbeSample {
        ts,
        ok,
        err: if ok { String::new() } else { err.to_string() },
        exit_group: exit_group.to_string(),
        exit_node: exit_node.to_string(),
    });
    while h.recent.len() > RECENT_LIMIT {
        h.recent.pop_front();
    }
    if !exit_group.is_empty() {
        bump_buckets(h.by_exit.entry(exit_group.to_string()).or_default(), ok, ts);
        while h.by_exit.len() > EXIT_KEYS_LIMIT {
            let victim = h
                .by_exit
                .iter()
                .min_by_key(|(_, bs)| {
                    bs.iter()
                        .map(|b| b.fail * 1_000_000 + b.ok)
                        .sum::<u64>()
                })
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    h.by_exit.remove(&k);
                }
                None => break,
            }
        }
    }
}

/// Записать одно событие в историю (обратная совместимость для guard-каналов).
fn apply_probe(h: &mut History, ok: bool, err: &str, ts: u64) {
    apply_probe_at(h, ok, err, ts, "", "");
}

/// Суммы по окну 24ч: (ok, fail, непустых часов).
fn window_stats(h: &History, now: u64) -> (u64, u64, u64) {
    let hour = hour_of(now);
    let mut ok = 0;
    let mut fail = 0;
    let mut covered = 0;
    for b in &h.buckets {
        if b.hour + WINDOW_HOURS <= hour {
            continue;
        }
        ok += b.ok;
        fail += b.fail;
        covered += 1;
    }
    (ok, fail, covered)
}

/// Вердикт по окну: процент, достаточность данных, тир и ярлык.
/// Пороги и тиры — SSOT в `metrics_contract`.
pub fn verdict(ok: u64, fail: u64, covered_hours: u64, span_secs: u64) -> Value {
    let probes = ok + fail;
    let percent = if probes == 0 {
        0.0
    } else {
        (ok as f64) * 100.0 / (probes as f64)
    };
    let sufficient = probes >= MIN_PROBES && span_secs >= MIN_SPAN_SECS;
    let (tier, label) = crate::metrics_contract::channel_tier(percent, covered_hours, sufficient);
    json!({
        "percent": (percent * 10.0).round() / 10.0,
        "ok": ok,
        "fail": fail,
        "probes": probes,
        "window_hours": WINDOW_HOURS,
        "covered_hours": covered_hours,
        "sufficient": sufficient,
        "tier": tier,
        "label": label,
        "min_probes": MIN_PROBES,
        "probe_url": CHANNEL_PROBE_URL,
        "probe_label": CHANNEL_PROBE_LABEL,
        "stable_covered_hours": STABLE_COVERED_HOURS,
    })
}

// ===================== Персистентность =====================

fn load_histories(v: &Value) -> BTreeMap<String, History> {
    let mut out = BTreeMap::new();
    let Some(map) = v.get("instances").and_then(|x| x.as_object()) else {
        return out;
    };
    for (id, h) in map {
        let mut hist = History {
            ok_total: h.get("ok_total").and_then(|x| x.as_u64()).unwrap_or(0),
            fail_total: h.get("fail_total").and_then(|x| x.as_u64()).unwrap_or(0),
            last_ok_ts: h.get("last_ok_ts").and_then(|x| x.as_u64()).unwrap_or(0),
            last_fail_ts: h.get("last_fail_ts").and_then(|x| x.as_u64()).unwrap_or(0),
            last_error: h
                .get("last_error")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            config_epoch: h
                .get("config_epoch")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            first_ts: h.get("first_ts").and_then(|x| x.as_u64()).unwrap_or(0),
            last_ts: h.get("last_ts").and_then(|x| x.as_u64()).unwrap_or(0),
            ..Default::default()
        };
        if let Some(arr) = h.get("buckets").and_then(|x| x.as_array()) {
            for b in arr {
                hist.buckets.push(Bucket {
                    hour: b.get("hour").and_then(|x| x.as_u64()).unwrap_or(0),
                    ok: b.get("ok").and_then(|x| x.as_u64()).unwrap_or(0),
                    fail: b.get("fail").and_then(|x| x.as_u64()).unwrap_or(0),
                });
            }
        }
        hist.buckets.sort_by_key(|b| b.hour);
        if let Some(arr) = h.get("recent").and_then(|x| x.as_array()) {
            for r in arr {
                hist.recent.push_back(ProbeSample {
                    ts: r.get("ts").and_then(|x| x.as_u64()).unwrap_or(0),
                    ok: r.get("ok").and_then(|x| x.as_bool()).unwrap_or(false),
                    err: r.get("err").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                    exit_group: r
                        .get("exit_group")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    exit_node: r
                        .get("exit_node")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                });
            }
        }
        if let Some(map) = h.get("by_exit").and_then(|x| x.as_object()) {
            for (exit, arr) in map {
                let mut bs = Vec::new();
                if let Some(arr) = arr.as_array() {
                    for b in arr {
                        bs.push(Bucket {
                            hour: b.get("hour").and_then(|x| x.as_u64()).unwrap_or(0),
                            ok: b.get("ok").and_then(|x| x.as_u64()).unwrap_or(0),
                            fail: b.get("fail").and_then(|x| x.as_u64()).unwrap_or(0),
                        });
                    }
                }
                bs.sort_by_key(|b| b.hour);
                hist.by_exit.insert(exit.clone(), bs);
            }
        }
        out.insert(id.clone(), hist);
    }
    out
}

/// Загрузка файла: (TCP/общие ряды, UDP-ряды DPI). Битый файл — пусто.
fn load_from(path: &Path) -> (BTreeMap<String, History>, BTreeMap<String, History>) {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return (BTreeMap::new(), BTreeMap::new()),
    };
    let v: Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            // Битый файл = пустая история + честный лог, не паника.
            log::warn!(
                "[Стабильность] {} битый ({}), история сброшена",
                path.display(),
                e
            );
            return (BTreeMap::new(), BTreeMap::new());
        }
    };
    let main = load_histories(&v);
    let udp = v
        .get("udp")
        .map(|u| load_histories(&json!({ "instances": u })))
        .unwrap_or_default();
    (main, udp)
}

fn histories_to_json(instances: &BTreeMap<String, History>) -> serde_json::Map<String, Value> {
    let mut map = serde_json::Map::new();
    for (id, h) in instances {
        let buckets: Vec<Value> = h
            .buckets
            .iter()
            .map(|b| json!({ "hour": b.hour, "ok": b.ok, "fail": b.fail }))
            .collect();
        let recent: Vec<Value> = h
            .recent
            .iter()
            .map(|r| {
                json!({
                    "ts": r.ts, "ok": r.ok, "err": r.err,
                    "exit_group": r.exit_group, "exit_node": r.exit_node
                })
            })
            .collect();
        let mut by_exit = serde_json::Map::new();
        for (exit, bs) in &h.by_exit {
            let arr: Vec<Value> = bs
                .iter()
                .map(|b| json!({ "hour": b.hour, "ok": b.ok, "fail": b.fail }))
                .collect();
            by_exit.insert(exit.clone(), json!(arr));
        }
        map.insert(
            id.clone(),
            json!({
                "buckets": buckets,
                "ok_total": h.ok_total,
                "fail_total": h.fail_total,
                "last_ok_ts": h.last_ok_ts,
                "last_fail_ts": h.last_fail_ts,
                "last_error": h.last_error,
                "config_epoch": h.config_epoch,
                "first_ts": h.first_ts,
                "last_ts": h.last_ts,
                "recent": recent,
                "by_exit": by_exit,
            }),
        );
    }
    map
}

fn save_to(
    path: &Path,
    instances: &BTreeMap<String, History>,
    udp: &BTreeMap<String, History>,
) -> Result<(), String> {
    let doc = json!({
        "version": 3,
        "instances": histories_to_json(instances),
        "udp": histories_to_json(udp),
    });
    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("каталог стабильности {}: {}", dir.display(), e))?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("запись {}: {}", tmp.display(), e))?;
    crate::atomic_file::replace(&tmp, path)
}

fn ensure_loaded(slot: &mut Option<Store>) {
    if slot.is_some() {
        return;
    }
    let (instances, udp) = load_from(&path());
    *slot = Some(Store {
        instances,
        udp,
        dirty: false,
        last_save: now_ts(),
    });
}

fn maybe_save(store: &mut Store, now: u64) {
    if !store.dirty || now.saturating_sub(store.last_save) < SAVE_THROTTLE_SECS {
        return;
    }
    match save_to(&path(), &store.instances, &store.udp) {
        Ok(()) => {
            store.dirty = false;
            store.last_save = now;
        }
        Err(e) => log::warn!("[Стабильность] сохранение не удалось: {}", e),
    }
}

fn save_store_now(store: &mut Store, now: u64) {
    match save_to(&path(), &store.instances, &store.udp) {
        Ok(()) => {
            store.dirty = false;
            store.last_save = now;
        }
        Err(e) => log::warn!("[Стабильность] запись не удалась: {}", e),
    }
}

// ===================== Публичный API =====================

/// Загрузить историю при старте (кэш в памяти; диск на каждый poll не читаем).
pub fn init() {
    let mut guard = lock_store();
    ensure_loaded(&mut guard);
    if let Some(store) = guard.as_ref() {
        log::info!(
            "[Стабильность] история загружена: ячеек {}",
            store.instances.len()
        );
    }
}

/// Одно событие пробы канала с атрибуцией текущего выхода.
pub fn record_probe_meta(
    id: &str,
    ok: bool,
    err: &str,
    exit_group: &str,
    exit_node: &str,
) {
    let now = now_ts();
    let mut guard = lock_store();
    ensure_loaded(&mut guard);
    let Some(store) = guard.as_mut() else { return };
    let h = store.instances.entry(id.to_string()).or_default();
    apply_probe_at(h, ok, err, now, exit_group, exit_node);
    store.dirty = true;
    maybe_save(store, now);
}

/// Одно событие пробы канала (ok/fail + текст ошибки при провале).
pub fn record_probe(id: &str, ok: bool, err: &str) {
    record_probe_meta(id, ok, err, "", "");
}

/// Одно UDP-событие пробера DPI (STUN через живой DPI-пул). Отдельный ряд:
/// в TCP-вердикт не подмешивается, в snapshot отдаётся полем `udp`.
pub fn record_probe_udp(id: &str, ok: bool, err: &str) {
    let now = now_ts();
    let mut guard = lock_store();
    ensure_loaded(&mut guard);
    let Some(store) = guard.as_mut() else { return };
    let h = store.udp.entry(id.to_string()).or_default();
    apply_probe(h, ok, err, now);
    store.dirty = true;
    maybe_save(store, now);
}

/// Длина наблюдения ТОЛЬКО по бакетам внутри текущего 24ч-окна:
/// `first_ts` не должен становиться вечно старым после ротации.
fn window_span(h: &History, now: u64) -> u64 {
    let hour = hour_of(now);
    let oldest = h
        .buckets
        .iter()
        .filter(|b| b.hour + WINDOW_HOURS > hour)
        .map(|b| b.hour)
        .min();
    match oldest {
        Some(oh) => h.last_ts.saturating_sub(oh * 3600),
        None => 0,
    }
}

/// Блок «сейчас»: последние 10 проб.
fn recent_view(h: Option<&History>) -> Value {
    let Some(h) = h else {
        return json!({
            "ok": 0, "fail": 0, "total": 0, "consec_fail": 0,
            "last_ts": 0, "last_ok": false, "last_error": "",
            "last_exit_group": "", "last_exit_node": ""
        });
    };
    let mut ok = 0u64;
    let mut fail = 0u64;
    for r in &h.recent {
        if r.ok {
            ok += 1;
        } else {
            fail += 1;
        }
    }
    let mut consec = 0u64;
    for r in h.recent.iter().rev() {
        if r.ok {
            break;
        }
        consec += 1;
    }
    let last = h.recent.back();
    json!({
        "ok": ok,
        "fail": fail,
        "total": ok + fail,
        "consec_fail": consec,
        "last_ts": last.map(|r| r.ts).unwrap_or(0),
        "last_ok": last.map(|r| r.ok).unwrap_or(false),
        "last_error": last.map(|r| r.err.clone()).unwrap_or_default(),
        "last_exit_group": last.map(|r| r.exit_group.clone()).unwrap_or_default(),
        "last_exit_node": last.map(|r| r.exit_node.clone()).unwrap_or_default(),
    })
}

/// Топ-5 выходов по числу сбоев за 24ч.
fn exit_breakdown(h: Option<&History>, now: u64) -> Vec<Value> {
    let Some(h) = h else { return Vec::new() };
    let hour = hour_of(now);
    let mut items: Vec<(u64, f64, Value)> = h
        .by_exit
        .iter()
        .filter_map(|(exit, buckets)| {
            let mut ok = 0u64;
            let mut fail = 0u64;
            for b in buckets {
                if b.hour + WINDOW_HOURS <= hour {
                    continue;
                }
                ok += b.ok;
                fail += b.fail;
            }
            if fail == 0 {
                return None;
            }
            let total = ok + fail;
            let rate = if total == 0 {
                0.0
            } else {
                fail as f64 * 100.0 / total as f64
            };
            Some((
                fail,
                rate,
                json!({
                    "exit": exit,
                    "ok": ok,
                    "fail": fail,
                    "fail_rate": (rate * 10.0).round() / 10.0,
                }),
            ))
        })
        .collect();
    items.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal))
    });
    items.into_iter().take(5).map(|(_, _, v)| v).collect()
}

/// Вердикт одной серии по истории (или пустой вердикт, если истории нет).
fn history_verdict(h: Option<&History>, now: u64) -> Value {
    let Some(h) = h else {
        let mut v = verdict(0, 0, 0, 0);
        v["last_error"] = json!("");
        v["last_fail_ts"] = json!(0);
        v["ok_total"] = json!(0);
        v["fail_total"] = json!(0);
        return v;
    };
    let (ok, fail, covered) = window_stats(h, now);
    let span = window_span(h, now);
    let mut v = verdict(ok, fail, covered, span);
    v["last_error"] = json!(h.last_error);
    v["last_fail_ts"] = json!(h.last_fail_ts);
    v["ok_total"] = json!(h.ok_total);
    v["fail_total"] = json!(h.fail_total);
    v
}

/// Снимок стабильности ячейки для карточки `channels::state()`.
/// Для DPI добавлено поле `udp` — второй ряд (STUN), отдельно от TCP.
pub fn snapshot(id: &str) -> Value {
    let now = now_ts();
    let mut guard = lock_store();
    ensure_loaded(&mut guard);
    let Some(store) = guard.as_ref() else {
        return json!({});
    };
    let h = store.instances.get(id);
    let mut v = history_verdict(h, now);
    v["source"] = json!(source_for(id));
    v["recent"] = recent_view(h);
    v["exit_breakdown"] = json!(exit_breakdown(h, now));
    if crate::channels::instance_kind(id).as_deref() == Some(crate::channels::DPI) {
        let mut u = history_verdict(store.udp.get(id), now);
        u["source"] = json!("prober");
        v["udp"] = u;
    }
    v
}

/// Источник событий ячейки: гард (WG/warp-типы) или собственный пробер.
fn source_for(id: &str) -> &'static str {
    match crate::channels::instance_kind(id).as_deref() {
        Some(crate::channels::PAID)
        | Some(crate::channels::DPI)
        | Some(crate::channels::COMBO) => "prober",
        Some(crate::channels::WG)
        | Some(crate::channels::WARP)
        | Some(crate::channels::AWG)
        | Some(crate::channels::PAWG)
        | Some(crate::channels::PSIPHON) => "guard",
        _ => "",
    }
}

/// Сбросить историю одной ячейки (сразу на диск).
pub fn reset(id: &str) {
    let now = now_ts();
    let mut guard = lock_store();
    ensure_loaded(&mut guard);
    let Some(store) = guard.as_mut() else { return };
    let removed = store.instances.remove(id).is_some();
    let removed_udp = store.udp.remove(id).is_some();
    if removed || removed_udp {
        store.dirty = true;
        save_store_now(store, now);
    }
}

/// Сброс истории всех ячеек (ручная команда `stability_reset` без id).
pub fn reset_all() {
    let now = now_ts();
    let mut guard = lock_store();
    ensure_loaded(&mut guard);
    let Some(store) = guard.as_mut() else { return };
    store.instances.clear();
    store.udp.clear();
    store.dirty = true;
    save_store_now(store, now);
}

/// Сменилась привязка конфига/DPI-профиль — поведение канала другое,
/// старая история к нему не относится (правка 7 спеца).
pub fn reset_on_config_change(id: &str) {
    reset(id);
    log::info!(
        "[Стабильность] история «{}» сброшена: сменилась привязка конфига",
        id
    );
}

/// Ячейка удалена: остановить пробер и удалить запись из истории.
pub fn forget(id: &str) {
    stop_prober(id);
    reset(id);
}

/// Принудительная запись (выход из приложения).
pub fn save_now() {
    let now = now_ts();
    let mut guard = lock_store();
    ensure_loaded(&mut guard);
    let Some(store) = guard.as_mut() else { return };
    if !store.dirty {
        return;
    }
    save_store_now(store, now);
}

// ===================== Пробер PAID/DPI =====================

/// Per-instance generation-токены (общий helper `generation.rs`, правка 6
/// спеца): быстрый stop+start за <1с не плодит два потока на одну ячейку —
/// старый видит чужую генерацию.
static PROBERS: crate::generation::GenerationTokens = crate::generation::GenerationTokens::new();

fn prober_register(id: &str) -> u64 {
    PROBERS.register_replace(id)
}

fn prober_active(id: &str, generation: u64) -> bool {
    PROBERS.is_generation_active(id, generation)
}

/// Остановить пробер ячейки (no-op, если его нет).
pub fn stop_prober(id: &str) {
    PROBERS.stop(id);
}

/// Остановить все проберы (выход из приложения).
pub fn stop_all_probers() {
    PROBERS.stop_all();
}

/// Крутится ли пробер ячейки (для тестов/диагностики).
pub fn prober_running(id: &str) -> bool {
    PROBERS.is_active(id)
}

/// Старт лёгкого пробера для PAID/DPI (идемпотентно: старая генерация умирает).
pub fn start_prober(app: &tauri::AppHandle, id: &str) {
    let kind = crate::channels::instance_kind(id).unwrap_or_default();
    if kind != crate::channels::PAID
        && kind != crate::channels::DPI
        && kind != crate::channels::COMBO
    {
        return;
    }
    let generation = prober_register(id);
    let app = app.clone();
    let id_owned = id.to_string();
    std::thread::spawn(move || prober_loop(app, id_owned, generation));
}

fn prober_loop(app: tauri::AppHandle, id: String, generation: u64) {
    let _ = tauri::Emitter::emit(
        &app,
        "log",
        format!(
            "[Стабильность] пробер «{}» запущен ({}с, целевой хост {})",
            id, PROBE_INTERVAL_SECS, CHANNEL_PROBE_URL
        ),
    );
    // Первая проба — через 5с (быстрый честный сигнал), дальше раз в 60с.
    let mut wait_secs = 5u64;
    loop {
        for _ in 0..wait_secs {
            if !prober_active(&id, generation) {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        wait_secs = PROBE_INTERVAL_SECS;
        if !prober_active(&id, generation) {
            return;
        }
        // Канал выключен юзером — пробер не нужен (история сохраняется).
        if !crate::channels::enabled(&id) {
            return;
        }
        let kind = crate::channels::instance_kind(&id).unwrap_or_default();
        // PAID: до пробы фиксируем текущий выход, чтобы приписать сбой
        // конкретной группе/ноде; ошибка резолва = пустая атрибуция, не сбой.
        let exit = if kind == crate::channels::PAID {
            crate::mihomo_api::resolve_exit(&id, Duration::from_secs(2))
        } else {
            None
        };
        let (group, node) = match exit {
            Some((g, n)) => (g, n),
            None => (String::new(), String::new()),
        };
        let (ok, err) = probe_once(&id);
        record_probe_meta(&id, ok, &err, &group, &node);
        // PAID — рядом ингест истории нод из mihomo `/proxies` (Этап 5):
        // та же 60-секундная каденция, отдельный файл node_stability.json.
        if kind == crate::channels::PAID {
            crate::node_stability::ingest_once(&id);
        }
        if !ok {
            log::debug!("[Стабильность] «{}»: TCP-проба не прошла: {}", id, err);
        }
        // DPI — второй, независимый ряд: UDP STUN через живой DPI-пул.
        if kind == crate::channels::DPI {
            let (udp_ok, udp_err) = match crate::voice_probe::probe_stun_once(
                crate::voice_probe::ProbePath::LiveDpi,
            ) {
                Ok(_rtt) => (true, String::new()),
                Err(e) => (false, e),
            };
            record_probe_udp(&id, udp_ok, &udp_err);
            if !udp_ok {
                log::debug!("[Стабильность] «{}»: UDP-проба не прошла: {}", id, udp_err);
            }
        }
    }
}

/// Одна проба через живой транспорт ячейки. DPI — SOCKS5-listener из ССОТ
/// (`dpi_channel::live_endpoint`, не хардкод 7903), только TCP.
fn probe_once(id: &str) -> (bool, String) {
    let kind = crate::channels::instance_kind(id).unwrap_or_default();
    let proxy_url = if kind == crate::channels::DPI {
        match crate::dpi_channel::live_endpoint() {
            Ok(addr) => format!("socks5h://{}", addr),
            Err(e) => return (false, format!("SOCKS5-listener: {}", e)),
        }
    } else if kind == crate::channels::COMBO {
        match crate::proxy_core::instance_port(id) {
            Some(port) => format!("socks5h://127.0.0.1:{}", port),
            None => return (false, "combo-listener не поднят".to_string()),
        }
    } else {
        match crate::proxy_core::instance_port(id) {
            Some(port) => format!("http://127.0.0.1:{}", port),
            None => return (false, "порт ячейки не поднят".to_string()),
        }
    };
    let proxy = match reqwest::Proxy::all(&proxy_url) {
        Ok(p) => p,
        Err(e) => return (false, format!("плохой адрес прокси: {}", e)),
    };
    let client = match reqwest::blocking::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(PROBE_TIMEOUT_SECS))
        .connect_timeout(Duration::from_secs(8))
        .build()
    {
        Ok(c) => c,
        Err(e) => return (false, format!("не собрать клиент проб: {}", e)),
    };
    match client.get(CHANNEL_PROBE_URL).send() {
        Ok(r) => classify_204(Some(r.status().as_u16())),
        Err(e) => (false, format!("нет ответа: {}", e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "dpi_gui_stability_{}_{}_{}",
            std::process::id(),
            tag,
            n
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.join("stability.json")
    }

    #[test]
    fn classify_204_is_strict() {
        assert_eq!(classify_204(Some(204)), (true, String::new()));
        for code in [200u16, 301, 302, 403, 451, 500, 503] {
            let (ok, err) = classify_204(Some(code));
            assert!(!ok, "HTTP {} не может быть успехом нейтральной пробы", code);
            assert_eq!(err, format!("HTTP {}", code));
        }
        let (ok, err) = classify_204(None);
        assert!(!ok);
        assert_eq!(err, "нет ответа");
    }

    #[test]
    fn verdict_requires_data_and_full_day_for_stable() {
        // Мало проб — «наблюдаем», даже при 100%.
        let v = verdict(10, 0, 1, 600);
        assert_eq!(v["label"], "наблюдаем");
        assert_eq!(v["sufficient"], false);
        // 20 проб, но наблюдение < 1ч — всё ещё «наблюдаем».
        let v = verdict(20, 0, 1, 600);
        assert_eq!(v["label"], "наблюдаем");
        // 99.6% и 20 непустых часов — «стабилен (24ч)».
        let v = verdict(996, 4, 20, 86_400);
        assert_eq!(v["label"], "стабилен (24ч)");
        assert_eq!(v["percent"], 99.6);
        // 99.6%, но покрытие 5ч — НЕ «стабилен (24ч)» и НЕ «редкие сбои»:
        // честный тир «пока ок (5ч/24ч)».
        let v = verdict(996, 4, 5, 18_000);
        assert_eq!(v["tier"], "accumulating_ok");
        assert_eq!(v["label"], "пока ок (5ч/24ч)");
        // 98% — редкие сбои; 95% — сбои; 80% — нестабилен.
        assert_eq!(verdict(98, 2, 24, 86_400)["label"], "редкие сбои");
        assert_eq!(verdict(95, 5, 24, 86_400)["label"], "сбои");
        assert_eq!(verdict(80, 20, 24, 86_400)["label"], "нестабилен");
        // Нет данных — 0%, «наблюдаем», не 100%.
        let v = verdict(0, 0, 0, 0);
        assert_eq!(v["percent"], 0.0);
        assert_eq!(v["label"], "наблюдаем");
    }

    #[test]
    fn buckets_evict_older_than_window() {
        let mut h = History::default();
        let hour = 500_000u64;
        let t0 = hour * 3600 + 10;
        apply_probe(&mut h, true, "", t0);
        apply_probe(&mut h, false, "HTTP 403", t0 + 5);
        assert_eq!(h.buckets.len(), 1);
        assert_eq!(h.buckets[0].ok, 1);
        assert_eq!(h.buckets[0].fail, 1);
        // Через 25 часов старый бакет выпадает из окна.
        let t1 = (hour + 25) * 3600;
        apply_probe(&mut h, true, "", t1);
        assert_eq!(h.buckets.len(), 1, "старый бакет выкинут");
        assert_eq!(h.buckets[0].hour, hour + 25);
        let (ok, fail, covered) = window_stats(&h, t1);
        assert_eq!((ok, fail, covered), (1, 0, 1));
        // Лайфтайм-тоталы не режутся окном.
        assert_eq!((h.ok_total, h.fail_total), (2, 1));
        assert_eq!(h.last_error, "HTTP 403");
    }

    #[test]
    fn histories_are_isolated_per_instance() {
        let mut a = History::default();
        let mut b = History::default();
        let t = 600_000u64 * 3600;
        apply_probe(&mut a, true, "", t);
        apply_probe(&mut b, false, "нет ответа", t);
        assert_eq!(window_stats(&a, t), (1, 0, 1));
        assert_eq!(window_stats(&b, t), (0, 1, 1));
        assert_eq!(a.last_error, "");
        assert_eq!(b.last_error, "нет ответа");
    }

    #[test]
    fn persistence_roundtrip_and_broken_file() {
        let p = temp_path("roundtrip");
        let mut map = BTreeMap::new();
        let mut h = History::default();
        apply_probe(&mut h, true, "", 700_000 * 3600);
        apply_probe(&mut h, false, "HTTP 451", 700_000 * 3600 + 60);
        map.insert("inst-a".to_string(), h);
        let mut udp = BTreeMap::new();
        let mut u = History::default();
        apply_probe(&mut u, true, "", 700_000 * 3600);
        apply_probe(&mut u, false, "STUN timeout", 700_000 * 3600 + 60);
        udp.insert("inst-dpi".to_string(), u);
        save_to(&p, &map, &udp).expect("save");
        let (loaded, loaded_udp) = load_from(&p);
        let h2 = loaded.get("inst-a").expect("запись на месте");
        assert_eq!((h2.ok_total, h2.fail_total), (1, 1));
        assert_eq!(h2.buckets.len(), 1);
        assert_eq!(h2.last_error, "HTTP 451");
        assert_eq!(h2.first_ts, 700_000 * 3600);
        let u2 = loaded_udp.get("inst-dpi").expect("UDP-ряд на месте");
        assert_eq!((u2.ok_total, u2.fail_total), (1, 1));
        assert_eq!(u2.last_error, "STUN timeout");

        // Битый файл — пустая история, без паники.
        std::fs::write(&p, "{ это не json").expect("write garbage");
        let (m, u) = load_from(&p);
        assert!(m.is_empty() && u.is_empty());
        // Отсутствующий файл — тоже пусто.
        let missing = p.with_file_name("nope.json");
        let (m, u) = load_from(&missing);
        assert!(m.is_empty() && u.is_empty());
    }

    #[test]
    fn window_span_ignores_buckets_outside_window() {
        let now = 800_000 * 3600 + 120;
        let mut h = History::default();
        // Старый бакет вне 24ч окна + свежий.
        h.buckets.push(Bucket { hour: hour_of(now) - 30, ok: 50, fail: 0 });
        h.buckets.push(Bucket { hour: hour_of(now), ok: 20, fail: 0 });
        h.last_ts = now;
        let (ok, fail, covered) = window_stats(&h, now);
        assert_eq!((ok, fail, covered), (20, 0, 1));
        let span = window_span(&h, now);
        assert!(span < MIN_SPAN_SECS, "старый бакет не должен давать span суток: {}", span);
        let v = history_verdict(Some(&h), now);
        assert_eq!(v["sufficient"], false);
    }

    #[test]
    fn recent_and_exit_breakdown_are_attributed() {
        let now = 900_000 * 3600 + 300;
        let mut h = History::default();
        for i in 0..12 {
            let ts = now - (12 - i) * 60;
            let (ok, g) = if i < 2 { (true, "EE ⭐️") } else { (false, "CZ 🚀") };
            apply_probe_at(&mut h, ok, if ok { "" } else { "HTTP 500" }, ts, g, "node-x");
        }
        let r = recent_view(Some(&h));
        assert_eq!(r["total"], 10, "храним только последние 10 проб");
        assert_eq!(r["fail"], 10);
        assert_eq!(r["consec_fail"], 10);
        assert_eq!(r["last_exit_group"], "CZ 🚀");
        let br = exit_breakdown(Some(&h), now);
        // В разбивку попадают только выходы с хотя бы одним сбоем (EE был ok).
        assert_eq!(br.len(), 1);
        assert_eq!(br[0]["exit"], "CZ 🚀");
        assert_eq!(br[0]["fail"], 10);
        assert_eq!(br[0]["ok"], 0);
    }

    #[test]
    fn load_v2_without_recent_or_by_exit_is_safe() {
        let v = json!({
            "version": 2,
            "instances": {
                "paid-1": {
                    "buckets": [{"hour": 100, "ok": 5, "fail": 1}],
                    "ok_total": 5, "fail_total": 1, "last_ok_ts": 100,
                    "last_fail_ts": 101, "last_error": "x", "config_epoch": "",
                    "first_ts": 100, "last_ts": 101
                }
            },
            "udp": {}
        });
        let map = load_histories(&v);
        let h = map.get("paid-1").expect("loaded");
        assert_eq!(h.recent.len(), 0);
        assert!(h.by_exit.is_empty());
        assert_eq!(h.buckets.len(), 1);
    }

    #[test]
    fn prober_registry_dedups_by_generation() {
        // Чистим возможные остатки других тестов этого процесса.
        stop_all_probers();
        let g1 = prober_register("__paid__");
        assert!(prober_active("__paid__", g1));
        // Повторный старт: старая генерация мертва, живёт только новая.
        let g2 = prober_register("__paid__");
        assert_ne!(g1, g2);
        assert!(!prober_active("__paid__", g1));
        assert!(prober_active("__paid__", g2));
        assert!(prober_running("__paid__"));
        stop_prober("__paid__");
        assert!(!prober_running("__paid__"));
        assert!(!prober_active("__paid__", g2));
    }
}
