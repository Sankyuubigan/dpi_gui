//! Стабильность НОД платного канала (Этап 5, 02-ответ + 01-ответ спеца).
//!
//! Источник — `history` из REST mihomo `/proxies`: ядро само гоняет healthcheck
//! нод (url-test/fallback), и каждая точка `{time, delay}` — честный результат
//! его пробы. Свой трафик к нодам мы не создаём. `p.history` — пассивные
//! проверки URL самой группы/провайдера; ручной `/group/{name}/delay` с другим
//! URL пишется mihomo в `extra[url]` и сюда НЕ смешивается.
//!
//! Правила:
//! - ингест раз в 60с на ЖИВУЮ paid-ячейку (вызывается из пробера стабильности);
//! - дедуп по `time > last_seen` на каждую ноду;
//! - окно 24ч по часовым бакетам;
//! - вердикт ноды: `probes>=15 && (fail_rate>20% || consec_fail>=5)` →
//!   «нестабильна». Меньше 15 проб — «мало данных»;
//! - удалённые из профиля/пустые после ротации ноды вычищаются;
//! - принадлежность ноды (в какой группе/авто/прямая) и `alive`/active
//!   вычисляются из того же `/proxies` без лишних HTTP;
//! - персистентность `AppData/Local/DPI_GUI/proxy/node_stability.json`.

use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::metrics_contract::{
  NODE_CONSEC_FAIL_LIMIT as CONSEC_FAIL_LIMIT, NODE_FAIL_RATE_PCT as FAIL_RATE_PCT,
  NODE_MIN_PROBES as MIN_PROBES, WINDOW_HOURS,
};
use crate::mihomo_api::{is_non_node_type, is_selectable_group, resolve_exit_in};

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
  /// Сколько новых подряд сбоев пришло в конце серии (лайфтайм, не окно).
  pub consec_fail: u64,
  /// Последняя задержка успешной пробы (мс), если была.
  pub last_delay: Option<u64>,
  /// Последняя успешная/неуспешная точка (unix).
  pub last_ok_ts: Option<u64>,
  pub last_fail_ts: Option<u64>,
  /// Час (unix/3600) → (успехи, сбои).
  pub buckets: BTreeMap<u64, (u64, u64)>,
}

/// Контекст ноды из свежего `/proxies` (in-memory, не персистится).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Membership {
  /// Группы-страны, в которые нода входит (рекурсивно).
  pub groups: Vec<String>,
  /// Нода участвует в URLTest-группе (авто).
  pub in_auto: bool,
  /// Нода лежит напрямую в MATCH-группе (можно выбрать вручную).
  pub in_match_direct: bool,
}

struct Store {
  instances: BTreeMap<String, BTreeMap<String, NodeSeries>>,
  /// Актуальные физические ноды профиля (удалённые не считаем в статистике).
  live_nodes: BTreeMap<String, HashSet<String>>,
  memberships: BTreeMap<String, BTreeMap<String, Membership>>,
  alive: BTreeMap<String, BTreeMap<String, bool>>,
  active_node: BTreeMap<String, String>,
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
pub fn parse_iso8601_ts(s: &str) -> Option<u64> {
  let s = s.trim();
  if s.len() < 19 {
    return None;
  }
  let b = s.as_bytes();
  if b[4] != b'-'
    || b[7] != b'-'
    || (b[10] != b'T' && b[10] != b' ')
    || b[13] != b':'
    || b[16] != b':'
  {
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
  if !(1..=12).contains(&mo)
    || !(1..=31).contains(&d)
    || h > 23
    || mi > 59
    || se > 60
  {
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

/// Разбор ответа `/proxies`: имя физической ноды → точки `(unix_ts, delay_ms)`.
/// `delay == 0` у mihomo = неуспешная проба. Группы/builtin пропускаются.
pub fn parse_proxy_history(v: &Value) -> Vec<(String, Vec<(u64, u64)>)> {
  let Some(proxies) = v.get("proxies").and_then(|p| p.as_object()) else {
    return Vec::new();
  };
  let mut out = Vec::new();
  for (name, p) in proxies {
    let kind = p.get("type").and_then(|t| t.as_str()).unwrap_or("");
    if is_non_node_type(kind) {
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
      series.last_ok_ts = Some(ts);
    } else {
      bucket.1 += 1;
      series.consec_fail += 1;
      series.last_fail_ts = Some(ts);
    }
  }
  let min_hour = hour_of(now.saturating_sub(WINDOW_HOURS * 3600));
  series.buckets.retain(|h, _| *h >= min_hour);
}

/// Вердикт одной ноды по окну 24ч (контракт полей — metrics_contract).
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
    "last_ok_ts": series.last_ok_ts.unwrap_or(0),
    "last_fail_ts": series.last_fail_ts.unwrap_or(0),
    "unstable": unstable,
    "label": label,
    "min_probes": MIN_PROBES,
    "fail_rate_pct": FAIL_RATE_PCT,
    "consec_fail_limit": CONSEC_FAIL_LIMIT,
  })
}

/// Рекурсивные физические leaf-члены группы (глубина ≤5, без циклов).
fn group_leaves(root: &Value, group: &str) -> Vec<String> {
  let mut out = Vec::new();
  let Some(proxies) = root.get("proxies") else { return out };
  let mut visited: HashSet<String> = HashSet::new();
  fn walk(
    proxies: &Value,
    name: &str,
    depth: usize,
    visited: &mut HashSet<String>,
    out: &mut Vec<String>,
  ) {
    if depth > 5 || !visited.insert(name.to_string()) {
      return;
    }
    let Some(p) = proxies.get(name) else { return };
    let typ = p.get("type").and_then(|t| t.as_str()).unwrap_or("");
    if depth > 0 && !is_non_node_type(typ) {
      if !out.iter().any(|x| x == name) {
        out.push(name.to_string());
      }
      return;
    }
    if let Some(all) = p.get("all").and_then(|a| a.as_array()) {
      for child in all.iter().filter_map(|x| x.as_str()) {
        walk(proxies, child, depth + 1, visited, out);
      }
    }
  }
  walk(proxies, group, 0, &mut visited, &mut out);
  out
}

/// Контекст из ответа `/proxies`: live-ноды, принадлежность группам, alive.
pub fn build_context(
  v: &Value,
  match_group: Option<&str>,
) -> (
  HashSet<String>,
  BTreeMap<String, Membership>,
  BTreeMap<String, bool>,
) {
  let mut live: HashSet<String> = HashSet::new();
  let mut memberships: BTreeMap<String, Membership> = BTreeMap::new();
  let mut alive: BTreeMap<String, bool> = BTreeMap::new();
  let Some(proxies) = v.get("proxies").and_then(|p| p.as_object()) else {
    return (live, memberships, alive);
  };
  for (name, p) in proxies {
    let typ = p.get("type").and_then(|t| t.as_str()).unwrap_or("");
    if !is_non_node_type(typ) {
      live.insert(name.clone());
      let is_alive = p
        .get("alive")
        .and_then(|a| a.as_bool())
        .or_else(|| {
          p.get("history")
            .and_then(|h| h.as_array())
            .and_then(|a| a.last())
            .and_then(|x| x.get("delay"))
            .and_then(|d| d.as_i64())
            .map(|d| d > 0)
        });
      if let Some(a) = is_alive {
        alive.insert(name.clone(), a);
      }
    }
  }
  // Прямые физические члены MATCH-группы — «прямые ноды».
  if let Some(mg) = match_group {
    if let Some(all) = proxies
      .get(mg)
      .and_then(|g| g.get("all"))
      .and_then(|a| a.as_array())
    {
      for child in all.iter().filter_map(|x| x.as_str()) {
        if live.contains(child) {
          memberships
            .entry(child.to_string())
            .or_default()
            .in_match_direct = true;
        }
      }
    }
  }
  // Группы (кроме MATCH): вложенность ноды в группу-страну/авто.
  for (gname, g) in proxies {
    if Some(gname.as_str()) == match_group {
      continue;
    }
    let typ = g.get("type").and_then(|t| t.as_str()).unwrap_or("");
    if !is_selectable_group(typ) {
      continue;
    }
    for leaf in group_leaves(v, gname) {
      if !live.contains(&leaf) {
        continue;
      }
      let m = memberships.entry(leaf).or_default();
      if typ == "URLTest" {
        m.in_auto = true;
      } else if !m.groups.iter().any(|x| x == gname) {
        m.groups.push(gname.clone());
      }
    }
  }
  (live, memberships, alive)
}

fn worst_entries(
  nodes: &BTreeMap<String, NodeSeries>,
  now: u64,
  limit: usize,
  memberships: &BTreeMap<String, Membership>,
  alive: &BTreeMap<String, bool>,
  active: Option<&str>,
) -> Vec<Value> {
  let mut items: Vec<(f64, u64, Value)> = nodes
    .iter()
    .filter_map(|(name, series)| {
      let mut v = verdict(series, now);
      if v.get("unstable").and_then(|u| u.as_bool()) != Some(true) {
        return None;
      }
      v["node"] = json!(name);
      let m = memberships.get(name).cloned().unwrap_or_default();
      v["groups"] = json!(m.groups);
      v["in_auto"] = json!(m.in_auto);
      v["in_match_direct"] = json!(m.in_match_direct);
      v["is_active"] = json!(active == Some(name.as_str()));
      v["alive"] = match alive.get(name) {
        Some(a) => json!(a),
        None => Value::Null,
      };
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

fn summary_of(nodes: &BTreeMap<String, NodeSeries>, now: u64) -> (usize, usize, u64) {
  let mut unstable = 0usize;
  let mut ready = 0usize;
  let mut max_probes = 0u64;
  for series in nodes.values() {
    let v = verdict(series, now);
    let probes = v.get("probes").and_then(|x| x.as_u64()).unwrap_or(0);
    if probes >= MIN_PROBES {
      ready += 1;
    }
    if v.get("unstable").and_then(|x| x.as_bool()) == Some(true) {
      unstable += 1;
    }
    if probes > max_probes {
      max_probes = probes;
    }
  }
  (unstable, ready, max_probes)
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
    "last_ok_ts": s.last_ok_ts,
    "last_fail_ts": s.last_fail_ts,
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
        last_ok_ts: s.get("last_ok_ts").and_then(|x| x.as_u64()),
        last_fail_ts: s.get("last_fail_ts").and_then(|x| x.as_u64()),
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
      // Пустые серии после ротации не храним.
      if !series.buckets.is_empty() {
        nm.insert(name.clone(), series);
      }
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
    "version": 2,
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

fn empty_store() -> Store {
  Store {
    instances: BTreeMap::new(),
    live_nodes: BTreeMap::new(),
    memberships: BTreeMap::new(),
    alive: BTreeMap::new(),
    active_node: BTreeMap::new(),
    dirty: false,
    last_save: now_ts(),
  }
}

fn ensure_loaded(slot: &mut Option<Store>) {
  if slot.is_some() {
    return;
  }
  let instances = load_from(&path());
  *slot = Some(Store {
    instances,
    live_nodes: BTreeMap::new(),
    memberships: BTreeMap::new(),
    alive: BTreeMap::new(),
    active_node: BTreeMap::new(),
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
/// получили новые точки. Контекст (live/группы/alive/active) обновляется даже
/// без новых точек истории.
pub fn ingest_json(id: &str, v: &Value, now: u64) -> usize {
  let parsed = parse_proxy_history(v);
  let match_grp = std::fs::read_to_string(crate::mihomo_api::paid_config_path(id))
    .ok()
    .and_then(|t| crate::mihomo_api::match_group(&t).ok().flatten());
  let (live, memberships, alive) = build_context(v, match_grp.as_deref());
  let active = match_grp
    .as_deref()
    .and_then(|g| v.get("proxies").map(|p| resolve_exit_in(p, g)))
    .map(|(_, leaf)| leaf)
    .filter(|l| !l.is_empty());

  let mut guard = lock_store();
  ensure_loaded(&mut guard);
  let Some(store) = guard.as_mut() else {
    return 0;
  };
  if !live.is_empty() {
    store.live_nodes.insert(id.to_string(), live);
  }
  store.memberships.insert(id.to_string(), memberships);
  store.alive.insert(id.to_string(), alive);
  match active {
    Some(a) => {
      store.active_node.insert(id.to_string(), a);
    }
    None => {
      store.active_node.remove(id);
    }
  }
  let mut updated = 0;
  if !parsed.is_empty() {
    let entry = store.instances.entry(id.to_string()).or_default();
    for (name, pts) in &parsed {
      let series = entry.entry(name.clone()).or_default();
      let before = series.last_seen;
      apply_points(series, pts, now);
      if series.last_seen > before {
        updated += 1;
      }
    }
    // Пустые после ротации серии удаляем.
    entry.retain(|_, s| !s.buckets.is_empty());
    if entry.is_empty() {
      store.instances.remove(id);
    }
    store.dirty = true;
    maybe_save(store, now);
  }
  updated
}

/// Один ингест живой paid-ячейки: GET `/proxies` у её mihomo.
pub fn ingest_once(id: &str) {
  match crate::mihomo_api::api_get(id, "/proxies", INGEST_TIMEOUT) {
    Ok(v) => {
      let n = ingest_json(id, &v, now_ts());
      if n == 0 {
        log::debug!("[Ноды] «{}»: новых точек в history нет", id);
      }
    }
    Err(e) => log::debug!("[Ноды] «{}»: /proxies недоступен: {}", id, e),
  }
}

/// Вердикты всех актуальных нод ячейки (read-only для paid_countries).
pub fn node_verdicts(id: &str) -> BTreeMap<String, Value> {
  let now = now_ts();
  let mut guard = lock_store();
  ensure_loaded(&mut guard);
  let mut out = BTreeMap::new();
  let Some(store) = guard.as_ref() else {
    return out;
  };
  let Some(nodes) = store.instances.get(id) else {
    return out;
  };
  let live = store.live_nodes.get(id);
  for (name, series) in nodes {
    if let Some(set) = live {
      if !set.contains(name) {
        continue;
      }
    }
    out.insert(name.clone(), verdict(series, now));
  }
  out
}

/// Последний известный `alive` из `/proxies` (in-memory).
pub fn node_alive(id: &str) -> BTreeMap<String, bool> {
  let mut guard = lock_store();
  ensure_loaded(&mut guard);
  guard
    .as_ref()
    .and_then(|s| s.alive.get(id))
    .cloned()
    .unwrap_or_default()
}

/// Текущая активная leaf-нода (для контекста worst/among).
pub fn active_node(id: &str) -> Option<String> {
  let mut guard = lock_store();
  ensure_loaded(&mut guard);
  guard
    .as_ref()
    .and_then(|s| s.active_node.get(id))
    .cloned()
}

pub fn snapshot(id: &str) -> Value {
  let now = now_ts();
  let mut guard = lock_store();
  ensure_loaded(&mut guard);
  let contract = |total: usize, unstable: usize, ready: usize, max_probes: u64, worst: Vec<Value>| {
    json!({
      "window_hours": WINDOW_HOURS,
      "nodes": total,
      "unstable": unstable,
      "ready": ready,
      "max_probes": max_probes,
      "min_probes": MIN_PROBES,
      "fail_rate_pct": FAIL_RATE_PCT,
      "consec_fail_limit": CONSEC_FAIL_LIMIT,
      "probe_source": "mihomo",
      "probe_label": "пассивные проверки ядра mihomo",
      "worst": worst,
    })
  };
  let Some(store) = guard.as_ref() else {
    return contract(0, 0, 0, 0, Vec::new());
  };
  let live = store.live_nodes.get(id);
  let filtered: BTreeMap<String, NodeSeries> = store
    .instances
    .get(id)
    .map(|m| {
      m.iter()
        .filter(|(name, _)| live.map(|s| s.contains(*name)).unwrap_or(true))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
    })
    .unwrap_or_default();
  let total = filtered.len();
  let (unstable, ready, max_probes) = summary_of(&filtered, now);
  let worst = worst_entries(
    &filtered,
    now,
    WORST_LIMIT,
    store
      .memberships
      .get(id)
      .unwrap_or(&BTreeMap::new()),
    store.alive.get(id).unwrap_or(&BTreeMap::new()),
    store.active_node.get(id).map(|s| s.as_str()),
  );
  contract(total, unstable, ready, max_probes, worst)
}

/// Сброс статистики одной ячейки (сразу на диск).
pub fn reset(id: &str) {
  let now = now_ts();
  let mut guard = lock_store();
  ensure_loaded(&mut guard);
  let Some(store) = guard.as_mut() else { return };
  let mut changed = false;
  changed |= store.instances.remove(id).is_some();
  changed |= store.live_nodes.remove(id).is_some();
  changed |= store.memberships.remove(id).is_some();
  changed |= store.alive.remove(id).is_some();
  changed |= store.active_node.remove(id).is_some();
  if changed {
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
  store.live_nodes.clear();
  store.memberships.clear();
  store.alive.clear();
  store.active_node.clear();
  store.dirty = true;
  save_store_now(store, now);
}

/// Ячейка удалена / сменился конфиг.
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
    let base = 1_797_933_600u64;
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
    let now = 1_797_936_000u64;
    let parsed = parse_proxy_history(&proxies_fixture());
    let (_, pts) = &parsed[0];
    let mut series = NodeSeries::default();
    apply_points(&mut series, pts, now);
    assert_eq!(series.last_seen, pts[2].0);
    assert_eq!(series.consec_fail, 0);
    assert_eq!(series.last_delay, Some(90));
    assert!(series.last_ok_ts.is_some());
    assert!(series.last_fail_ts.is_some());
    let total: u64 = series.buckets.values().map(|(o, f)| o + f).sum();
    assert_eq!(total, 3);
    apply_points(&mut series, pts, now);
    let total_again: u64 = series.buckets.values().map(|(o, f)| o + f).sum();
    assert_eq!(total_again, 3);
    assert_eq!(series.last_seen, pts[2].0);
  }

  #[test]
  fn consec_fail_counts_new_failures_only() {
    let now = 1_797_936_000u64;
    let mut series = NodeSeries::default();
    let pts: Vec<(u64, u64)> = (0..6).map(|i| (now - 600 + i * 60, 0)).collect();
    apply_points(&mut series, &pts, now);
    assert_eq!(series.consec_fail, 6);
    apply_points(&mut series, &[(now, 55)], now);
    assert_eq!(series.consec_fail, 0);
    assert_eq!(series.last_delay, Some(55));
  }

  #[test]
  fn verdict_thresholds_are_honest() {
    let now = 1_797_936_000u64;
    let mut s = NodeSeries::default();
    s.buckets.insert(hour_of(now), (0, 14));
    s.consec_fail = 14;
    let v = verdict(&s, now);
    assert_eq!(v["label"], "мало данных");
    assert_eq!(v["unstable"], false);

    let mut s = NodeSeries::default();
    s.buckets.insert(hour_of(now), (11, 4));
    s.consec_fail = 1;
    let v = verdict(&s, now);
    assert_eq!(v["unstable"], true);
    assert_eq!(v["label"], "нестабильна");
    assert_eq!(v["probes"], 15);

    let mut s = NodeSeries::default();
    s.buckets.insert(hour_of(now), (13, 2));
    s.consec_fail = CONSEC_FAIL_LIMIT;
    assert_eq!(verdict(&s, now)["unstable"], true);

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
    assert_eq!(v["probes"], 5);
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
    let worst = worst_entries(
      &nodes,
      now,
      2,
      &BTreeMap::new(),
      &BTreeMap::new(),
      None,
    );
    assert_eq!(worst.len(), 2);
    assert_eq!(worst[0]["node"], "node-0");
    assert_eq!(worst[1]["node"], "node-1");
    assert_eq!(worst[0]["label"], "нестабильна");
    assert!(worst.iter().all(|w| w["probes"].as_u64().unwrap() >= MIN_PROBES));
  }

  #[test]
  fn summary_counts_unstable_ready_and_max_probes() {
    let now = 1_797_936_000u64;
    let mut nodes: BTreeMap<String, NodeSeries> = BTreeMap::new();
    let mut a = NodeSeries::default();
    a.buckets.insert(hour_of(now), (11, 4));
    nodes.insert("a".to_string(), a);
    let mut b = NodeSeries::default();
    b.buckets.insert(hour_of(now), (0, 14));
    b.consec_fail = 14;
    nodes.insert("b".to_string(), b);
    let mut c = NodeSeries::default();
    c.buckets.insert(hour_of(now), (15, 1));
    nodes.insert("c".to_string(), c);
    let (unstable, ready, max_probes) = summary_of(&nodes, now);
    assert_eq!(unstable, 1);
    assert_eq!(ready, 2);
    assert_eq!(max_probes, 16);
  }

  #[test]
  fn build_context_maps_groups_auto_direct_and_alive() {
    let v = json!({"proxies": {
      "MATCH": {"type": "Selector", "now": "AUTO", "all": ["AUTO", "EE ⭐️", "EE 🚀"]},
      "AUTO": {"type": "URLTest", "now": "EE ⭐️", "all": ["EE ⭐️", "RU"]},
      "EE ⭐️": {"type": "Fallback", "now": "BRIDGE-EE-1", "all": ["BRIDGE-EE-1", "BRIDGE-EE-2"]},
      "RU": {"type": "Fallback", "now": "RU-1", "all": ["RU-1"]},
      "EE 🚀": {"type": "Vless", "alive": false},
      "BRIDGE-EE-1": {"type": "Vless", "alive": true},
      "BRIDGE-EE-2": {"type": "Vless", "history": [{"time": "2026-12-22T10:00:00Z", "delay": 0}]},
      "RU-1": {"type": "Vless", "alive": true}
    }});
    let (live, m, alive) = build_context(&v, Some("MATCH"));
    assert_eq!(live.len(), 4);
    assert!(live.contains("EE 🚀"));
    assert_eq!(alive.get("EE 🚀"), Some(&false));
    assert_eq!(alive.get("BRIDGE-EE-2"), Some(&false)); // alive нет, последняя история 0
    let direct = m.get("EE 🚀").unwrap();
    assert!(direct.in_match_direct);
    assert!(!direct.in_auto);
    let bridge = m.get("BRIDGE-EE-1").unwrap();
    assert!(bridge.groups.iter().any(|g| g == "EE ⭐️"));
    assert!(bridge.in_auto);
    assert!(!bridge.in_match_direct);
    let ru = m.get("RU-1").unwrap();
    assert!(ru.groups.iter().any(|g| g == "RU"));
    assert!(ru.in_auto);
  }

  #[test]
  fn ingest_prunes_removed_nodes_and_empty_buckets() {
    // Отдельный изолированный store не подменяем: проверяем чистую логику
    // фильтрации live через build_context + parse_proxy_history.
    let now = 1_797_936_000u64;
    let mut old = NodeSeries::default();
    old.buckets.insert(hour_of(now - 50 * 3600), (5, 0));
    apply_points(&mut old, &[], now);
    assert!(old.buckets.is_empty());
    let (_live, _m, _a) = build_context(&proxies_fixture(), None);
    assert!(_live.contains("Германия 01"));
    assert!(!_live.contains("ВЫХОД"));
  }

  #[test]
  fn persistence_roundtrip() {
    let path = temp_path("roundtrip");
    let mut instances: BTreeMap<String, BTreeMap<String, NodeSeries>> = BTreeMap::new();
    let mut series = NodeSeries {
      last_seen: 1_797_936_000,
      consec_fail: 2,
      last_delay: Some(77),
      last_ok_ts: Some(1_797_935_000),
      last_fail_ts: Some(1_797_936_000),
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
