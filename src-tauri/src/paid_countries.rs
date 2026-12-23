//! Выбор страны/ноды выхода платного канала (08.12.26, редизайн по 01-ответу).
//!
//! SSOT состояния — запущенное ядро mihomo (REST 127.0.0.1:9097): список
//! групп, текущий выбор, типы и задержки берутся из ядра, не из YAML.
//! YAML активного `paid.yaml` нужен для имени группы из MATCH-правила.
//!
//! Страна — группа нод; одиночные физические ноды MATCH-группы отдаются
//! отдельным разделом `direct_nodes` и выбираются тем же `select`.
//! Пинг (`health`) — разовая проверка «сейчас»; стабильность 24ч — пассивная
//! история ядра из `node_stability` (read-only склейка, без HTTP внутри локов).

use serde_json::{json, Value};
use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::metrics_contract::{CHANNEL_PROBE_LABEL, CHANNEL_PROBE_URL, NODE_MIN_PROBES};
use crate::mihomo_api::{
  api_get as api_get_str, api_get_err, api_put as api_put_api, error_json, is_non_node_type,
  is_selectable_group, resolve_exit_in, ApiError,
};
use crate::proxy_core::{paid_api_port_for, port_alive};

pub use crate::mihomo_api::{enc, match_group};

/// Таймаут одной ноды при замере задержки (мс).
const PROBE_TIMEOUT_MS: u32 = 4000;
/// Сколько ждём ответ всей группы при замере (ядро тестирует ноды параллельно).
const HEALTH_TIMEOUT: Duration = Duration::from_secs(15);
const STATE_TIMEOUT: Duration = Duration::from_secs(4);
/// Максимум одновременно проверяемых групп (иначе всплеск TLS-рукопожатий
/// даёт ложные таймауты).
const HEALTH_CONCURRENCY: usize = 3;

fn now_ts() -> u64 {
  SystemTime::now()
    .duration_since(UNIX_EPOCH)
    .map(|d| d.as_secs())
    .unwrap_or(0)
}

fn paid_api_port(id: &str) -> u16 {
  paid_api_port_for(id)
}

/// Ячейка paid: явный channelId из UI (v2) или живой primary (легаси).
/// None = платный канал сейчас не включён / профиль не привязан.
fn resolve_paid(channel_id: Option<&str>) -> Option<String> {
  let id = match channel_id {
    Some(cid) if !cid.trim().is_empty() => cid.trim().to_string(),
    _ => crate::channels::id_of_live_mode(),
  };
  if crate::channels::instance_kind(&id).as_deref() != Some(crate::channels::PAID) {
    return None;
  }
  let st = crate::channels::load_state();
  let cfg = st
    .get("instances")
    .and_then(|m| m.get(&id))
    .and_then(|i| i.get("config"))
    .cloned()
    .unwrap_or(Value::Null);
  if crate::channels::readiness(&id, crate::channels::PAID, &cfg).is_err() {
    return None;
  }
  Some(id)
}

fn unavailable(reason: &str) -> Value {
  json!({"available": false, "reason": reason})
}

// ===================== Чистые функции (тестируемые) =====================

/// Рекурсивно собрать физические leaf-ноды группы (без циклов, глубина ≤5).
/// Builtin-политики и сами группы в результат не попадают.
pub fn collect_leaf_members(proxies: &Value, group_name: &str) -> Vec<String> {
  let mut out = Vec::new();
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
    if is_non_node_type(typ) || typ == "Relay" {
      if let Some(all) = p.get("all").and_then(|a| a.as_array()) {
        for child in all.iter().filter_map(|x| x.as_str()) {
          walk(proxies, child, depth + 1, visited, out);
        }
      }
    }
  }
  walk(proxies, group_name, 0, &mut visited, &mut out);
  out
}

/// Выбор авто-группы среди URLTest-членов MATCH-группы:
/// 1) имя = `subscription::AUTO_GROUP` или содержит fastest/авто/auto/best;
/// 2) иначе единственный URLTest, покрывающий ≥70% всех leaf-нод MATCH-поддерева;
/// 3) иначе None (все URLTest — обычные страны, первую не захватываем).
pub fn detect_auto(proxies: &Value, matcher_group: &str, all: &[String]) -> Option<String> {
  let candidates: Vec<String> = all
    .iter()
    .filter(|n| {
      proxies
        .get(n.as_str())
        .and_then(|p| p.get("type"))
        .and_then(|t| t.as_str())
        == Some("URLTest")
    })
    .cloned()
    .collect();
  if candidates.is_empty() {
    return None;
  }
  let name_hit = |n: &str| {
    let low = n.to_lowercase();
    n == crate::subscription::AUTO_GROUP
      || low.contains("fastest")
      || low.contains("авто")
      || low.contains("auto")
      || low.contains("best")
  };
  if let Some(n) = candidates.iter().find(|n| name_hit(n)) {
    return Some(n.clone());
  }
  let all_leaves: HashSet<String> = collect_leaf_members(proxies, matcher_group)
    .into_iter()
    .collect();
  if all_leaves.is_empty() {
    return None;
  }
  let mut covering: Vec<(String, usize)> = Vec::new();
  for c in &candidates {
    let leaves = collect_leaf_members(proxies, c);
    let covered = leaves.iter().filter(|l| all_leaves.contains(*l)).count();
    if covered * 10 >= all_leaves.len() * 7 {
      covering.push((c.clone(), covered));
    }
  }
  if covering.len() == 1 {
    Some(covering.remove(0).0)
  } else {
    None
  }
}

/// Агрегат стабильности набора нод (по вердиктам `node_stability`).
pub fn aggregate_stability(members: &[String], verdicts: &BTreeMap<String, Value>) -> Value {
  let total = members.len();
  let mut rated = 0u64;
  let mut unstable = 0u64;
  let mut max_probes = 0u64;
  let mut worst_fail_rate = 0.0f64;
  for m in members {
    let Some(v) = verdicts.get(m) else { continue };
    let probes = v.get("probes").and_then(|x| x.as_u64()).unwrap_or(0);
    if probes > max_probes {
      max_probes = probes;
    }
    if probes >= NODE_MIN_PROBES {
      rated += 1;
      let fr = v.get("fail_rate").and_then(|x| x.as_f64()).unwrap_or(0.0);
      if fr > worst_fail_rate {
        worst_fail_rate = fr;
      }
      if v.get("unstable").and_then(|x| x.as_bool()) == Some(true) {
        unstable += 1;
      }
    }
  }
  let healthy = rated.saturating_sub(unstable);
  let no_data = total.saturating_sub(rated as usize);
  let tier = if rated == 0 {
    "no_data"
  } else if unstable == 0 {
    "healthy"
  } else if unstable * 2 >= rated {
    "unstable"
  } else {
    "degraded"
  };
  json!({
    "total": total,
    "rated": rated,
    "healthy": healthy,
    "unstable": unstable,
    "no_data": no_data,
    "max_probes": max_probes,
    "worst_fail_rate": (worst_fail_rate * 10.0).round() / 10.0,
    "tier": tier,
  })
}

/// Чистая сборка состояния выбора из ответа `/proxies`.
pub fn build_state(
  proxies: &Value,
  group: &str,
  verdicts: &BTreeMap<String, Value>,
  alive: &BTreeMap<String, bool>,
  active: Option<&str>,
) -> Result<Value, String> {
  let entry = proxies
    .get(group)
    .ok_or_else(|| format!("в ядре нет группы «{}» — профиль разошёлся с загруженным конфигом", group))?;
  let all: Vec<String> = entry
    .get("all")
    .and_then(|v| v.as_array())
    .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
    .unwrap_or_default();

  let auto = detect_auto(proxies, group, &all);
  let mut countries = Vec::new();
  let mut direct_nodes = Vec::new();
  for name in &all {
    let typ = proxies
      .get(name)
      .and_then(|p| p.get("type"))
      .and_then(|t| t.as_str())
      .unwrap_or("");
    if is_selectable_group(typ) {
      if auto.as_deref() == Some(name.as_str()) {
        continue;
      }
      let members = collect_leaf_members(proxies, name);
      countries.push(json!({
        "name": name,
        "kind": "group",
        "type": typ,
        "member_count": members.len(),
        "stability": aggregate_stability(&members, verdicts),
      }));
    } else if !is_non_node_type(typ) {
      let is_alive = alive
        .get(name)
        .copied()
        .or_else(|| proxies.get(name).and_then(|p| p.get("alive")).and_then(|a| a.as_bool()));
      direct_nodes.push(json!({
        "name": name,
        "kind": "node",
        "type": typ,
        "alive": is_alive,
        "stability": verdicts.get(name).cloned().unwrap_or(Value::Null),
      }));
    }
  }

  let auto_info = auto.as_ref().map(|a| {
    let typ = proxies
      .get(a)
      .and_then(|p| p.get("type"))
      .and_then(|t| t.as_str())
      .unwrap_or("URLTest");
    let members = collect_leaf_members(proxies, a);
    json!({
      "name": a,
      "type": typ,
      "member_count": members.len(),
      "stability": aggregate_stability(&members, verdicts),
    })
  });

  let selected = entry
    .get("now")
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .to_string();
  let (_, node) = resolve_exit_in(proxies, group);

  let selected_kind = if selected.is_empty() {
    "empty"
  } else if auto.as_deref() == Some(selected.as_str()) {
    "auto"
  } else if countries
    .iter()
    .any(|c| c.get("name").and_then(|v| v.as_str()) == Some(selected.as_str()))
  {
    "group"
  } else if direct_nodes
    .iter()
    .any(|c| c.get("name").and_then(|v| v.as_str()) == Some(selected.as_str()))
  {
    "node"
  } else {
    "node"
  };

  let in_options = selected.is_empty()
    || auto.as_deref() == Some(selected.as_str())
    || countries
      .iter()
      .chain(direct_nodes.iter())
      .any(|c| c.get("name").and_then(|v| v.as_str()) == Some(selected.as_str()));
  let extra = if in_options {
    Value::Null
  } else {
    json!({"name": selected, "type": "node", "kind": "node"})
  };

  Ok(json!({
    "available": true,
    "group": group,
    "probe_label": CHANNEL_PROBE_LABEL,
    "probe_url": CHANNEL_PROBE_URL,
    "selected": selected,
    "selected_kind": selected_kind,
    "auto": auto,
    "auto_info": auto_info,
    "node": node,
    "node_stability": verdicts.get(&node).cloned().unwrap_or(Value::Null),
    "active_node": active.unwrap_or(""),
    "countries": countries,
    "direct_nodes": direct_nodes,
    "extra": extra,
  }))
}

/// Разбор ответа `/group/{name}/delay`: статусы ok/dead/error.
/// 504/таймаут = dead (нет живых), 401/500/transport = error (страну НЕ
/// помечаем мёртвой).
pub fn parse_group_delay(
  result: Result<Value, ApiError>,
  total_count: usize,
  checked_at: u64,
) -> Value {
  let base = json!({
    "best_ms": null,
    "alive_count": null,
    "total_count": total_count,
    "checked_at": checked_at,
    "probe_url": CHANNEL_PROBE_URL,
    "probe_label": CHANNEL_PROBE_LABEL,
  });
  match result {
    Ok(body) => {
      let mut alive_count = 0usize;
      let mut best: Option<u64> = None;
      if let Some(map) = body.as_object() {
        for d in map.values().filter_map(|d| d.as_u64()).filter(|d| *d > 0) {
          alive_count += 1;
          best = Some(best.map(|b| b.min(d)).unwrap_or(d));
        }
      }
      if alive_count == 0 {
        let mut v = base;
        v["status"] = json!("dead");
        v["alive"] = json!(false);
        v["alive_count"] = json!(0);
        v["error"] = json!("нет живых нод");
        v
      } else {
        let mut v = base;
        v["status"] = json!("ok");
        v["alive"] = json!(true);
        v["alive_count"] = json!(alive_count);
        v["best_ms"] = json!(best);
        v
      }
    }
    Err(ApiError::Timeout(e)) => {
      let mut v = base;
      v["status"] = json!("dead");
      v["alive"] = json!(false);
      v["alive_count"] = json!(0);
      v["error"] = json!(e);
      v
    }
    Err(e) => {
      let mut v = base;
      v["status"] = json!("error");
      v["alive"] = Value::Null;
      v["alive_count"] = Value::Null;
      let mut err = error_json(&e);
      v["error"] = err.get_mut("error").cloned().unwrap_or(json!(e.to_string()));
      v
    }
  }
}

// ===================== REST-операции =====================

/// Состояние выбора выхода: группа из MATCH, группы-страны, авто-группа,
/// отдельные ноды и текущая цепочка до реальной ноды. Только REST ядра.
pub fn list(channel_id: Option<&str>) -> Result<Value, String> {
  let Some(id) = resolve_paid(channel_id) else {
    return Ok(unavailable("платный канал не включён"));
  };
  if !port_alive(paid_api_port(&id)) {
    return Ok(unavailable(
      "ядро платного канала не отвечает на своём API-порту — включи канал заново",
    ));
  }
  let path = crate::mihomo_api::paid_config_path(&id);
  let text =
    std::fs::read_to_string(&path).map_err(|e| format!("не прочитать {}: {}", path.display(), e))?;
  let Some(group) = match_group(&text)? else {
    return Ok(unavailable(
      "в профиле нет MATCH-правила — выбрать страну не из чего",
    ));
  };
  let proxies = api_get_str(&id, "/proxies", STATE_TIMEOUT)?;
  let proxies = proxies.get("proxies").cloned().unwrap_or_else(|| json!({}));
  let verdicts = crate::node_stability::node_verdicts(&id);
  let alive = crate::node_stability::node_alive(&id);
  let active = crate::node_stability::active_node(&id);
  build_state(&proxies, &group, &verdicts, &alive, active.as_deref())
}

/// Переключить верхнюю группу канала на страну / авто-группу / прямую ноду.
/// Валидация по живому `all` ядра: имя, которого нет в группе, — честная ошибка.
pub fn select(channel_id: Option<&str>, name: &str) -> Result<Value, String> {
  let name = name.trim();
  if name.is_empty() {
    return Err("пустое имя страны".into());
  }
  let state = list(channel_id)?;
  if !state.get("available").and_then(|v| v.as_bool()).unwrap_or(false) {
    return Err(state
      .get("reason")
      .and_then(|v| v.as_str())
      .unwrap_or("выбор страны недоступен")
      .to_string());
  }
  let group = state
    .get("group")
    .and_then(|v| v.as_str())
    .unwrap_or("")
    .to_string();
  if group.is_empty() {
    return Err("в состоянии нет имени группы — обнови список".into());
  }

  let id = resolve_paid(channel_id).ok_or_else(|| String::from("платный канал не включён"))?;
  let path = format!("/proxies/{}", enc(&group));
  let fresh = api_get_str(&id, &path, STATE_TIMEOUT)?;
  let allowed = fresh
    .get("all")
    .and_then(|v| v.as_array())
    .map(|a| a.iter().any(|x| x.as_str() == Some(name)))
    .unwrap_or(false);
  if !allowed {
    return Err(format!(
      "«{}» нет в группе «{}» — список устарел, обнови и повтори",
      name, group
    ));
  }
  api_put_api(&id, &path, json!({"name": name}))?;
  list(channel_id)
}

/// Разовый замер «сейчас»: `/group/{name}/delay` для стран и авто-группы.
/// Ограниченная конкурентность (по 3 группы), полный разбор ответа
/// (`alive_count/total_count/best_ms`), различение dead и error.
pub fn health(channel_id: Option<&str>) -> Result<Value, String> {
  let state = list(channel_id)?;
  let id = resolve_paid(channel_id).ok_or_else(|| String::from("платный канал не включён"))?;
  if !state.get("available").and_then(|v| v.as_bool()).unwrap_or(false) {
    return Err(state
      .get("reason")
      .and_then(|v| v.as_str())
      .unwrap_or("выбор страны недоступен")
      .to_string());
  }
  let mut targets: Vec<(String, usize)> = Vec::new();
  if let Some(arr) = state.get("countries").and_then(|v| v.as_array()) {
    for c in arr {
      if let Some(name) = c.get("name").and_then(|v| v.as_str()) {
        let total = c
          .get("member_count")
          .and_then(|v| v.as_u64())
          .unwrap_or(0) as usize;
        targets.push((name.to_string(), total));
      }
    }
  }
  if let Some(auto) = state.get("auto_info") {
    if let Some(name) = auto.get("name").and_then(|v| v.as_str()) {
      let total = auto
        .get("member_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
      targets.push((name.to_string(), total));
    }
  }

  let mut delays = serde_json::Map::new();
  for chunk in targets.chunks(HEALTH_CONCURRENCY) {
    let batch: Vec<(String, Value)> = std::thread::scope(|scope| {
      let handles: Vec<(String, std::thread::ScopedJoinHandle<'_, Value>)> = chunk
        .iter()
        .map(|(name, total)| {
          let probe_id = id.clone();
          let probe_name = name.clone();
          let total = *total;
          let handle = scope.spawn(move || probe_group(&probe_id, &probe_name, total));
          (name.clone(), handle)
        })
        .collect();
      handles
        .into_iter()
        .map(|(name, h)| {
          let v = match h.join() {
            Ok(v) => v,
            Err(_) => {
              let mut v = parse_group_delay(
                Err(ApiError::Transport("поток пробы упал".into())),
                0,
                now_ts(),
              );
              v["status"] = json!("error");
              v
            }
          };
          (name, v)
        })
        .collect()
    });
    for (name, v) in batch {
      delays.insert(name, v);
    }
  }
  Ok(json!({
    "group": state.get("group"),
    "probe_url": CHANNEL_PROBE_URL,
    "probe_label": CHANNEL_PROBE_LABEL,
    "delays": delays,
  }))
}

fn probe_group(id: &str, name: &str, total_count: usize) -> Value {
  let path = format!(
    "/group/{}/delay?url={}&timeout={}&expected=204",
    enc(name),
    enc(CHANNEL_PROBE_URL),
    PROBE_TIMEOUT_MS
  );
  let res = api_get_err(id, &path, HEALTH_TIMEOUT);
  parse_group_delay(res, total_count, now_ts())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn match_group_takes_last_match() {
    let yaml = "rules:\n  - DOMAIN,a.com,🌍 VPN\n  - MATCH,🌍 VPN\n";
    assert_eq!(match_group(yaml).unwrap().as_deref(), Some("🌍 VPN"));
    assert_eq!(match_group("rules:\n  - DOMAIN,a.com,DIRECT\n"), Ok(None));
    assert_eq!(match_group("mixed-port: 7897\n"), Ok(None));
    assert!(match_group("rules: [::").unwrap_err().contains("paid.yaml"));
  }

  #[test]
  fn enc_encodes_emoji_group_name() {
    assert_eq!(enc("🌍 VPN"), "%F0%9F%8C%8D%20VPN");
    assert_eq!(enc("A-z_0.9~"), "A-z_0.9~");
  }

  fn fixture() -> Value {
    json!({
      "MATCH": {"type": "Selector", "now": "⚡ Авто", "all": ["⚡ Авто", "EE ⭐️", "EE 🚀", "RU 🚀"]},
      "⚡ Авто": {"type": "URLTest", "now": "EE ⭐️", "all": ["EE ⭐️", "RU 🚀", "EE 🚀"]},
      "EE ⭐️": {"type": "Fallback", "now": "BRIDGE-EE-1", "all": ["BRIDGE-EE-1", "BRIDGE-EE-2"]},
      "RU 🚀": {"type": "Fallback", "now": "RU-1", "all": ["RU-1"]},
      "EE 🚀": {"type": "Vless", "alive": false},
      "BRIDGE-EE-1": {"type": "Vless", "alive": true},
      "BRIDGE-EE-2": {"type": "Vless", "alive": false},
      "RU-1": {"type": "Vless", "alive": true}
    })
  }

  #[test]
  fn collect_leaf_members_expands_nested_and_avoids_cycles() {
    let mut p = fixture();
    p["LOOP"] = json!({"type": "Fallback", "all": ["LOOP", "BRIDGE-EE-1"]});
    let mut leaves = collect_leaf_members(&p, "⚡ Авто");
    leaves.sort();
    assert_eq!(leaves, vec!["BRIDGE-EE-1", "BRIDGE-EE-2", "EE 🚀", "RU-1"]);
    let loop_leaves = collect_leaf_members(&p, "LOOP");
    assert_eq!(loop_leaves, vec!["BRIDGE-EE-1"]);
  }

  #[test]
  fn auto_does_not_capture_first_urltest_country() {
    let p = json!({
      "MATCH": {"type": "Selector", "now": "EE", "all": ["EE", "DE", "NL"]},
      "EE": {"type": "URLTest", "now": "e1", "all": ["e1"]},
      "DE": {"type": "URLTest", "now": "d1", "all": ["d1"]},
      "NL": {"type": "URLTest", "now": "n1", "all": ["n1"]},
      "e1": {"type": "Vless"},
      "d1": {"type": "Vless"},
      "n1": {"type": "Vless"}
    });
    // Ни одно имя не похоже на авто, ни один URLTest не покрывает ≥70%.
    assert_eq!(detect_auto(&p, "MATCH", &["EE".into(), "DE".into(), "NL".into()]), None);
    // Один URLTest на все листья -> авто.
    let p2 = json!({
      "MATCH": {"type": "Selector", "now": "AUTO", "all": ["AUTO", "EE"]},
      "AUTO": {"type": "URLTest", "now": "EE", "all": ["EE", "DE"]},
      "EE": {"type": "Fallback", "now": "e1", "all": ["e1"]},
      "DE": {"type": "Fallback", "now": "d1", "all": ["d1"]},
      "e1": {"type": "Vless"},
      "d1": {"type": "Vless"}
    });
    assert_eq!(detect_auto(&p2, "MATCH", &["AUTO".into(), "EE".into()]).as_deref(), Some("AUTO"));
  }

  #[test]
  fn build_state_separates_groups_direct_nodes_and_extra() {
    let verdicts: BTreeMap<String, Value> = BTreeMap::new();
    let alive: BTreeMap<String, bool> = BTreeMap::new();
    let st = build_state(&fixture(), "MATCH", &verdicts, &alive, Some("BRIDGE-EE-1")).unwrap();
    assert_eq!(st["selected_kind"], "auto");
    assert_eq!(st["auto"], "⚡ Авто");
    assert_eq!(st["node"], "BRIDGE-EE-1");
    assert_eq!(st["countries"].as_array().unwrap().len(), 2);
    let direct = st["direct_nodes"].as_array().unwrap();
    assert_eq!(direct.len(), 1);
    assert_eq!(direct[0]["name"], "EE 🚀");
    assert_eq!(direct[0]["alive"], false);
    assert!(st["extra"].is_null());

    // Клик по прямому узлу — валидный selected_kind node.
    let mut p = fixture();
    p["MATCH"]["now"] = json!("EE 🚀");
    let st2 = build_state(&p, "MATCH", &verdicts, &alive, None).unwrap();
    assert_eq!(st2["selected_kind"], "node");
    assert_eq!(st2["node"], "EE 🚀");
    assert!(st2["extra"].is_null());

    // Устаревший выбор вне списка -> extra.
    p["MATCH"]["now"] = json!("OLD-NODE");
    let st3 = build_state(&p, "MATCH", &verdicts, &alive, None).unwrap();
    assert_eq!(st3["extra"]["name"], "OLD-NODE");
  }

  #[test]
  fn aggregate_stability_counts_rated_and_tiers() {
    let now = 1_797_936_000u64;
    let mut verdicts = BTreeMap::new();
    verdicts.insert(
      "a".to_string(),
      json!({"probes": 20, "fail_rate": 5.0, "unstable": false}),
    );
    verdicts.insert(
      "b".to_string(),
      json!({"probes": 20, "fail_rate": 40.0, "unstable": true}),
    );
    verdicts.insert(
      "c".to_string(),
      json!({"probes": 5, "fail_rate": 100.0, "unstable": false}),
    );
    let agg = aggregate_stability(
      &["a".to_string(), "b".to_string(), "c".to_string()],
      &verdicts,
    );
    assert_eq!(agg["total"], 3);
    assert_eq!(agg["rated"], 2);
    assert_eq!(agg["healthy"], 1);
    assert_eq!(agg["unstable"], 1);
    assert_eq!(agg["no_data"], 1);
    assert_eq!(agg["tier"], "unstable");
    // нет вердиктов вовсе -> no_data
    let empty = aggregate_stability(&["x".to_string()], &BTreeMap::new());
    assert_eq!(empty["tier"], "no_data");
    let _ = now;
  }

  #[test]
  fn parse_group_delay_distinguishes_dead_and_error() {
    let ok = parse_group_delay(
      Ok(json!({"A": 43, "B": 0, "C": 120})),
      3,
      100,
    );
    assert_eq!(ok["status"], "ok");
    assert_eq!(ok["alive"], true);
    assert_eq!(ok["best_ms"], 43);
    assert_eq!(ok["alive_count"], 2);
    assert_eq!(ok["total_count"], 3);
    assert_eq!(ok["checked_at"], 100);
    assert_eq!(ok["probe_url"], CHANNEL_PROBE_URL);

    let dead = parse_group_delay(Err(ApiError::Timeout("504".into())), 2, 100);
    assert_eq!(dead["status"], "dead");
    assert_eq!(dead["alive"], false);
    assert_eq!(dead["alive_count"], 0);

    let err = parse_group_delay(
      Err(ApiError::Http {
        status: 401,
        body: "unauthorized".into(),
      }),
      2,
      100,
    );
    assert_eq!(err["status"], "error");
    assert!(err["alive"].is_null());
    assert!(err["alive_count"].is_null());
  }
}
