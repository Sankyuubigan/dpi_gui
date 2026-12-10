//! Выбор страны выхода платного канала (08.12.26).
//!
//! SSOT состояния — запущенное ядро mihomo (REST 127.0.0.1:9097): список
//! групп-стран, текущий выбор и задержки узлов берутся из ядра, не из нашего
//! разбора yaml. YAML активного `paid.yaml` нужен ровно для одного — имени
//! группы из MATCH-правила (правила REST не отдаёт).
//!
//! Страна — это группа нод (`fallback`/`select`), а не одна нода: выбирая
//! страну, юзер фиксирует страну выхода, а конкретную живую ноду внутри неё
//! продолжает держать само ядро. «⚡ Авто» — член-группа `url-test`, которая
//! сама гоняется за быстрейшей страной.

use serde_json::{json, Value};
use std::time::Duration;

use crate::proxy_core::{paid_api_port, port_alive, proxy_dir};

/// Проба живости страны: та же, что у url-test профиля.
const HEALTH_URL: &str = "https://captive.apple.com/generate_204";
/// Таймаут одной ноды при замере задержки (мс).
const PROBE_TIMEOUT_MS: u32 = 3000;
/// Сколько ждём ответ всей группы при замере (ядро тестирует ноды параллельно).
const HEALTH_TIMEOUT: Duration = Duration::from_secs(12);
const STATE_TIMEOUT: Duration = Duration::from_secs(4);

fn paid_config_path() -> std::path::PathBuf {
    proxy_dir().join("paid.yaml")
}

fn is_group_type(t: &str) -> bool {
    matches!(t, "Selector" | "URLTest" | "Fallback" | "LoadBalance")
}

/// Имя группы из ПОСЛЕДНЕГО `MATCH,<группа>` активного paid.yaml.
/// `Ok(None)` — правила нет (честно: выбирать страну не из чего).
pub fn match_group(text: &str) -> Result<Option<String>, String> {
    let root: serde_yaml::Mapping = serde_yaml::from_str(text)
        .map_err(|e| format!("paid.yaml не разбирается как YAML: {}", e))?;
    let Some(serde_yaml::Value::Sequence(rules)) = root.get(serde_yaml::Value::String("rules".into()))
    else {
        return Ok(None);
    };
    let mut found = None;
    for rule in rules {
        let Some(s) = rule.as_str() else { continue };
        if let Some(rest) = s.trim().strip_prefix("MATCH,") {
            let group = rest.trim();
            if !group.is_empty() {
                found = Some(group.to_string());
            }
        }
    }
    Ok(found)
}

/// Percent-encoding одного сегмента пути: имена групп кириллические/эмодзи,
/// без кодирования запрос к REST уходит битым.
fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn client(timeout: Duration) -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .timeout(timeout)
        // Локальный REST не должен уходить через системный/наш прокси.
        .no_proxy()
        .build()
        .map_err(|e| format!("HTTP-клиент для mihomo: {}", e))
}

/// `secret` из активного paid.yaml — если профиль его требует, REST без
/// заголовка отвечает 401, и это была бы ложная «страна не переключается».
fn secret() -> Option<String> {
    let text = std::fs::read_to_string(paid_config_path()).ok()?;
    let root: serde_yaml::Mapping = serde_yaml::from_str(&text).ok()?;
    let s = root
        .get(serde_yaml::Value::String("secret".into()))?
        .as_str()?
        .trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

fn api_get(path: &str, timeout: Duration) -> Result<Value, String> {
    let url = format!("http://127.0.0.1:{}{}", paid_api_port(), path);
    let mut req = client(timeout)?.get(&url);
    if let Some(s) = secret() {
        req = req.bearer_auth(s);
    }
    let resp = req.send().map_err(|e| format!("GET {}: {}", path, e))?;
    let status = resp.status();
    let text = resp
        .text()
        .map_err(|e| format!("GET {}: тело ответа: {}", path, e))?;
    if !status.is_success() {
        let short: String = text.chars().take(200).collect();
        return Err(format!("GET {}: HTTP {} — {}", path, status.as_u16(), short));
    }
    serde_json::from_str(&text).map_err(|e| format!("GET {}: не JSON: {}", path, e))
}

fn api_put(path: &str, body: Value) -> Result<(), String> {
    let url = format!("http://127.0.0.1:{}{}", paid_api_port(), path);
    let mut req = client(Duration::from_secs(5))?.put(&url).json(&body);
    if let Some(s) = secret() {
        req = req.bearer_auth(s);
    }
    let resp = req.send().map_err(|e| format!("PUT {}: {}", path, e))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().unwrap_or_default();
        let short: String = text.chars().take(200).collect();
        return Err(format!("PUT {}: HTTP {} — {}", path, status.as_u16(), short));
    }
    Ok(())
}

/// Включён ли сейчас именно платный профиль (файл из реестра юзера).
fn paid_mode_active(mode: &str) -> bool {
    if mode.is_empty() || mode == "off" {
        return false;
    }
    crate::proxy_core::paid_profiles_list()
        .get("profiles")
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter()
                .any(|p| p.get("file").and_then(|f| f.as_str()) == Some(mode))
        })
        .unwrap_or(false)
}

fn unavailable(reason: &str) -> Value {
    json!({"available": false, "reason": reason})
}

/// Состояние выбора страны: группа из MATCH, её группы-страны, авто-группа и
/// текущая цепочка до реальной ноды. Никаких домыслов из имён — только REST.
pub fn list() -> Result<Value, String> {
    let mode = crate::proxy_core::channel_mode();
    if !paid_mode_active(&mode) {
        return Ok(unavailable("платный канал не включён"));
    }
    if !port_alive(paid_api_port()) {
        return Ok(unavailable(
            "ядро платного канала не отвечает на своём API-порту — включи канал заново",
        ));
    }
    let path = paid_config_path();
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("не прочитать {}: {}", path.display(), e))?;
    let Some(group) = match_group(&text)? else {
        return Ok(unavailable(
            "в профиле нет MATCH-правила — выбрать страну не из чего",
        ));
    };

    let proxies = api_get("/proxies", STATE_TIMEOUT)?;
    let proxies = proxies
        .get("proxies")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let entry = proxies.get(&group).cloned().ok_or_else(|| {
        format!(
            "в ядре нет группы «{}» — профиль разошёлся с загруженным конфигом",
            group
        )
    })?;
    let all: Vec<String> = entry
        .get("all")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let mut auto: Option<String> = None;
    let mut countries = Vec::new();
    for name in &all {
        let typ = proxies
            .get(name)
            .and_then(|p| p.get("type"))
            .and_then(|t| t.as_str())
            .unwrap_or("");
        if !is_group_type(typ) {
            // Одиночная нода членом «страны» не считается: её смерть = мёртвый выход.
            continue;
        }
        if typ == "URLTest" && auto.is_none() {
            auto = Some(name.clone());
            continue;
        }
        countries.push(json!({"name": name, "type": typ}));
    }

    let selected = entry
        .get("now")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    // Текущий выбор мог быть конкретной нодой (старый cache.db) — тогда его нет
    // среди стран, и селект без отдельного пункта врал бы «ничего не выбрано».
    let in_options = auto.as_deref() == Some(selected.as_str())
        || countries
            .iter()
            .any(|c| c.get("name").and_then(|v| v.as_str()) == Some(selected.as_str()));
    let extra = if selected.is_empty() || in_options {
        Value::Null
    } else {
        json!({"name": selected, "type": "node"})
    };

    // Цепочка группа → группа → нода: юзеру показываем реальный узел, а не «⚡️ Fastest».
    let mut node = selected.clone();
    for _ in 0..5 {
        let Some(p) = proxies.get(&node) else { break };
        let typ = p.get("type").and_then(|t| t.as_str()).unwrap_or("");
        if !is_group_type(typ) {
            break;
        }
        match p.get("now").and_then(|v| v.as_str()) {
            Some(next) if !next.is_empty() && next != node => node = next.to_string(),
            _ => break,
        }
    }

    Ok(json!({
        "available": true,
        "group": group,
        "selected": selected,
        "auto": auto,
        "node": node,
        "countries": countries,
        "extra": extra,
    }))
}

/// Переключить верхнюю группу канала на страну / авто-группу / ноду.
/// Валидация по живому `all` ядра: имя, которого нет в группе, — честная ошибка,
/// а не молчаливый «успех».
pub fn select(name: &str) -> Result<Value, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("пустое имя страны".into());
    }
    let state = list()?;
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

    let path = format!("/proxies/{}", enc(&group));
    let fresh = api_get(&path, STATE_TIMEOUT)?;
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

    api_put(&path, json!({"name": name}))?;
    list()
}

/// Задержки стран: параллельно `/group/{страна}/delay`, берём лучшую живую ноду.
/// Возвращает `{"delays": {"<страна>": {"alive": bool, "best_ms": N|null, ...}}}`.
pub fn health() -> Result<Value, String> {
    let state = list()?;
    if !state.get("available").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(state
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("выбор страны недоступен")
            .to_string());
    }
    let mut names: Vec<String> = state
        .get("countries")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|c| c.get("name").and_then(|v| v.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if let Some(auto) = state.get("auto").and_then(|v| v.as_str()) {
        names.push(auto.to_string());
    }

    let mut delays = serde_json::Map::new();
    // Пробы независимы — гоняем параллельно, иначе 12 стран × таймаут = минуты.
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(names.len());
        for name in &names {
            let key = name.clone();
            let probe_name = name.clone();
            handles.push((key, scope.spawn(move || probe_group(&probe_name))));
        }
        for (name, handle) in handles {
            let value = match handle.join() {
                Ok(Ok(best_ms)) => json!({"alive": true, "best_ms": best_ms}),
                Ok(Err(e)) => json!({"alive": false, "best_ms": null, "error": e}),
                Err(_) => json!({"alive": false, "best_ms": null, "error": "поток пробы упал"}),
            };
            delays.insert(name, value);
        }
    });
    Ok(json!({"group": state.get("group"), "delays": delays}))
}

/// Лучшая задержка группы (мс). Ноль/отсутствие значений = нет живых нод.
fn probe_group(name: &str) -> Result<u64, String> {
    let path = format!(
        "/group/{}/delay?url={}&timeout={}",
        enc(name),
        enc(HEALTH_URL),
        PROBE_TIMEOUT_MS
    );
    let body = api_get(&path, HEALTH_TIMEOUT)?;
    let best = body
        .as_object()
        .map(|m| {
            m.values()
                .filter_map(|d| d.as_u64())
                .filter(|d| *d > 0)
                .min()
        })
        .flatten();
    best.ok_or_else(|| String::from("нет живых нод"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_group_takes_last_match() {
        let yaml = "rules:\n  - DOMAIN,a.com,🌍 VPN\n  - MATCH,🌍 VPN\n";
        assert_eq!(match_group(yaml).unwrap().as_deref(), Some("🌍 VPN"));
    }

    #[test]
    fn match_group_absent_is_none() {
        let yaml = "rules:\n  - DOMAIN,a.com,DIRECT\n";
        assert_eq!(match_group(yaml), Ok(None));
    }

    #[test]
    fn match_group_no_rules_is_none() {
        let yaml = "mixed-port: 7897\n";
        assert_eq!(match_group(yaml), Ok(None));
    }

    #[test]
    fn match_group_broken_yaml_is_error() {
        let err = match_group("rules: [::").unwrap_err();
        assert!(err.contains("paid.yaml"), "{}", err);
    }

    #[test]
    fn enc_encodes_emoji_group_name() {
        assert_eq!(enc("🌍 VPN"), "%F0%9F%8C%8D%20VPN");
        assert_eq!(enc("A-z_0.9~"), "A-z_0.9~");
    }
}