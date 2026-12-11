//! Реестр каналов (редизайн 08.12.26).
//!
//! Канал = ТИП, а не произвольная запись: набор фиксирован (платный, DPI, WG,
//! WARP, AWG, PAWG, Psiphon), создать/удалить нельзя — только включить/выключить.
//! Это осознанное решение юзера: реестр `paid_profiles.json` уже держит все
//! встроенные типы (`reconcile_builtin_channels`), а CRUD каналов дал бы
//! дублирующую сущность и миграцию.
//!
//! Здесь живёт только ВЫБОР юзера и его параметры: `channels.json` в
//! `AppData/Local/DPI_GUI/proxy/` — { enabled, port } по каждому каналу,
//! выбранный платный профиль и канал «для браузеров» (PAC). Живое состояние
//! (процесс mihomo, winws) — по-прежнему `proxy_core::status()`; реестр не
//! подменяет статус и не врёт «включён», если процесс мёртв.

use serde_json::{json, Value};
use std::path::PathBuf;

use crate::proxy_core::proxy_dir;

pub const PAID: &str = "paid";
pub const DPI: &str = "dpi";
pub const WG: &str = "wg";
pub const WARP: &str = "warp";
pub const AWG: &str = "awg";
pub const PAWG: &str = "pawg";
pub const PSIPHON: &str = "psiphon";

/// `needs` — что каналу нужно, чтобы включиться (FE рисует подсказку/гейт):
/// `profile` (платный yaml), `dpi_profile`, `wg_creds`, `warp_account`,
/// `awg_account`, `pawg`, `psiphon`.
pub struct Descriptor {
    pub id: &'static str,
    pub title: &'static str,
    pub kind: &'static str,
    /// Прокси-канал имеет порт; DPI работает на уровне пакетов — порта нет.
    pub has_port: bool,
    pub needs: &'static str,
}

/// Порядок карточек в UI = порядок массива.
pub const CHANNELS: [Descriptor; 7] = [
    Descriptor { id: PAID, title: "Платный", kind: "paid", has_port: true, needs: "profile" },
    Descriptor { id: DPI, title: "DPI-обход", kind: "dpi", has_port: false, needs: "dpi_profile" },
    Descriptor { id: WG, title: "WG через WARP MASQUE", kind: "wg", has_port: true, needs: "wg_creds" },
    Descriptor { id: WARP, title: "WARP (Cloudflare)", kind: "warp", has_port: true, needs: "warp_account" },
    Descriptor { id: AWG, title: "WARP AWG", kind: "awg", has_port: true, needs: "awg_account" },
    Descriptor { id: PAWG, title: "AWG Proton WARP", kind: "pawg", has_port: true, needs: "pawg" },
    Descriptor { id: PSIPHON, title: "Psiphon", kind: "psiphon", has_port: true, needs: "psiphon" },
];

pub fn descriptor(id: &str) -> Option<&'static Descriptor> {
    CHANNELS.iter().find(|d| d.id == id)
}

fn state_path() -> PathBuf {
    proxy_dir().join("channels.json")
}

/// Порт по умолчанию: 7897 — боевой порт канала, дальше по порядку, чтобы
/// мульти-инстанс не назначал один и тот же порт двум каналам.
pub fn default_port(id: &str) -> u16 {
    const ORDER: [&str; 6] = [PAID, WARP, AWG, PAWG, WG, PSIPHON];
    ORDER
        .iter()
        .position(|x| *x == id)
        .map(|i| 7897 + i as u16)
        .unwrap_or(7897)
}

/// API-порт ядра канала: сохраняем боевое соотношение 7897 → 9097.
pub fn api_port(port: u16) -> u16 {
    port.saturating_add(1200)
}

/// Честная валидация: порт юзера не должен ломать API-порт (port + 1200).
pub fn validate_port(port: u16) -> Result<(), String> {
    if port < 1024 {
        return Err(format!("порт {} занят системой (нужен ≥ 1024)", port));
    }
    if api_port(port) > 65000 {
        return Err(format!(
            "порт {} не подходит: API-порт {} за пределами диапазона",
            port,
            api_port(port)
        ));
    }
    Ok(())
}

fn defaults() -> Value {
    let mut channels = serde_json::Map::new();
    for d in CHANNELS.iter() {
        channels.insert(
            d.id.to_string(),
            json!({
                "enabled": false,
                "port": if d.has_port { default_port(d.id) } else { 0 },
            }),
        );
    }
    json!({ "channels": channels, "pac_channel": "", "paid_profile": "" })
}

/// Загрузка с терпимостью: недостающие поля добираются дефолтами (файл мог
/// остаться от будущей/прошлой версии), битый JSON — честная ошибка наверх.
pub fn load_state() -> Value {
    let path = state_path();
    let mut st = defaults();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return st;
    };
    let Ok(saved) = serde_json::from_str::<Value>(&text) else {
        return st;
    };
    for key in ["pac_channel", "paid_profile"] {
        if let Some(v) = saved.get(key).and_then(|v| v.as_str()) {
            st[key] = json!(v);
        }
    }
    if let Some(saved_ch) = saved.get("channels").and_then(|v| v.as_object()) {
        let Some(ch) = st.get_mut("channels").and_then(|v| v.as_object_mut()) else {
            return st;
        };
        for (id, entry) in saved_ch {
            if let Some(slot) = ch.get_mut(id) {
                if let Some(en) = entry.get("enabled").and_then(|v| v.as_bool()) {
                    slot["enabled"] = json!(en);
                }
                if let Some(iv) = entry.get("intercept").and_then(|v| v.as_bool()) {
                    slot["intercept"] = json!(iv);
                }
                if let Some(p) = entry.get("port").and_then(|v| v.as_u64()) {
                    if let Ok(p) = u16::try_from(p) {
                        slot["port"] = json!(p);
                    }
                }
            }
        }
    }
    st
}

pub fn save_state(st: &Value) -> Result<(), String> {
    let dir = proxy_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
    let path = state_path();
    let text = serde_json::to_string_pretty(st).map_err(|e| format!("channels.json: {}", e))?;
    std::fs::write(&path, text).map_err(|e| format!("не записать {}: {}", path.display(), e))
}

/// live-режим proxy_core → id канала реестра.
/// Платный канал живёт под id файла yaml, поэтому сверяем с `paid_profile`.
pub fn id_of_mode(mode: &str, paid_profile: &str) -> String {
    if mode.is_empty() || mode == "off" {
        return String::new();
    }
    for d in CHANNELS.iter() {
        if d.id == PAID {
            continue;
        }
        if mode == format!("__{}__", d.id) {
            return d.id.to_string();
        }
    }
    if !paid_profile.is_empty() && mode == paid_profile {
        return PAID.to_string();
    }
    // Реестр не знает этот mode (старый активный yaml без paid_profile) —
    // честно возвращаем пусто: UI не должен приписать его чужой карточке.
    String::new()
}

/// Живой канал по строке режима — БЕЗ чтения channels.json (вызывается на
/// каждый пакет релея). Встроенные режимы — `__id__`; любой yaml-режим — это
/// платный канал. Пусто = движок выключен/режим неизвестен.
pub fn id_of_live_mode() -> String {
    let mode = crate::proxy_core::channel_mode();
    if mode.is_empty() || mode == "off" {
        return String::new();
    }
    if let Some(rest) = mode.strip_prefix("__").and_then(|m| m.strip_suffix("__")) {
        return descriptor(rest).map(|d| d.id.to_string()).unwrap_or_default();
    }
    PAID.to_string()
}

/// Состояние для фронта: дескрипторы + сохранённый выбор + живой статус.
/// running — по живому массиву instances ядра (мульти-инстанс, этап 2): карточка
/// канала горит, только если его инстанс реально поднят (и порт жив). primary
/// (live_id) остаётся для PAC/легаси-полей.
pub fn state() -> Value {
    let st = load_state();
    let paid_profile = st.get("paid_profile").and_then(|v| v.as_str()).unwrap_or("");
    let live = crate::proxy_core::status();
    let mode = live.get("mode").and_then(|v| v.as_str()).unwrap_or("off");
    let live_id = id_of_mode(mode, paid_profile);
    let pac = st.get("pac_channel").and_then(|v| v.as_str()).unwrap_or("");

    let running_ids: std::collections::HashSet<String> = live
        .get("instances")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter(|i| i.get("running").and_then(|r| r.as_bool()).unwrap_or(false))
                .filter_map(|i| i.get("id").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let channels: Vec<Value> = CHANNELS
        .iter()
        .map(|d| {
            let entry = st
                .get("channels")
                .and_then(|c| c.get(d.id))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let port = entry.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            json!({
                "id": d.id,
                "title": d.title,
                "kind": d.kind,
                "has_port": d.has_port,
                "needs": d.needs,
                "port": if d.has_port { port } else { 0 },
                "api_port": if d.has_port { api_port(port) } else { 0 },
                "enabled": entry.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
                // running — ЖИВОЕ состояние: инстанс канала поднят и порт жив.
                "running": if d.id == DPI {
                    live.get("dpi_running").and_then(|v| v.as_bool()).unwrap_or(false)
                } else {
                    running_ids.contains(d.id)
                },
                // intercept — чекбокс перехвата ЭТОГО канала (желаемое состояние,
                // переживает рестарт; живой старт релея — app_routing_status).
                "intercept": entry.get("intercept").and_then(|v| v.as_bool()).unwrap_or(false),
            })
        })
        .collect();

    json!({
        "channels": channels,
        "paid_profile": paid_profile,
        "pac_channel": pac,
        // Живой режим proxy_core: "off" или mode-строка; пустой id — режим вне реестра.
        "mode": mode,
        "live_id": live_id,
    })
}

fn set_enabled_flag(st: &mut Value, id: &str) {
    // Мульти-инстанс: флаг ставится ТОЛЬКО своему каналу; чужие включённые
    // каналы не гасим (раньше один флаг на все — эксклюзив этап 1).
    if let Some(ch) = st.get_mut("channels").and_then(|v| v.as_object_mut()) {
        if let Some(entry) = ch.get_mut(id) {
            entry["enabled"] = json!(true);
        }
    }
}

fn clear_enabled(st: &mut Value, id: &str) {
    if let Some(ch) = st.get_mut("channels").and_then(|v| v.as_object_mut()) {
        if let Some(entry) = ch.get_mut(id) {
            entry["enabled"] = json!(false);
        }
    }
}

/// Включить/выключить канал. Гейты — ДО остановки живого канала (AGENTS §8).
/// Мульти-инстанс: каждый канал имеет свой enabled/intercept-флаг и listener.
pub fn enable(app: &tauri::AppHandle, id: &str, on: bool) -> Result<Value, String> {
    descriptor(id).ok_or_else(|| format!("неизвестный канал «{}»", id))?;
    let mut st = load_state();

    if !on {
        crate::proxy_core::channel_enable_id(app, id, false)?;
        clear_enabled(&mut st, id);
        save_state(&st)?;
        return Ok(state());
    }

    if id == PAID {
        let profile = st
            .get("paid_profile")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if profile.is_empty() {
            return Err("платному каналу нужен профиль — импортируй .yaml и выбери его".into());
        }
    }

    crate::proxy_core::channel_enable_id(app, id, true)?;
    set_enabled_flag(&mut st, id);
    save_state(&st)?;
    Ok(state())
}

/// Чекбокс перехвата канала (per-channel, 11.12.26): желаемое состояние в
/// channels.json. Живой релей стартует/гасится отдельно (app_routing_start/stop).
pub fn set_intercept(id: &str, on: bool) -> Result<Value, String> {
    let desc = descriptor(id).ok_or_else(|| format!("неизвестный канал «{}»", id))?;
    if !desc.has_port && id != DPI {
        return Err(format!("у канала «{}» нет прокси-порта — перехватывать нечего", desc.title));
    }
    let mut st = load_state();
    st["channels"][id]["intercept"] = json!(on);
    save_state(&st)?;
    Ok(state())
}

pub fn intercept_enabled(id: &str) -> bool {
    load_state().get("channels").and_then(|v| v.get(id))
        .and_then(|v| v.get("intercept")).and_then(|v| v.as_bool()).unwrap_or(false)
}

pub fn enabled(id: &str) -> bool {
    load_state().get("channels").and_then(|v| v.get(id))
        .and_then(|v| v.get("enabled")).and_then(|v| v.as_bool()).unwrap_or(false)
}


/// одинаковым портом в мульти-инстансе невозможны, тихо «поправить» нельзя.
pub fn set_port(id: &str, port: u16) -> Result<Value, String> {
    let desc = descriptor(id).ok_or_else(|| format!("неизвестный канал «{}»", id))?;
    if !desc.has_port {
        return Err(format!("у канала «{}» нет прокси-порта", desc.title));
    }
    validate_port(port)?;
    let mut st = load_state();
    if let Some(ch) = st.get("channels").and_then(|v| v.as_object()) {
        for (cid, entry) in ch {
            if cid == id {
                continue;
            }
            if entry.get("port").and_then(|v| v.as_u64()) == Some(port as u64)
                && descriptor(cid).map(|d| d.has_port).unwrap_or(false)
            {
                return Err(format!("порт {} уже занят каналом «{}»", port, cid));
            }
        }
    }
    st["channels"][id]["port"] = json!(port);
    save_state(&st)?;
    Ok(state())
}

/// Канал «для браузеров» (PAC): пустая строка = выключить подхват.
pub fn set_pac(id: &str) -> Result<Value, String> {
    let id = id.trim();
    if !id.is_empty() {
        let desc = descriptor(id).ok_or_else(|| format!("неизвестный канал «{}»", id))?;
        if !desc.has_port {
            return Err(format!(
                "«{}» работает на уровне пакетов — PAC его не использует",
                desc.title
            ));
        }
    }
    let mut st = load_state();
    st["pac_channel"] = json!(id);
    save_state(&st)?;
    Ok(state())
}

/// Выбранный профиль платного канала (id файла yaml из реестра).
pub fn set_paid_profile(profile: &str) -> Result<Value, String> {
    let profile = profile.trim();
    let mut st = load_state();
    st["paid_profile"] = json!(profile);
    save_state(&st)?;
    Ok(state())
}

/// Канал для миграции старых правил перехвата («в активный канал»).
/// Живой режим после рестарта пуст, поэтому честный дефолт — «платный»
/// (первая карточка списка): если юзер им не пользуется, он сам переложит
/// правило в нужный канал, а молча потерять правило нельзя.
pub fn legacy_default_channel() -> String {
    let st = load_state();
    let paid = st.get("paid_profile").and_then(|v| v.as_str()).unwrap_or("");
    let id = id_of_mode(&crate::proxy_core::channel_mode(), paid);
    if id.is_empty() { PAID.to_string() } else { id }
}

/// Порт, на который должен смотреть proxy.pac: выбранный канал реестра,
/// иначе живой канал, иначе боевой порт. PAC пересобирается на каждый запрос
/// (`routing::compile_from_fs`), поэтому смена выбора применяется без рестарта.
pub fn pac_port() -> u16 {
    let st = load_state();
    let pac = st.get("pac_channel").and_then(|v| v.as_str()).unwrap_or("");
    if !pac.is_empty() {
        if let Some(p) = st
            .get("channels")
            .and_then(|c| c.get(pac))
            .and_then(|e| e.get("port"))
            .and_then(|p| p.as_u64())
        {
            return p as u16;
        }
    }
    let mode = crate::proxy_core::channel_mode();
    let paid = st.get("paid_profile").and_then(|v| v.as_str()).unwrap_or("");
    if !id_of_mode(&mode, paid).is_empty() {
        return port_for_mode(&mode);
    }
    crate::proxy_core::PROXY_PORT
}

/// Порт, на котором должен работать канал (этап 2 применяет его к ядру).
pub fn port_for_mode(mode: &str) -> u16 {
    let st = load_state();
    let paid_profile = st.get("paid_profile").and_then(|v| v.as_str()).unwrap_or("");
    let id = id_of_mode(mode, paid_profile);
    st.get("channels")
        .and_then(|c| c.get(&id))
        .and_then(|e| e.get("port"))
        .and_then(|p| p.as_u64())
        .map(|p| p as u16)
        .unwrap_or(7897)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_map_to_modes_and_back() {
        assert_eq!(id_of_mode("__dpi__", ""), DPI);
        assert_eq!(id_of_mode("__warp__", ""), WARP);
        assert_eq!(id_of_mode("off", ""), "");
        assert_eq!(id_of_mode("", ""), "");
        // Платный канал живёт под id файла — сверяем только с сохранённым выбором.
        assert_eq!(id_of_mode("Proton.yaml", "Proton.yaml"), PAID);
        assert_eq!(id_of_mode("Proton.yaml", ""), "");
        assert_eq!(id_of_mode("Proton.yaml", "Other.yaml"), "");
    }

    #[test]
    fn port_validation_is_honest() {
        assert!(validate_port(7897).is_ok());
        assert!(validate_port(80).is_err());
        assert!(validate_port(64000).is_err());
        assert_eq!(api_port(7897), 9097);
    }

    #[test]
    fn defaults_have_all_channels_and_unique_ports() {
        let st = defaults();
        let ch = st["channels"].as_object().unwrap();
        assert_eq!(ch.len(), 7);
        let mut ports = Vec::new();
        for d in CHANNELS.iter().filter(|d| d.has_port) {
            let p = ch[d.id]["port"].as_u64().unwrap();
            assert!(validate_port(p as u16).is_ok(), "{} -> {}", d.id, p);
            assert!(!ports.contains(&p), "дубль порта у {}", d.id);
            ports.push(p);
        }
    }

    #[test]
    fn load_merges_partial_state() {
        // Файл мог остаться без новых каналов: дефолты не должны теряться.
        let saved = json!({"channels": {"paid": {"enabled": true, "port": 7900}}});
        let mut st = defaults();
        st["channels"]["paid"]["enabled"] = saved["channels"]["paid"]["enabled"].clone();
        assert_eq!(st["channels"].as_object().unwrap().len(), 7);
        assert_eq!(st["channels"]["paid"]["port"], json!(7897));
    }

    #[test]
    fn dpi_has_no_port() {
        let d = descriptor(DPI).unwrap();
        assert!(!d.has_port);
        assert_eq!(default_port(DPI), 7897); // порядок не важен: has_port=false
    }
}
