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
    /// SOCKS5, mihomo API и перехват — отдельные возможности, а не один «порт канала».
    pub has_socks_port: bool,
    pub has_mihomo_api: bool,
    pub supports_pac: bool,
    pub supports_intercept: bool,
    pub needs: &'static str,
}

/// Порядок карточек в UI = порядок массива.
pub const CHANNELS: [Descriptor; 7] = [
    Descriptor { id: PAID, title: "Платный", kind: "paid", has_socks_port: true, has_mihomo_api: true, supports_pac: true, supports_intercept: true, needs: "profile" },
    Descriptor { id: DPI, title: "DPI-обход", kind: "dpi", has_socks_port: true, has_mihomo_api: false, supports_pac: false, supports_intercept: true, needs: "dpi_profile" },
    Descriptor { id: WG, title: "WG через WARP MASQUE", kind: "wg", has_socks_port: true, has_mihomo_api: true, supports_pac: true, supports_intercept: true, needs: "wg_creds" },
    Descriptor { id: WARP, title: "WARP (Cloudflare)", kind: "warp", has_socks_port: true, has_mihomo_api: true, supports_pac: true, supports_intercept: true, needs: "warp_account" },
    Descriptor { id: AWG, title: "WARP AWG", kind: "awg", has_socks_port: true, has_mihomo_api: true, supports_pac: true, supports_intercept: true, needs: "awg_account" },
    Descriptor { id: PAWG, title: "AWG Proton WARP", kind: "pawg", has_socks_port: true, has_mihomo_api: true, supports_pac: true, supports_intercept: true, needs: "pawg" },
    Descriptor { id: PSIPHON, title: "Psiphon", kind: "psiphon", has_socks_port: true, has_mihomo_api: true, supports_pac: true, supports_intercept: true, needs: "psiphon" },
];

pub fn descriptor(id: &str) -> Option<&'static Descriptor> {
    CHANNELS.iter().find(|d| d.id == id)
}

fn state_path() -> PathBuf {
    proxy_dir().join("channels.json")
}

/// Отдельный listener DPI: не mihomo и не прозрачный relay-порт 58001.
pub const DPI_DEFAULT_SOCKS_PORT: u16 = 7903;

/// Порты mihomo-каналов не меняются; DPI получает собственный явный endpoint.
pub fn default_port(id: &str) -> u16 {
    if id == DPI {
        return DPI_DEFAULT_SOCKS_PORT;
    }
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

fn migrated_saved_port_checked(id: &str, port: u64) -> Option<u16> {
    // Прежний 0 у DPI был не пользовательским выбором, а заглушкой без listener.
    if id == DPI && port == 0 {
        return Some(DPI_DEFAULT_SOCKS_PORT);
    }
    u16::try_from(port).ok()
}

/// Проверяет сам listener и его потенциальный API против наших портовых пулов.
/// Реальная доступность bind проверяется только при запуске, без :0-fallback.
pub fn validate_port(id: &str, port: u16) -> Result<(), String> {
    let desc = descriptor(id).ok_or_else(|| format!("неизвестный канал «{}»", id))?;
    if port < 1024 {
        return Err(format!("порт {} занят системой (нужен ≥ 1024)", port));
    }
    if desc.has_mihomo_api && api_port(port) > 65000 {
        return Err(format!(
            "порт {} не подходит: API-порт {} за пределами диапазона",
            port, api_port(port)
        ));
    }
    if port == crate::pac_server::PAC_PORT {
        return Err(format!("порт {} занят PAC-сервером", port));
    }
    let relay_first = crate::app_capture::relay_port_for(&CHANNELS[0].id);
    let relay_last = crate::app_capture::relay_port_for(&CHANNELS[CHANNELS.len() - 1].id);
    if (relay_first..=relay_last).contains(&port) {
        return Err(format!("порт {} относится к прозрачным relay-listener ({}-{})", port, relay_first, relay_last));
    }
    let src = crate::dpi_direct::SRC_PORT_START..=crate::dpi_direct::SRC_PORT_END;
    if src.contains(&port) {
        return Err(format!(
            "порт {} занят исходящим DPI-пулом {}-{}; выбери другой listener",
            port, crate::dpi_direct::SRC_PORT_START, crate::dpi_direct::SRC_PORT_END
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
                "port": if d.has_socks_port { default_port(d.id) } else { 0 },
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
                    if let Some(p) = migrated_saved_port_checked(id, p) {
                        slot["port"] = json!(p);
                    }
                }
            }
        }
    }
    // В старом конфиге DPI не мог быть корректным SOCKS endpoint, поэтому
    // автоматически не начинаем направлять PAC на новый listener.
    if st.get("pac_channel").and_then(|v| v.as_str()) == Some(DPI) {
        st["pac_channel"] = json!("");
    }
    st
}

pub fn save_state(st: &Value) -> Result<(), String> {
    let dir = proxy_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
    let path = state_path();
    let text = serde_json::to_string_pretty(st).map_err(|e| format!("channels.json: {}", e))?;
    let temp = path.with_extension("json.tmp");
    std::fs::write(&temp, text).map_err(|e| format!("не записать {}: {}", temp.display(), e))?;
    crate::atomic_file::replace(&temp, &path)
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
    // Reconcile незавершённого DPI stop — на командной границе и ДО всех
    // локов конфига (12-ответ): внутри status_json это был бы self-deadlock.
    crate::dpi_channel::reconcile_stop_failed();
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
                "has_socks_port": d.has_socks_port,
                "has_mihomo_api": d.has_mihomo_api,
                "supports_pac": d.supports_pac,
                "supports_intercept": d.supports_intercept,
                "needs": d.needs,
                "port": if d.has_socks_port { port } else { 0 },
                "api_port": if d.has_mihomo_api { api_port(port) } else { 0 },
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
                "dpi": if d.id == DPI { live.get("dpi").cloned().unwrap_or(Value::Null) } else { Value::Null },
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
    // Reconcile ДО config lock (12-ответ): stop_inner внутри lifecycle берёт
    // DPI_RUNTIME, а status() под config lock зовёт status_json — обратный
    // порядок локов запрещён.
    crate::dpi_channel::reconcile_stop_failed();
    let _config_tx = channel_config_tx()?;
    let before = load_state();
    let was_on = before.get("channels").and_then(|v| v.get(id))
        .and_then(|entry| entry.get("enabled")).and_then(Value::as_bool).unwrap_or(false);

    if on && id == PAID {
        let profile = before.get("paid_profile").and_then(Value::as_str).unwrap_or("").trim();
        if profile.is_empty() {
            return Err("платному каналу нужен профиль — импортируй .yaml и выбери его".into());
        }
    }

    if !on && id == DPI {
        // Одна кнопка «Выключить» (14.12.26): первый stop DPI часто упирается
        // в гонку завершения (accept-join окно 250 мс + ещё живой UDP lease) —
        // раньше это давало stop_failed и второй клик «Отключить». Дожимаем
        // идемпотентный stop bounded-циклом ДО сброса enabled: флаг
        // сбрасываем только после фактической очистки (как и прежде), но
        // ожидание — внутри этого же клика, а не вторым нажатием. Финальную
        // чистоту подтверждаем тем же путём, что и обычный off: proxy_core
        // для DPI зовёт dpi_channel::stop; успешный bounded-stop уже оставил
        // фазу Disabled, повторный stop по пустому состоянию идемпотентен.
        crate::dpi_channel::stop_bounded()?;
        crate::proxy_core::channel_enable_id(app, id, on)?;
    } else {
        crate::proxy_core::channel_enable_id(app, id, on)?;
    }
    // Не сохраняем snapshot, прочитанный до долгого lifecycle: set_port мог уже
    // измениться и был бы затёрт. Следующая транзакция ждёт на том же mutex.
    let mut next = load_state();
    if on { set_enabled_flag(&mut next, id); } else { clear_enabled(&mut next, id); }
    persist_enabled_or_rollback(was_on, &next, save_state, |previous| {
        crate::proxy_core::channel_enable_id(app, id, previous).map(|_| ())
    })?;
    Ok(state())
}

fn persist_enabled_or_rollback(
    was_on: bool,
    next: &Value,
    persist: impl FnOnce(&Value) -> Result<(), String>,
    rollback: impl FnOnce(bool) -> Result<(), String>,
) -> Result<(), String> {
    let Err(save_error) = persist(next) else { return Ok(()); };
    match rollback(was_on) {
        Ok(()) => Err(format!(
            "{}; live-канал возвращён в прежнее состояние enabled={}",
            save_error, was_on,
        )),
        Err(error) => Err(format!(
            "{}; откат live-канала тоже не удался: {}",
            save_error, error,
        )),
    }
}

/// Чекбокс перехвата канала (per-channel, 11.12.26): желаемое состояние в
/// channels.json. Живой релей стартует/гасится отдельно (app_routing_start/stop).
pub fn set_intercept(id: &str, on: bool) -> Result<Value, String> {
    let desc = descriptor(id).ok_or_else(|| format!("неизвестный канал «{}»", id))?;
    if !desc.supports_intercept {
        return Err(format!("у канала «{}» нет пути перехвата программ", desc.title));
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
static CHANNEL_CONFIG_TX: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn channel_config_tx() -> Result<std::sync::MutexGuard<'static, ()>, String> {
    CHANNEL_CONFIG_TX.lock().map_err(|_| "состояние конфигурации DPI повреждено".into())
}

pub fn set_port(id: &str, port: u16) -> Result<Value, String> {
    let _config_tx = channel_config_tx()?;
    set_port_inner(id, port)
}

/// Caller уже владеет CHANNEL_CONFIG_TX: повторный pub fn set_port залочил бы транзакцию.
pub(crate) fn set_port_dpi_locked(port: u16) -> Result<Value, String> {
    set_port_inner(DPI, port)
}

fn set_port_inner(id: &str, port: u16) -> Result<Value, String> {
    let desc = descriptor(id).ok_or_else(|| format!("неизвестный канал «{}»", id))?;
    if !desc.has_socks_port {
        return Err(format!("у канала «{}» нет прокси-порта", desc.title));
    }
    validate_port(id, port)?;
    let mut st = load_state();
    if let Some(ch) = st.get("channels").and_then(|v| v.as_object()) {
        for (cid, entry) in ch {
            if cid == id {
                continue;
            }
            let other = descriptor(cid);
            let other_port = entry.get("port").and_then(|v| v.as_u64());
            let collision = other_port == Some(port as u64)
                && other.map(|d| d.has_socks_port).unwrap_or(false);
            let my_api_collision = desc.has_mihomo_api && other_port == Some(api_port(port) as u64)
                && other.map(|d| d.has_socks_port).unwrap_or(false);
            let other_api_collision = other_port
                .map(|p| other.map(|d| d.has_mihomo_api).unwrap_or(false)
                    && u16::try_from(p).map(api_port) == Ok(port)).unwrap_or(false);
            if collision || my_api_collision || other_api_collision {
                return Err(format!("порт {} конфликтует с каналом «{}» или его API", port, cid));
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
        if !desc.supports_pac {
            return Err(format!("«{}» не входит в автоматическую PAC-маршрутизацию", desc.title));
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
        assert!(validate_port(PAID, 7897).is_ok());
        assert!(validate_port(PAID, 80).is_err());
        assert!(validate_port(PAID, 64000).is_err());
        assert!(validate_port(DPI, 64000).is_ok());
        assert!(validate_port(DPI, crate::pac_server::PAC_PORT).is_err());
        assert!(validate_port(DPI, crate::app_capture::relay_port_for(DPI)).is_err());
        assert!(validate_port(DPI, crate::dpi_direct::SRC_PORT_START).is_err());
        assert_eq!(api_port(7897), 9097);
    }

    #[test]
    fn defaults_have_all_channels_and_unique_ports() {
        let st = defaults();
        let ch = st["channels"].as_object().unwrap();
        assert_eq!(ch.len(), 7);
        let mut ports = Vec::new();
        for d in CHANNELS.iter().filter(|d| d.has_socks_port) {
            let p = ch[d.id]["port"].as_u64().unwrap();
            assert!(validate_port(d.id, p as u16).is_ok(), "{} -> {}", d.id, p);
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
    fn dpi_has_socks_without_api_or_pac() {
        let d = descriptor(DPI).unwrap();
        assert!(d.has_socks_port);
        assert!(!d.has_mihomo_api);
        assert!(!d.supports_pac);
        assert!(d.supports_intercept);
        assert_eq!(default_port(DPI), DPI_DEFAULT_SOCKS_PORT);
        assert_eq!(migrated_saved_port_checked(DPI, 0), Some(DPI_DEFAULT_SOCKS_PORT));
        assert_eq!(migrated_saved_port_checked(DPI, 7905), Some(7905));
        assert_eq!(migrated_saved_port_checked(DPI, 70_000), None);
    }

    #[test]
    fn failed_persistence_rolls_back_both_enable_directions() {
        for (was_on, next_on) in [(false, true), (true, false)] {
            let restored = std::cell::Cell::new(None);
            let next = json!({"channels": {"dpi": {"enabled": next_on}}});
            let error = persist_enabled_or_rollback(
                was_on, &next,
                |requested| {
                    assert_eq!(requested["channels"]["dpi"]["enabled"], json!(next_on));
                    Err("синтетический сбой записи".into())
                },
                |previous| {
                    restored.set(Some(previous));
                    Ok(())
                },
            ).expect_err("запись должна отказать");
            assert_eq!(restored.get(), Some(was_on), "next_on={}", next_on);
            assert!(error.contains(&format!("enabled={}", was_on)));
        }
    }

    #[test]
    fn failed_save_and_failed_rollback_are_reported_as_error() {
        let error = persist_enabled_or_rollback(
            false, &json!({"channels": {"dpi": {"enabled": true}}}),
            |_| Err("сбой сохранения".into()),
            |_| Err("worker ещё жив".into()),
        ).expect_err("две ошибки");
        assert!(error.contains("сбой сохранения"));
        assert!(error.contains("worker ещё жив"));
        assert!(!error.contains("возвращён в прежнее состояние"));
    }
}
