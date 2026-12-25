//! Реестр каналов v2 — ЯЧЕЙКИ (мульти-инстанс, 21.12.26).
//!
//! Типов каналов восемь (`CHANNELS`), а множественные типы
//! (`paid`, `wg`, `pawg`, `combo`) могут иметь несколько именованных ячеек-профилей:
//! у каждой свой id, имя, порт/API, relay-слот, флаги enabled/intercept и
//! привязка к своему конфигу (платный профиль / WG-креды). Одиночные типы
//! (`dpi`, `warp`, `awg`, `psiphon`) живут одной ячейкой с id == kind.
//!
//! `channels.json` v2 в `AppData/Local/DPI_GUI/proxy/`:
//! `{ "version": 2, "instances": { "<id>": { kind, name, enabled, port,
//!    intercept, slot, config } }, "order": [...], "pac_instance": "" }`.
//! Файл v1 мигрируется тихо (бэкап `channels.v1.bak.json`), повторно —
//! идемпотентно. Живое состояние (процесс mihomo/winws) — в proxy_core.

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
pub const COMBO: &str = "combo";

/// Множественные типы: ячеек может быть сколько угодно (в пределах слотов).
pub const MULTI: [&str; 4] = [PAID, WG, PAWG, COMBO];

/// Слоты relay-портов перехвата: слот 0..MAX_SLOTS-1 → RELAY_PORT + slot.
/// Мигрированные каналы сохраняют канонические слоты 0..6 (прежние индексы
/// CHANNELS), новые ячейки (включая combo) получают первый свободный слот из 7..31.
pub const MAX_SLOTS: u16 = 32;
pub const LEGACY_CANONICAL_SLOTS: u16 = 7;

/// Область выхода канала: полноценный туннель для любого домена или
/// hostlist-обход, который нельзя считать универсальным транспортом.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressScope {
    /// Любой исходящий трафик уходит через канал (mihomo-туннель).
    UniversalTunnel,
    /// DPI-обход: SOCKS5 открывает direct TCP через пул портов, а winws
    /// вмешивается только по hostlist выбранного профиля.
    HostlistDesync,
}

impl EgressScope {
    pub fn as_str(self) -> &'static str {
        match self {
            EgressScope::UniversalTunnel => "tunnel",
            EgressScope::HostlistDesync => "hostlist_desync",
        }
    }
}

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
    /// Можно ли использовать канал как универсальный транспорт подписки.
    pub egress_scope: EgressScope,
}

/// Порядок типов/канонических ячеек в UI = порядок массива.
pub const CHANNELS: [Descriptor; 8] = [
    Descriptor { id: PAID, title: "Платный", kind: "paid", has_socks_port: true, has_mihomo_api: true, supports_pac: true, supports_intercept: true, needs: "profile", egress_scope: EgressScope::UniversalTunnel },
    Descriptor { id: DPI, title: "DPI-обход", kind: "dpi", has_socks_port: true, has_mihomo_api: false, supports_pac: false, supports_intercept: true, needs: "dpi_profile", egress_scope: EgressScope::HostlistDesync },
    Descriptor { id: WG, title: "WG через WARP MASQUE", kind: "wg", has_socks_port: true, has_mihomo_api: true, supports_pac: true, supports_intercept: true, needs: "wg_creds", egress_scope: EgressScope::UniversalTunnel },
    Descriptor { id: WARP, title: "WARP (Cloudflare)", kind: "warp", has_socks_port: true, has_mihomo_api: true, supports_pac: true, supports_intercept: true, needs: "warp_account", egress_scope: EgressScope::UniversalTunnel },
    Descriptor { id: AWG, title: "WARP AWG", kind: "awg", has_socks_port: true, has_mihomo_api: true, supports_pac: true, supports_intercept: true, needs: "awg_account", egress_scope: EgressScope::UniversalTunnel },
    Descriptor { id: PAWG, title: "AWG Proton WARP", kind: "pawg", has_socks_port: true, has_mihomo_api: true, supports_pac: true, supports_intercept: true, needs: "pawg", egress_scope: EgressScope::UniversalTunnel },
    Descriptor { id: PSIPHON, title: "Psiphon", kind: "psiphon", has_socks_port: true, has_mihomo_api: true, supports_pac: true, supports_intercept: true, needs: "psiphon", egress_scope: EgressScope::UniversalTunnel },
    Descriptor { id: COMBO, title: "Комбо", kind: "combo", has_socks_port: true, has_mihomo_api: false, supports_pac: false, supports_intercept: true, needs: "combo_members", egress_scope: EgressScope::UniversalTunnel },
];

/// Тип по id (только id типа, не ячейки).
pub fn descriptor(id: &str) -> Option<&'static Descriptor> {
    CHANNELS.iter().find(|d| d.id == id)
}

pub fn is_multi(kind: &str) -> bool {
    MULTI.contains(&kind)
}

pub fn title_of(kind: &str) -> &'static str {
    descriptor(kind).map(|d| d.title).unwrap_or("Канал")
}

fn escape_ptr(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

/// Тип ячейки по её id: сначала ищем ячейку в реестре, иначе канонический
/// id типа (нужен для вызовов с id типа, например `validate_port(PAID, ..)`).
pub fn instance_kind(id: &str) -> Option<String> {
    let st = load_state();
    if let Some(kind) = st
        .pointer(&format!("/instances/{}/kind", escape_ptr(id)))
        .and_then(|v| v.as_str())
    {
        return Some(kind.to_string());
    }
    if descriptor(id).is_some() {
        return Some(id.to_string());
    }
    None
}

/// Дескриптор по id ячейки (или типу).
pub fn descriptor_of(id: &str) -> Option<&'static Descriptor> {
    let kind = instance_kind(id)?;
    descriptor(&kind)
}

fn state_path() -> PathBuf {
    proxy_dir().join("channels.json")
}

fn backup_path() -> PathBuf {
    proxy_dir().join("channels.v1.bak.json")
}

/// Отдельный listener DPI: не mihomo и не прозрачный relay-порт 58000.
pub const DPI_DEFAULT_SOCKS_PORT: u16 = 7903;

/// Канонический слот прежнего CHANNELS-порядка: paid=0, dpi=1, wg=2, ... psiphon=6.
/// Combo (индекс 7 в CHANNELS) не имеет канонического слота — он получает
/// первый свободный слот из 7..MAX_SLOTS-1, не конфликтуя с paid-2 и т.п.
pub fn canonical_slot(kind: &str) -> Option<u16> {
    CHANNELS
        .iter()
        .take(LEGACY_CANONICAL_SLOTS as usize)
        .position(|d| d.id == kind)
        .map(|i| i as u16)
}

/// Порты mihomo-каналов по типу (для миграции/дефолтов).
pub fn default_port(id: &str) -> u16 {
    if id == DPI {
        return DPI_DEFAULT_SOCKS_PORT;
    }
    if id == COMBO {
        return 7904;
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

fn migrated_saved_port_checked(kind: &str, port: u64) -> Option<u16> {
    // Прежний 0 у DPI был не пользовательским выбором, а заглушкой без listener.
    if kind == DPI && port == 0 {
        return Some(DPI_DEFAULT_SOCKS_PORT);
    }
    u16::try_from(port).ok()
}

fn validate_port_kind(desc: &Descriptor, port: u16) -> Result<(), String> {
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
    if SERVICE_PORTS.contains(&port) {
        return Err(format!("порт {} зарезервирован служебным стендом/бутстрапом", port));
    }
    let relay_first = crate::app_capture::relay_port_for_slot(0);
    let relay_last = crate::app_capture::relay_port_for_slot(MAX_SLOTS - 1);
    if (relay_first..=relay_last).contains(&port) {
        return Err(format!(
            "порт {} относится к прозрачным relay-listener ({}-{})",
            port, relay_first, relay_last
        ));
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

/// Проверяет сам listener и его потенциальный API против наших портовых пулов.
/// Реальная доступность bind проверяется только при запуске, без :0-fallback.
/// Коллизии с другими ячейками проверяются в `validate_port_against_state`.
pub fn validate_port(id: &str, port: u16) -> Result<(), String> {
    let desc = descriptor_of(id).ok_or_else(|| format!("неизвестный канал «{}»", id))?;
    validate_port_kind(desc, port)
}

fn validate_port_against_state(st: &Value, desc: &Descriptor, id: &str, port: u16) -> Result<(), String> {
    if let Some(map) = st.get("instances").and_then(|v| v.as_object()) {
        for (cid, inst) in map {
            if cid == id {
                continue;
            }
            let other_kind = inst.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let Some(other) = descriptor(other_kind) else { continue };
            let other_port = inst.get("port").and_then(|v| v.as_u64()).map(|p| p as u16).filter(|p| *p != 0);
            let collision = other_port == Some(port) && other.has_socks_port;
            let my_api_collision = desc.has_mihomo_api
                && other_port == Some(api_port(port))
                && other.has_socks_port;
            let other_api_collision = other_port
                .map(|p| other.has_mihomo_api && api_port(p) == port)
                .unwrap_or(false);
            if collision || my_api_collision || other_api_collision {
                return Err(format!("порт {} конфликтует с каналом «{}» или его API", port, cid));
            }
        }
    }
    Ok(())
}

// ===================== Состояние v2 и миграция =====================

fn base_instance(kind: &str, name: &str, slot: u16, port: u16, config: Value) -> Value {
    json!({
        "kind": kind,
        "name": name,
        "enabled": false,
        "port": port,
        "intercept": false,
        "slot": slot,
        "config": config,
    })
}

/// Свежий реестр: 4 одиночных ячейки; множественные появляются при настройке.
pub fn defaults() -> Value {
    let mut instances = serde_json::Map::new();
    let mut order = Vec::new();
    for d in CHANNELS.iter() {
        if is_multi(d.id) {
            continue;
        }
        let port = if d.has_socks_port { default_port(d.id) } else { 0 };
        instances.insert(
            d.id.to_string(),
            base_instance(d.id, d.title, canonical_slot(d.id).unwrap_or(0), port, json!({})),
        );
        order.push(json!(d.id));
    }
    json!({ "version": 2, "instances": instances, "order": order, "pac_instance": "" })
}

/// Чистая миграция v1 → v2 (готовая к тестам, без ФС).
/// `creds_id` — id первой записи WG-кредов (если `has_wg`).
pub fn migrate_v1_with(saved: &Value, has_wg: bool, has_awg: bool, creds_id: &str) -> Value {
    let mut st = defaults();
    let saved_ch = saved.get("channels").and_then(|v| v.as_object());
    let saved_entry = |id: &str| -> Option<&Value> { saved_ch?.get(id) };
    let apply_flags = |inst: &mut Value, id: &str, kind: &str| {
        if let Some(entry) = saved_entry(id) {
            if let Some(en) = entry.get("enabled").and_then(|v| v.as_bool()) {
                inst["enabled"] = json!(en);
            }
            if let Some(iv) = entry.get("intercept").and_then(|v| v.as_bool()) {
                inst["intercept"] = json!(iv);
            }
            if let Some(p) = entry.get("port").and_then(|v| v.as_u64()) {
                if let Some(p) = migrated_saved_port_checked(kind, p) {
                    inst["port"] = json!(p);
                }
            }
        }
    };

    // Одиночные уже в defaults — применяем сохранённые флаги/порты.
    for d in CHANNELS.iter() {
        if is_multi(d.id) {
            continue;
        }
        if let Some(inst) = st.get_mut("instances").and_then(|m| m.get_mut(d.id)) {
            apply_flags(inst, d.id, d.id);
        }
    }

    let mut instances = st["instances"].as_object().cloned().unwrap_or_default();

    // Платный: ячейка существует, только если профиль выбран.
    let paid_profile = saved.get("paid_profile").and_then(|v| v.as_str()).unwrap_or("").trim();
    if !paid_profile.is_empty() {
        let name = title_of(PAID);
        let mut inst = base_instance(PAID, name, 0, default_port(PAID), json!({ "paid_profile": paid_profile }));
        apply_flags(&mut inst, PAID, PAID);
        instances.insert(PAID.to_string(), inst);
    }
    // WG и PAWG: ячейка существует, если есть креды (у PAWG ещё и AWG-учётка).
    if has_wg && !creds_id.is_empty() {
        let mut inst = base_instance(WG, title_of(WG), canonical_slot(WG).unwrap_or(2), default_port(WG), json!({ "wg_creds": creds_id }));
        apply_flags(&mut inst, WG, WG);
        instances.insert(WG.to_string(), inst);
        if has_awg {
            let mut inst_p = base_instance(PAWG, title_of(PAWG), canonical_slot(PAWG).unwrap_or(5), default_port(PAWG), json!({ "wg_creds": creds_id }));
            apply_flags(&mut inst_p, PAWG, PAWG);
            instances.insert(PAWG.to_string(), inst_p);
        }
    }

    let mut order: Vec<String> = Vec::new();
    for id in ["paid", "dpi", "wg", "warp", "awg", "pawg", "psiphon"] {
        if instances.contains_key(id) && !order.iter().any(|o| o == id) {
            order.push(id.to_string());
        }
    }
    for id in instances.keys() {
        if !order.iter().any(|o| o == id) {
            order.push(id.clone());
        }
    }

    // PAC: старый pac_channel; DPI в PAC не поддерживается (историческая запись).
    let old_pac = saved.get("pac_channel").and_then(|v| v.as_str()).unwrap_or("");
    let pac = if old_pac.is_empty() || old_pac == DPI {
        ""
    } else if let Some(inst) = instances.get(old_pac) {
        let kind = inst.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        if descriptor(kind).map(|d| d.supports_pac).unwrap_or(false) {
            old_pac
        } else {
            ""
        }
    } else {
        ""
    };

    json!({
        "version": 2,
        "instances": instances,
        "order": order,
        "pac_instance": pac,
    })
}

fn migrate_v1(saved: &Value) -> Value {
    let creds_id = crate::reserve::creds_ids().into_iter().next().unwrap_or_else(|| WG.to_string());
    migrate_v1_with(
        saved,
        crate::reserve::has_wg_creds(),
        crate::awg::has_account(),
        &creds_id,
    )
}

/// v1 → v2 на диске с бэкапом `channels.v1.bak.json` (однократно, идемпотентно).
pub fn ensure_v2_on_disk() {
    let path = state_path();
    let Ok(text) = std::fs::read_to_string(&path) else { return };
    let Ok(saved) = serde_json::from_str::<Value>(&text) else { return };
    if saved.get("version").and_then(|v| v.as_u64()) == Some(2) {
        return;
    }
    if !backup_path().exists() {
        let _ = std::fs::write(backup_path(), &text);
    }
    let migrated = migrate_v1(&saved);
    let _ = save_state(&migrated);
}

fn is_v2(v: &Value) -> bool {
    v.get("version").and_then(|x| x.as_u64()) == Some(2)
        && v.get("instances").map(|x| x.is_object()).unwrap_or(false)
}

/// Загрузка с терпимостью: v1 мигрируется в памяти (на диск — ensure_v2_on_disk
/// при старте), битый JSON → дефолты + копия файла `channels.corrupt.bak.json`
/// (иначе следующая запись молча затрёт конфиг юзера без следов).
pub fn load_state() -> Value {
    let path = state_path();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return defaults();
    };
    let Ok(saved) = serde_json::from_str::<Value>(&text) else {
        let backup = path.with_extension("corrupt.bak.json");
        let _ = std::fs::write(&backup, &text);
        log::warn!(
            "[Канал] channels.json повреждён — работаем на дефолтах, копия сохранена в {}",
            backup.display()
        );
        return defaults();
    };
    if is_v2(&saved) {
        let mut st = saved;
        if !st.get("instances").map(|v| v.is_object()).unwrap_or(false) {
            st["instances"] = json!({});
        }
        if !st.get("order").map(|v| v.is_array()).unwrap_or(false) {
            st["order"] = json!([]);
        }
        if !st.get("pac_instance").map(|v| v.is_string()).unwrap_or(false) {
            st["pac_instance"] = json!("");
        }
        return st;
    }
    migrate_v1(&saved)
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

/// id ячеек в порядке реестра.
pub fn instance_ids(st: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let instances = st.get("instances").and_then(|v| v.as_object());
    if let Some(order) = st.get("order").and_then(|v| v.as_array()) {
        for x in order {
            if let Some(id) = x.as_str() {
                if instances.map(|m| m.contains_key(id)).unwrap_or(false)
                    && !out.iter().any(|o| o == id)
                {
                    out.push(id.to_string());
                }
            }
        }
    }
    if let Some(map) = instances {
        for k in map.keys() {
            if !out.iter().any(|o| o == k) {
                out.push(k.clone());
            }
        }
    }
    out
}

fn find_instance<'a>(st: &'a Value, id: &str) -> Option<&'a Value> {
    st.get("instances")?.get(id)
}

pub fn instance_kind_in(st: &Value, id: &str) -> Option<String> {
    st.pointer(&format!("/instances/{}/kind", escape_ptr(id)))
        .and_then(|v| v.as_str())
        .map(String::from)
}

pub fn instance_config_in(st: &Value, id: &str, key: &str) -> String {
    st.pointer(&format!("/instances/{}/config/{}", escape_ptr(id), escape_ptr(key)))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string()
}

pub fn instance_config(id: &str, key: &str) -> String {
    instance_config_in(&load_state(), id, key)
}

pub fn instance_name(id: &str) -> String {
    let st = load_state();
    let name = st
        .pointer(&format!("/instances/{}/name", escape_ptr(id)))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if name.is_empty() {
        title_of(&instance_kind_in(&st, id).unwrap_or_default()).to_string()
    } else {
        name.to_string()
    }
}

/// Слот relay-перехвата ячейки.
pub fn slot_of(id: &str, st: &Value) -> u16 {
    if let Some(s) = st
        .pointer(&format!("/instances/{}/slot", escape_ptr(id)))
        .and_then(|v| v.as_u64())
    {
        return (s as u16).min(MAX_SLOTS - 1);
    }
    if let Some(kind) = instance_kind_in(st, id) {
        if let Some(s) = canonical_slot(&kind) {
            return s;
        }
    }
    0
}

/// Relay-порт прозрачного перехвата ячейки (58000 + slot).
pub fn relay_port_of(id: &str) -> u16 {
    let st = load_state();
    crate::app_capture::relay_port_for_slot(slot_of(id, &st))
}

/// Порт ячейки по id (если есть в реестре).
pub fn port_of(id: &str) -> Option<u16> {
    let st = load_state();
    st.pointer(&format!("/instances/{}/port", escape_ptr(id)))
        .and_then(|v| v.as_u64())
        .map(|p| p as u16)
        .filter(|p| *p != 0)
}

/// Ячейки, привязанные к WG-кредам (для запрета удаления кредов).
pub fn instances_using_creds(creds_id: &str) -> Vec<String> {
    let st = load_state();
    let mut out = Vec::new();
    for id in instance_ids(&st) {
        if instance_config_in(&st, &id, "wg_creds") == creds_id {
            let name = st
                .pointer(&format!("/instances/{}/name", escape_ptr(&id)))
                .and_then(|v| v.as_str())
                .unwrap_or(&id);
            out.push(format!("«{}» ({})", name, id));
        }
    }
    out
}

// ===================== Готовность и привязки =====================

// ===================== Комбо: состав участников =====================

fn combo_member_kind_in(st: &Value, id: &str) -> Option<crate::combo_policy::MemberKind> {
    use crate::combo_policy::MemberKind;
    let kind = instance_kind_in(st, id)?;
    match kind.as_str() {
        COMBO => Some(MemberKind::Combo),
        DPI => Some(MemberKind::Dpi),
        _ => match descriptor(&kind)?.egress_scope {
            EgressScope::UniversalTunnel => Some(MemberKind::Universal),
            EgressScope::HostlistDesync => Some(MemberKind::Dpi),
        },
    }
}

/// Достать строковый список `config.members` (без валидации состава).
pub fn combo_members_from_config(config: &Value) -> Result<Vec<String>, String> {
    let arr = config
        .get("members")
        .ok_or_else(|| "комбо: в config нет списка members".to_string())?
        .as_array()
        .ok_or_else(|| "комбо: config.members должен быть массивом id каналов".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for v in arr {
        let s = v
            .as_str()
            .ok_or_else(|| "комбо: каждый элемент members должен быть строкой id".to_string())?;
        out.push(s.trim().to_string());
    }
    Ok(out)
}

/// Строгая проверка состава комбо по состоянию реестра (чистая, для тестов).
/// Участники — только существующие ячейки с UniversalTunnel; DPI и вложенный
/// combo запрещены, дубли/пустые/самоссылка отклоняются.
pub fn validate_combo_config_in(
    st: &Value,
    owner_id: Option<&str>,
    config: &Value,
) -> Result<Vec<String>, String> {
    let members = combo_members_from_config(config)?;
    if let Some(owner) = owner_id {
        if members.iter().any(|m| m == owner) {
            return Err("комбо: канал не может быть участником самого себя".into());
        }
    }
    crate::combo_policy::validate_combo_members(&members, |id| combo_member_kind_in(st, id))?;
    Ok(members)
}

fn normalize_combo_config_in(
    st: &Value,
    owner_id: Option<&str>,
    config: &Value,
) -> Result<Value, String> {
    let members = validate_combo_config_in(st, owner_id, config)?;
    Ok(json!({ "members": members }))
}

/// Валидные для combo участники из config: существуют, UniversalTunnel,
/// не combo, не сам канал, без дублей. Не требует, чтобы участник был готов
/// или запущен — combo сам выбирает из живых.
fn combo_valid_universal_members_in(st: &Value, owner_id: &str, config: &Value) -> Vec<String> {
    use crate::combo_policy::MemberKind;
    let Some(arr) = config.get("members").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for m in arr.iter().filter_map(|v| v.as_str().map(str::trim)) {
        if m.is_empty() || m == owner_id || out.iter().any(|x| x == m) {
            continue;
        }
        if combo_member_kind_in(st, m) == Some(MemberKind::Universal) {
            out.push(m.to_string());
        }
    }
    out
}

fn combo_readiness_in(st: &Value, owner_id: &str, config: &Value) -> Result<(), String> {
    if combo_valid_universal_members_in(st, owner_id, config).is_empty() {
        return Err(
            "комбо: в составе нет ни одного универсального участника — добавь существующий платный/WG/WARP/AWG/Psiphon-канал"
                .into(),
        );
    }
    Ok(())
}

/// Существует ли привязанный конфиг (без проверки глобальных пререквизитов).
pub fn binding_exists(id: &str, kind: &str, config: &Value) -> bool {
    match kind {
        PAID => crate::proxy_core::paid_channel_ready(id),
        WG | PAWG => {
            let c = config.get("wg_creds").and_then(|v| v.as_str()).unwrap_or("").trim();
            !c.is_empty() && crate::reserve::has_wg_creds_id(c)
        }
        COMBO => {
            let st = load_state();
            !combo_valid_universal_members_in(&st, id, config).is_empty()
        }
        _ => true,
    }
}

/// Единый предикат готовности типа к включению: используется гейтом `enable`
/// и фильтром левого списка (не могут разойтись).
pub fn readiness(id: &str, kind: &str, config: &Value) -> Result<(), String> {
    match kind {
        PAID => {
            if !crate::proxy_core::paid_channel_ready(id) {
                return Err("у платного канала нет подписки — замени подписку в карточке канала".into());
            }
            Ok(())
        }
        WG => {
            let creds = config.get("wg_creds").and_then(|v| v.as_str()).unwrap_or("").trim();
            if creds.is_empty() || !crate::reserve::has_wg_creds_id(creds) {
                return Err("WG-каналу нужны WG-креды — импортируй .conf для этой ячейки".into());
            }
            if !crate::warp::has_warp_account() {
                return Err("Нет WARP-учётки для PMASQUE — зарегистрируй WARP-канал (1 клик) на вкладке «Канал»".into());
            }
            Ok(())
        }
        PAWG => {
            let creds = config.get("wg_creds").and_then(|v| v.as_str()).unwrap_or("").trim();
            if creds.is_empty() || !crate::reserve::has_wg_creds_id(creds) {
                return Err("Proton-over-AWG требует WG-креды Proton для этой ячейки".into());
            }
            if !crate::awg::has_account() {
                return Err("Proton-over-AWG требует AWG-учётку — нажми «Зарегистрировать» в карточке AWG".into());
            }
            Ok(())
        }
        WARP => {
            if !crate::warp::has_warp_account() {
                return Err("Нет WARP-учётки — зарегистрируйся (1 клик) или импортируй wgcf .conf на вкладке «Канал»".into());
            }
            Ok(())
        }
        AWG => {
            if !crate::awg::has_account() {
                return Err("Нет AWG-учётки — нажми «Зарегистрировать» в карточке канала".into());
            }
            Ok(())
        }
        PSIPHON => {
            if !crate::warp::has_warp_account() {
                return Err("Psiphon-канал ходит через WARP masque — сначала зарегистрируй WARP-канал (1 клик)".into());
            }
            Ok(())
        }
        DPI => crate::dpi_channel::selected_profile().map(|_| ()),
        COMBO => {
            let st = load_state();
            combo_readiness_in(&st, id, config)
        }
        _ => Err(format!("неизвестный канал «{}»", kind)),
    }
}

/// Нормализация/проверка привязки ячейки (config-объект).
pub fn normalize_config(kind: &str, config: &Value) -> Result<Value, String> {
    match kind {
        PAID => Err(
            "платный канал создаётся вместе с подпиской — используй мастер канала".into()
        ),
        WG | PAWG => {
            let creds = config.get("wg_creds").and_then(|v| v.as_str()).unwrap_or("").trim();
            if creds.is_empty() {
                return Err("не выбраны WG-креды для ячейки".into());
            }
            if !crate::reserve::has_wg_creds_id(creds) {
                return Err(format!("WG-креды «{}» не найдены в реестре", creds));
            }
            Ok(json!({ "wg_creds": creds }))
        }
        COMBO => {
            let st = load_state();
            normalize_combo_config_in(&st, None, config)
        }
        _ => Err(format!(
            "тип «{}» не принимает профиль-привязку — он одиночный",
            title_of(kind)
        )),
    }
}

// ===================== CRUD ячеек =====================

fn validate_name(st: &Value, name: &str, except_id: Option<&str>) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("имя канала не может быть пустым".into());
    }
    if name.chars().count() > 48 {
        return Err("имя канала слишком длинное (максимум 48 символов)".into());
    }
    let lower = name.to_lowercase();
    for id in instance_ids(st) {
        if Some(id.as_str()) == except_id {
            continue;
        }
        let other = st
            .pointer(&format!("/instances/{}/name", escape_ptr(&id)))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if other.to_lowercase() == lower {
            return Err(format!("канал с именем «{}» уже есть", name));
        }
    }
    Ok(name.to_string())
}

fn allocate_instance_id(st: &Value, kind: &str) -> Result<String, String> {
    let map = st.get("instances").and_then(|v| v.as_object());
    let used = |id: &str| map.map(|m| m.contains_key(id)).unwrap_or(false);
    if !used(kind) {
        return Ok(kind.to_string());
    }
    for n in 2..1000 {
        let id = format!("{}-{}", kind, n);
        if !used(&id) {
            return Ok(id);
        }
    }
    Err(format!(
        "достигнут лимит ячеек «{}» (999) — удали ненужную ячейку",
        title_of(kind)
    ))
}

fn allocate_slot(st: &Value, kind: &str, id: &str) -> Result<u16, String> {
    let used: Vec<u16> = instance_ids(st).iter().map(|cid| slot_of(cid, st)).collect();
    if id == kind {
        if let Some(s) = canonical_slot(kind) {
            if !used.contains(&s) {
                return Ok(s);
            }
        }
    }
    // Слоты 0..6 закреплены за каноническими ячейками типов (миграция v1);
    // новые именованные ячейки занимают свободные слоты 7..MAX_SLOTS-1.
    for s in LEGACY_CANONICAL_SLOTS..MAX_SLOTS {
        if !used.contains(&s) {
            return Ok(s);
        }
    }
    Err("достигнут лимит ячеек каналов (32 relay-слота) — удали ненужную ячейку".into())
}

/// Порты служебных стендов, которые не должны достаться ячейке канала:
/// 7910/9110/7911 — bootstrap mini-mihomo AWG/psiphon (psiphon.rs),
/// 10819 — aether-bootstrap SOCKS, 7920/9120 — тест-стенд каналов.
const SERVICE_PORTS: [u16; 6] = [7910, 9110, 7911, 10819, 7920, 9120];

fn allocate_port(st: &Value, kind: &str) -> Result<u16, String> {
    let desc = descriptor(kind).ok_or_else(|| format!("неизвестный тип канала «{}»", kind))?;
    let used: Vec<u16> = instance_ids(st)
        .iter()
        .filter_map(|id| {
            st.pointer(&format!("/instances/{}/port", escape_ptr(id)))
                .and_then(|v| v.as_u64())
                .map(|p| p as u16)
        })
        .filter(|p| *p != 0)
        .collect();
    for port in 7897u16..65000u16 {
        if used.contains(&port) || SERVICE_PORTS.contains(&port) {
            continue;
        }
        if desc.has_mihomo_api
            && (used.contains(&api_port(port))
                || SERVICE_PORTS.contains(&api_port(port))
                || port.checked_sub(1200).map(|p| used.contains(&p)).unwrap_or(false))
        {
            continue;
        }
        if validate_port_kind(desc, port).is_ok() {
            return Ok(port);
        }
    }
    Err("нет свободного порта для нового канала".into())
}

/// Создать ячейку множественного типа (имя + привязанный конфиг). Возвращает id.
pub fn add_instance(kind: &str, name: &str, config: Value) -> Result<String, String> {
    let _tx = channel_config_tx()?;
    add_instance_inner(kind, name, config)
}

/// Тело без транзакционного лока: вызывать только под `channel_config_tx()`
/// (или из другой `*_inner`-функции, уже владеющей локом).
fn add_instance_inner(kind: &str, name: &str, config: Value) -> Result<String, String> {
    let desc = descriptor(kind).ok_or_else(|| format!("неизвестный тип канала «{}»", kind))?;
    if !is_multi(kind) {
        return Err(format!(
            "канал «{}» одиночный — второй экземпляр создать нельзя",
            desc.title
        ));
    }
    let config = normalize_config(kind, &config)?;
    let mut st = load_state();
    let name = validate_name(&st, name, None)?;
    let id = allocate_instance_id(&st, kind)?;
    let slot = allocate_slot(&st, kind, &id)?;
    let port = allocate_port(&st, kind)?;
    let inst = json!({
        "kind": kind,
        "name": name,
        "enabled": false,
        "port": port,
        "intercept": false,
        "slot": slot,
        "config": config,
    });
    let Some(map) = st.get_mut("instances").and_then(|v| v.as_object_mut()) else {
        return Err("channels.json повреждён".into());
    };
    map.insert(id.clone(), inst);
    if let Some(order) = st.get_mut("order").and_then(|v| v.as_array_mut()) {
        order.push(json!(id));
    } else {
        st["order"] = json!([id]);
    }
    save_state(&st)?;
    Ok(id)
}

/// Создать платный канал атомарно с его подпиской: `setup(id)` пишет
/// per-channel YAML/метаданные. При ошибке setup канал откатывается, файлов
/// и половины ячейки не остаётся.
pub fn create_paid_channel<F>(name: &str, setup: F) -> Result<String, String>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    let _tx = channel_config_tx()?;
    let mut st = load_state();
    let name = validate_name(&st, name, None)?;
    let id = allocate_instance_id(&st, PAID)?;
    let slot = allocate_slot(&st, PAID, &id)?;
    let port = allocate_port(&st, PAID)?;
    let inst = base_instance(PAID, &name, slot, port, json!({}));
    let Some(map) = st.get_mut("instances").and_then(|v| v.as_object_mut()) else {
        return Err("channels.json повреждён".into());
    };
    map.insert(id.clone(), inst);
    if let Some(order) = st.get_mut("order").and_then(|v| v.as_array_mut()) {
        order.push(json!(&id));
    } else {
        st["order"] = json!([&id]);
    }
    save_state(&st)?;
    if let Err(e) = setup(&id) {
        let _ = crate::proxy_core::remove_paid_channel_storage(&id);
        let mut rollback = load_state();
        if let Some(map) = rollback.get_mut("instances").and_then(|v| v.as_object_mut()) {
            map.remove(&id);
        }
        if let Some(order) = rollback.get_mut("order").and_then(|v| v.as_array_mut()) {
            order.retain(|x| x.as_str() != Some(id.as_str()));
        }
        let _ = save_state(&rollback);
        return Err(e);
    }
    Ok(id)
}

/// Заменить config существующей ячейки (миграция старого paid_profile).
pub fn replace_instance_config(id: &str, config: Value) -> Result<(), String> {
    let _tx = channel_config_tx()?;
    let mut st = load_state();
    let kind = instance_kind_in(&st, id).ok_or_else(|| format!("канал «{}» не найден", id))?;
    let config = if kind == COMBO {
        normalize_combo_config_in(&st, Some(id), &config)?
    } else {
        config
    };
    let Some(inst) = st.get_mut("instances").and_then(|v| v.get_mut(id)) else {
        return Err(format!("канал «{}» не найден", id));
    };
    inst["config"] = config;
    save_state(&st)
}

/// Обновить состав живого комбо: валидирует, пишет config.members в
/// channels.json и (в Шаге 5) пушит состав в живой ComboServer без перезапуска
/// listener и разрыва существующих сессий.
pub fn set_combo_members(id: &str, members: &[String]) -> Result<Value, String> {
    let _tx = channel_config_tx()?;
    let mut st = load_state();
    let Some(kind) = instance_kind_in(&st, id) else {
        return Err(format!("канал «{}» не найден", id));
    };
    if kind != COMBO {
        return Err(format!(
            "канал «{}» не комбо — состав участников применим только к combo",
            title_of(&kind)
        ));
    }
    let config = normalize_combo_config_in(&st, Some(id), &json!({ "members": members }))?;
    let next_members: Vec<String> = config["members"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let Some(inst) = st.get_mut("instances").and_then(|v| v.get_mut(id)) else {
        return Err(format!("канал «{}» не найден", id));
    };
    inst["config"] = config;
    save_state(&st)?;
    // Hot-update живого listener'а: без рестарта и разрыва существующих сессий;
    // карантин снятых участников сбрасывается в ComboPolicy::set_members.
    crate::proxy_core::combo_update_members(id, &next_members)?;
    Ok(state())
}

pub fn rename_instance(id: &str, name: &str) -> Result<(), String> {
    let _tx = channel_config_tx()?;
    rename_instance_inner(id, name)
}

/// Переименование ВКЛЮЧЁННОЙ ячейки разрешено намеренно: идентичность канала —
/// неизменяемый `id` (порты/конфиг/правила привязаны к нему), а `name` — только
/// подпись в UI. Поэтому гейта `enabled` здесь нет.
fn rename_instance_inner(id: &str, name: &str) -> Result<(), String> {
    let mut st = load_state();
    let Some(kind) = instance_kind_in(&st, id) else {
        return Err(format!("канал «{}» не найден", id));
    };
    if !is_multi(&kind) {
        return Err(format!(
            "канал «{}» одиночный — переименование недоступно",
            title_of(&kind)
        ));
    }
    let name = validate_name(&st, name, Some(id))?;
    let Some(inst) = st.get_mut("instances").and_then(|v| v.get_mut(id)) else {
        return Err(format!("канал «{}» не найден", id));
    };
    inst["name"] = json!(name);
    save_state(&st)
}

/// Сменить привязку конфига ячейки (платный профиль / WG-креды).
pub fn bind_config(id: &str, key: &str, value: &str) -> Result<(), String> {
    let _tx = channel_config_tx()?;
    bind_config_inner(id, key, value)
}

fn bind_config_inner(id: &str, key: &str, value: &str) -> Result<(), String> {
    let mut st = load_state();
    let Some(kind) = instance_kind_in(&st, id) else {
        return Err(format!("канал «{}» не найден", id));
    };
    let expected = match kind.as_str() {
        WG | PAWG => "wg_creds",
        _ => {
            return Err(format!(
                "канал «{}» одиночный — привязка конфига недоступна",
                title_of(&kind)
            ))
        }
    };
    if key != expected {
        return Err(format!(
            "для канала «{}» нужен ключ привязки «{}»",
            title_of(&kind),
            expected
        ));
    }
    let config = normalize_config(&kind, &json!({ key: value }))?;
    let Some(inst) = st.get_mut("instances").and_then(|v| v.get_mut(id)) else {
        return Err(format!("канал «{}» не найден", id));
    };
    inst["config"] = config;
    save_state(&st)?;
    // Сменилась привязка конфига — поведение канала другое, история
    // стабильности к нему больше не относится (правка 7 спеца).
    crate::stability::reset_on_config_change(id);
    crate::node_stability::reset(id);
    Ok(())
}

/// Гейты удаления ячейки: выключена, не выбрана для PAC, не упомянута в правилах.
fn instance_delete_guard(st: &Value, id: &str, referenced: bool) -> Result<(), String> {
    let enabled = st
        .pointer(&format!("/instances/{}/enabled", escape_ptr(id)))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if enabled {
        return Err("сначала выключи канал, потом удаляй ячейку".into());
    }
    if pac_instance(st) == id {
        return Err("канал выбран для браузеров (PAC) — сначала смени выбор в PAC".into());
    }
    if let Some(map) = st.get("instances").and_then(|v| v.as_object()) {
        for (cid, inst) in map {
            if inst.get("kind").and_then(|v| v.as_str()) != Some(COMBO) {
                continue;
            }
            let in_combo = inst
                .get("config")
                .and_then(|c| c.get("members"))
                .and_then(|v| v.as_array())
                .map(|a| a.iter().any(|m| m.as_str().map(str::trim) == Some(id)))
                .unwrap_or(false);
            if in_combo {
                let name = inst
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(cid.as_str());
                return Err(format!(
                    "канал используется в комбо «{}» — сначала убери его из состава комбо",
                    name
                ));
            }
        }
    }
    if referenced {
        return Err("канал используется в правилах перехвата программ — сначала переназначь или удали правила".into());
    }
    Ok(())
}

/// Предварительная проверка гейтов удаления (22-ответ): команда удаления
/// обязана сначала проверить гейты, и только потом гасить перехват ячейки —
/// иначе отказ «сначала выключи канал» оставляет ячейку с уже снятым
/// intercept. `remove_instance` повторяет гейты под транзакцией (TOCTOU).
pub fn can_delete(id: &str) -> Result<(), String> {
    let st = load_state();
    let Some(kind) = instance_kind_in(&st, id) else {
        return Err(format!("канал «{}» не найден", id));
    };
    if !is_multi(&kind) {
        return Err(format!(
            "канал «{}» одиночный — удалить его нельзя",
            title_of(&kind)
        ));
    }
    instance_delete_guard(&st, id, crate::app_routing::channel_referenced(id))
}

/// Удалить ячейку множественного типа (выключенную и не упомянутую в правилах/PAC).
pub fn remove_instance(id: &str) -> Result<(), String> {
    let _tx = channel_config_tx()?;
    remove_instance_inner(id)
}

fn remove_instance_inner(id: &str) -> Result<(), String> {
    let mut st = load_state();
    let Some(kind) = instance_kind_in(&st, id) else {
        return Err(format!("канал «{}» не найден", id));
    };
    if !is_multi(&kind) {
        return Err(format!(
            "канал «{}» одиночный — удалить его нельзя",
            title_of(&kind)
        ));
    }
    instance_delete_guard(&st, id, crate::app_routing::channel_referenced(id))?;
    if let Some(map) = st.get_mut("instances").and_then(|v| v.as_object_mut()) {
        map.remove(id);
    }
    if let Some(order) = st.get_mut("order").and_then(|v| v.as_array_mut()) {
        order.retain(|x| x.as_str() != Some(id));
    }
    save_state(&st)?;
    if kind == PAID {
        crate::proxy_core::remove_paid_channel_storage(id)?;
    }
    // Ячейки больше нет: пробер стоп, запись истории удалена (правка 7).
    crate::stability::forget(id);
    crate::node_stability::forget(id);
    Ok(())
}

// ===================== Флаги, порты, PAC, режимы =====================

pub fn enabled(id: &str) -> bool {
    load_state()
        .pointer(&format!("/instances/{}/enabled", escape_ptr(id)))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

pub fn intercept_enabled(id: &str) -> bool {
    load_state()
        .pointer(&format!("/instances/{}/intercept", escape_ptr(id)))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

pub fn pac_instance(st: &Value) -> String {
    st.get("pac_instance")
        .or_else(|| st.get("pac_channel"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string()
}

/// Состояние для фронта: карточки-ячейки + совместимые поля.
/// Возвращает все ячейки (с флагами `ready`/`configured`): левый список UI
/// показывает только готовые (или включённые/живые), мастер добавляет новые.
pub fn state() -> Value {
    // Reconcile незавершённого DPI stop — на командной границе и ДО всех
    // локов конфига (12-ответ): внутри status_json это был бы self-deadlock.
    crate::dpi_channel::reconcile_stop_failed();
    let st = load_state();
    let live = crate::proxy_core::status();
    let mode = live.get("mode").and_then(|v| v.as_str()).unwrap_or("off");
    let live_id = id_of_mode(mode, "");
    let pac = pac_instance(&st);

    let running_ids: std::collections::HashSet<String> = live
        .get("instances")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter(|i| i.get("running").and_then(|r| r.as_bool()).unwrap_or(false))
                .filter_map(|i| i.get("id").and_then(|v| v.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();

    let mut cards = Vec::new();
    for id in instance_ids(&st) {
        let Some(inst) = find_instance(&st, &id) else { continue };
        let kind = inst.get("kind").and_then(|v| v.as_str()).unwrap_or("");
        let Some(desc) = descriptor(kind) else { continue };
        let config = inst.get("config").cloned().unwrap_or_else(|| json!({}));
        let ready_res = readiness(&id, kind, &config);
        let configured = if is_multi(kind) { binding_exists(&id, kind, &config) } else { true };
        let port = inst.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
        let name = inst.get("name").and_then(|v| v.as_str()).unwrap_or(desc.title);
        let running = if kind == DPI {
            live.get("dpi_running").and_then(|v| v.as_bool()).unwrap_or(false)
        } else {
            running_ids.contains(&id)
        };
        let mut card = json!({
            "id": id,
            "kind": kind,
            "name": name,
            "title": name,
            "type_title": desc.title,
            "needs": desc.needs,
            "has_socks_port": desc.has_socks_port,
            "has_mihomo_api": desc.has_mihomo_api,
            "supports_pac": desc.supports_pac,
            "supports_intercept": desc.supports_intercept,
            "egress_scope": desc.egress_scope.as_str(),
            "port": if desc.has_socks_port { port } else { 0 },
            "api_port": if desc.has_mihomo_api { api_port(port) } else { 0 },
            "enabled": inst.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
            "running": running,
            "intercept": inst.get("intercept").and_then(|v| v.as_bool()).unwrap_or(false),
            "config": config,
            "slot": inst.get("slot").and_then(|v| v.as_u64()).unwrap_or(0),
            "multi": is_multi(kind),
            "configured": configured,
            "ready": ready_res.is_ok(),
            "ready_error": ready_res.err().unwrap_or_default(),
            "dpi": if kind == DPI { live.get("dpi").cloned().unwrap_or(Value::Null) } else { Value::Null },
        });
        if kind == WG {
            card["reserve"] = crate::reserve::guard_status_for(&id);
        }
        if kind == COMBO {
            card["combo"] = crate::proxy_core::combo_status(&id);
        }
        // Стабильность (Этап 4): снимок из in-memory кэша, без диска на poll.
        card["stability"] = crate::stability::snapshot(&id);
        // Стабильность нод (Этап 5): только paid — history из mihomo /proxies.
        if kind == PAID {
            card["node_stability"] = crate::node_stability::snapshot(&id);
            card["subscription"] = crate::proxy_core::paid_channel_public_info(&id);
        }
        cards.push(card);
    }

    json!({
        // `instances` — канон v2; `channels` — совместимый дубль для старого UI.
        "instances": cards,
        "channels": cards,
        "pac_instance": pac,
        "pac_channel": pac,
        "mode": mode,
        "live_id": live_id,
    })
}

/// Включить/выключить ЯЧЕЙКУ. Гейты — ДО остановки живого канала (AGENTS §8).
/// P4 (02-ответ, вариант А): PAWG-ячейки делят одну AWG-учётку Cloudflare
/// (endpoint + `ip: 172.16.0.2`), два одновременных туннеля перебивают
/// handshake друг другу. Возвращаем имя другой живой/включённой pawg-ячейки.
/// Per-cell AWG-аккаунт (вариант Б) — отдельная долгосрочная задача.
fn pawg_conflict(before: &Value, id: &str) -> Option<String> {
    let instances = before.get("instances").and_then(|v| v.as_object())?;
    let live = crate::proxy_core::live_instance_ids();
    for (other_id, inst) in instances {
        if other_id == id {
            continue;
        }
        if inst.get("kind").and_then(|v| v.as_str()) != Some(PAWG) {
            continue;
        }
        let enabled = inst.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
        if enabled || live.iter().any(|x| x == other_id) {
            return Some(
                inst.get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(other_id)
                    .to_string(),
            );
        }
    }
    None
}

/// Глотать ошибку старта канала можно ТОЛЬКО при живом DPI-транспорте
/// (`owns_transport`: Running && живой server/winws). При Error/StopFailed и
/// dead Running (стенд-без-канала) — пробрасываем Err, enabled не пишется.
/// Спец 22.12.26 Этап 6 (чистый предикат ветки swallow в `enable`).
fn swallow_dpi_enable_error(on: bool, is_dpi: bool, owns_transport: bool) -> bool {
    on && is_dpi && owns_transport
}

pub fn enable(app: &tauri::AppHandle, id: &str, on: bool) -> Result<Value, String> {
    let desc = descriptor_of(id).ok_or_else(|| format!("неизвестный канал «{}»", id))?;
    // Reconcile ДО config lock (12-ответ).
    crate::dpi_channel::reconcile_stop_failed();
    let _config_tx = channel_config_tx()?;
    let before = load_state();
    let Some(inst) = find_instance(&before, id) else {
        return Err(format!("канал «{}» не найден в списке — добавь его заново", id));
    };
    let was_on = inst.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    if on {
        let config = inst.get("config").cloned().unwrap_or_else(|| json!({}));
        readiness(id, desc.id, &config)?;
        // P4 (02-ответ, вариант А): две PAWG-ячейки на одной AWG-учётке
        // Cloudflare перебивают handshake друг другу — вторую не включаем.
        if desc.id == PAWG {
            if let Some(other) = pawg_conflict(&before, id) {
                return Err(format!(
                    "PAWG-ячейки пока делят одну AWG-учётку Cloudflare; выключи «{}» или дождись per-cell регистрации",
                    other
                ));
            }
        }
    }

    if !on && desc.id == DPI {
        // Одна кнопка «Выключить» (14.12.26): дожимаем идемпотентный stop.
        crate::dpi_channel::stop_bounded()?;
        crate::proxy_core::channel_enable_id(app, id, on)?;
    } else {
        match crate::proxy_core::channel_enable_id(app, id, on) {
            Ok(_) => {}
            // P2 (02-ответ спеца): adopted scoped winws + сбой in-process
            // перехвата возвращает Err при ЖИВОМ транспорте (phase=Running).
            // Писать enabled=false поверх работающего обхода нельзя — статус
            // честно остаётся включённым, а причина уходит в лог.
            Err(e) if swallow_dpi_enable_error(on, desc.id == DPI, crate::dpi_channel::owns_transport()) => {
                log::warn!("[DPI] включение вернуло ошибку, но транспорт жив: {}", e);
                let _ = tauri::Emitter::emit(
                    app,
                    "log",
                    format!("[DPI] канал работает, но не всё поднялось: {}", e),
                );
            }
            Err(e) => return Err(e),
        }
    }
    let mut next = load_state();
    if let Some(entry) = next.get_mut("instances").and_then(|v| v.get_mut(id)) {
        entry["enabled"] = json!(on);
    }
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

/// Чекбокс перехвата ячейки (желаемое состояние в channels.json).
pub fn set_intercept(id: &str, on: bool) -> Result<Value, String> {
    {
        let _tx = channel_config_tx()?;
        let desc = descriptor_of(id).ok_or_else(|| format!("неизвестный канал «{}»", id))?;
        if !desc.supports_intercept {
            return Err(format!("у канала «{}» нет пути перехвата программ", desc.title));
        }
        let mut st = load_state();
        if find_instance(&st, id).is_none() {
            return Err(format!("канал «{}» не найден", id));
        }
        st["instances"][id]["intercept"] = json!(on);
        save_state(&st)?;
    }
    Ok(state())
}

/// одинаковым портом в мульти-инстансе невозможны, тихо «поправить» нельзя.
static CHANNEL_CONFIG_TX: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn channel_config_tx() -> Result<std::sync::MutexGuard<'static, ()>, String> {
    CHANNEL_CONFIG_TX
        .lock()
        .map_err(|_| "состояние конфигурации DPI повреждено".into())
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
    let desc = descriptor_of(id).ok_or_else(|| format!("неизвестный канал «{}»", id))?;
    if !desc.has_socks_port {
        return Err(format!("у канала «{}» нет прокси-порта", desc.title));
    }
    validate_port_kind(desc, port)?;
    let mut st = load_state();
    if find_instance(&st, id).is_none() {
        return Err(format!("канал «{}» не найден", id));
    }
    validate_port_against_state(&st, desc, id, port)?;
    st["instances"][id]["port"] = json!(port);
    save_state(&st)?;
    Ok(state())
}

/// Канал «для браузеров» (PAC): пустая строка = выключить подхват.
pub fn set_pac(id: &str) -> Result<Value, String> {
    let id = id.trim();
    {
        let _tx = channel_config_tx()?;
        if !id.is_empty() {
            let desc = descriptor_of(id).ok_or_else(|| format!("неизвестный канал «{}»", id))?;
            if !desc.supports_pac {
                return Err(format!(
                    "«{}» не входит в автоматическую PAC-маршрутизацию",
                    desc.title
                ));
            }
            let st = load_state();
            if find_instance(&st, id).is_none() {
                return Err(format!("канал «{}» не найден", id));
            }
        }
        let mut st = load_state();
        st["pac_instance"] = json!(id);
        save_state(&st)?;
    }
    Ok(state())
}

/// Канал для миграции старых правил перехвата («в активный канал»).
pub fn legacy_default_channel() -> String {
    let live = id_of_live_mode();
    if !live.is_empty() {
        return live;
    }
    let st = load_state();
    if st.get("instances").and_then(|m| m.get(PAID)).is_some() {
        return PAID.to_string();
    }
    instance_ids(&st).into_iter().next().unwrap_or_default()
}

/// Порт, на котором должен работать канал (по mode-строке инстанса).
pub fn port_for_mode(mode: &str) -> u16 {
    let id = id_of_mode(mode, "");
    port_of(&id).unwrap_or_else(|| if id == DPI { DPI_DEFAULT_SOCKS_PORT } else { 7897 })
}

/// Режим инстанса → id ячейки. `mode`: `inst:<id>` (множественные),
/// `__<kind>__` (одиночные), легаси-yaml-имя платного профиля.
pub fn id_of_mode(mode: &str, _paid_profile: &str) -> String {
    if mode.is_empty() || mode == "off" {
        return String::new();
    }
    if let Some(rest) = mode.strip_prefix("inst:") {
        return rest.to_string();
    }
    if let Some(rest) = mode.strip_prefix("__").and_then(|m| m.strip_suffix("__")) {
        return if descriptor(rest).is_some() { rest.to_string() } else { String::new() };
    }
    String::new()
}

/// Живой id ячейки по mode — БЕЗ чтения channels.json на горячем пути для
/// канонических токенов (`inst:<id>`, `__<kind>__`); легаси-yaml — с чтением.
pub fn id_of_live_mode() -> String {
    let mode = crate::proxy_core::channel_mode();
    if mode.is_empty() || mode == "off" {
        return String::new();
    }
    if let Some(rest) = mode.strip_prefix("inst:") {
        return rest.to_string();
    }
    if let Some(rest) = mode.strip_prefix("__").and_then(|m| m.strip_suffix("__")) {
        return descriptor(rest).map(|d| d.id.to_string()).unwrap_or_default();
    }
    id_of_mode(&mode, "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_map_to_modes_and_back() {
        assert_eq!(id_of_mode("__dpi__", ""), DPI);
        assert_eq!(id_of_mode("__warp__", ""), WARP);
        assert_eq!(id_of_mode("inst:paid-2", ""), "paid-2");
        assert_eq!(id_of_mode("inst:wg-3", ""), "wg-3");
        assert_eq!(id_of_mode("off", ""), "");
        assert_eq!(id_of_mode("", ""), "");
        assert_eq!(id_of_mode("__nope__", ""), "");
    }

    #[test]
    fn port_validation_is_honest() {
        assert!(validate_port(PAID, 7897).is_ok());
        assert!(validate_port(PAID, 80).is_err());
        assert!(validate_port(PAID, 64000).is_err());
        assert!(validate_port(DPI, 64000).is_ok());
        assert!(validate_port(DPI, crate::pac_server::PAC_PORT).is_err());
        assert!(validate_port(PAID, 7896).is_err(), "PAC-порт занят");
        let relay = crate::app_capture::relay_port_for_slot(0);
        assert!(validate_port(PAID, relay).is_err(), "relay-диапазон зарезервирован");
        let relay_last = crate::app_capture::relay_port_for_slot(MAX_SLOTS - 1);
        assert!(validate_port(PAID, relay_last).is_err());
        assert!(validate_port(DPI, crate::dpi_direct::SRC_PORT_START).is_err());
        assert_eq!(api_port(7897), 9097);
    }

    #[test]
    fn egress_scope_is_universal_for_mihomo_and_hostlist_for_dpi() {
        for d in CHANNELS {
            if d.id == DPI {
                assert_eq!(d.egress_scope, EgressScope::HostlistDesync);
            } else {
                assert_eq!(d.egress_scope, EgressScope::UniversalTunnel, "канал {}", d.id);
            }
        }
    }

    #[test]
    fn multi_kinds_are_paid_wg_pawg() {
        assert!(is_multi(PAID));
        assert!(is_multi(WG));
        assert!(is_multi(PAWG));
        assert!(!is_multi(DPI));
        assert!(!is_multi(WARP));
        assert!(!is_multi(AWG));
        assert!(!is_multi(PSIPHON));
        assert!(is_multi(COMBO));
    }

    #[test]
    fn combo_descriptor_and_port_defaults() {
        let d = descriptor(COMBO).expect("combo descriptor");
        assert_eq!(d.title, "Комбо");
        assert_eq!(d.kind, "combo");
        assert!(d.has_socks_port);
        assert!(!d.has_mihomo_api);
        assert!(!d.supports_pac, "combo v1 не поддерживает PAC");
        assert!(d.supports_intercept);
        assert_eq!(d.needs, "combo_members");
        assert_eq!(d.egress_scope, EgressScope::UniversalTunnel);
        assert_eq!(default_port(COMBO), 7904);
        assert_eq!(canonical_slot(COMBO), None, "у combo нет канонического слота");
        assert_eq!(CHANNELS.len(), 8);
        assert!(MULTI.contains(&COMBO));
    }

    #[test]
    fn combo_slot_avoids_legacy_canonical_and_paid2() {
        let mut st = migrate_v1_with(&json!({"channels": {}}), false, false, "");
        assert_eq!(allocate_slot(&st, COMBO, "combo").unwrap(), 7);
        st["instances"]["paid-2"] =
            base_instance(PAID, "Платный 2", 7, 7925, json!({"paid_profile": "x.yaml"}));
        assert_eq!(slot_of("paid-2", &st), 7);
        assert_eq!(
            allocate_slot(&st, COMBO, "combo").unwrap(),
            8,
            "combo обязан обойти слот 7, занятый paid-2"
        );
    }

    #[test]
    fn service_ports_are_rejected_for_combo() {
        for p in SERVICE_PORTS {
            let err = validate_port(COMBO, p).unwrap_err();
            assert!(err.contains("служеб"), "порт {}: {}", p, err);
        }
        assert!(validate_port(COMBO, 7904).is_ok());
    }

    #[test]
    fn combo_config_validation_is_strict() {
        let mut st = migrate_v1_with(
            &json!({"channels": {}, "paid_profile": "p.yaml", "pac_channel": ""}),
            true,
            true,
            "wg",
        );
        st["instances"]["combo-2"] =
            base_instance(COMBO, "Комбо 2", 8, 7905, json!({"members": ["paid"]}));
        let ok = validate_combo_config_in(
            &st,
            Some("combo"),
            &json!({"members": ["paid", "wg", "warp"]}),
        )
        .unwrap();
        assert_eq!(ok, vec!["paid", "wg", "warp"]);

        assert!(validate_combo_config_in(&st, Some("combo"), &json!({})).is_err());
        assert!(validate_combo_config_in(&st, Some("combo"), &json!({"members": "paid"})).is_err());
        assert!(validate_combo_config_in(&st, Some("combo"), &json!({"members": []})).is_err());
        assert!(validate_combo_config_in(
            &st,
            Some("combo"),
            &json!({"members": ["paid", "paid"]})
        )
        .unwrap_err()
        .contains("дважды"));
        assert!(validate_combo_config_in(
            &st,
            Some("combo"),
            &json!({"members": ["nope"]})
        )
        .unwrap_err()
        .contains("неизвестный"));
        assert!(validate_combo_config_in(
            &st,
            Some("combo"),
            &json!({"members": ["dpi"]})
        )
        .unwrap_err()
        .contains("DPI"));
        assert!(validate_combo_config_in(
            &st,
            Some("combo"),
            &json!({"members": ["combo-2"]})
        )
        .unwrap_err()
        .contains("вложенный"));
        assert!(validate_combo_config_in(
            &st,
            Some("combo"),
            &json!({"members": ["combo"]})
        )
        .unwrap_err()
        .contains("самого себя"));
    }

    #[test]
    fn combo_readiness_needs_at_least_one_valid_member() {
        let st = migrate_v1_with(
            &json!({"channels": {}, "paid_profile": "p.yaml", "pac_channel": ""}),
            true,
            true,
            "wg",
        );
        // paid достаточно, даже если его подписка локально не готова;
        // неизвестный и DPI-участники просто не считаются валидными.
        assert!(combo_readiness_in(
            &st,
            "combo",
            &json!({"members": ["paid", "nope", "dpi"]})
        )
        .is_ok());
        assert!(combo_readiness_in(&st, "combo", &json!({"members": []})).is_err());
        assert!(combo_readiness_in(&st, "combo", &json!({"members": ["dpi", "nope"]})).is_err());
        assert!(
            combo_readiness_in(&st, "combo", &json!({"members": ["combo"]})).is_err(),
            "самоссылка не валидный участник"
        );
    }

    #[test]
    fn delete_guard_blocks_member_of_combo() {
        let st = json!({
            "instances": {
                "combo": {"kind": "combo", "name": "Моё комбо", "enabled": false,
                          "config": {"members": ["paid", "wg"]}},
                "paid": {"kind": "paid", "name": "Платный", "enabled": false, "config": {}},
                "dpi": {"kind": "dpi", "name": "DPI", "enabled": false, "config": {}}
            },
            "pac_instance": ""
        });
        let err = instance_delete_guard(&st, "paid", false).unwrap_err();
        assert!(err.contains("используется в комбо"), "{}", err);
        assert!(err.contains("Моё комбо"), "{}", err);
        assert!(instance_delete_guard(&st, "dpi", false).is_ok());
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
    fn v1_migration_builds_instances_and_keeps_flags() {
        let v1 = json!({
            "channels": {
                "paid": {"enabled": true, "port": 7897, "intercept": true},
                "dpi": {"enabled": false, "port": 7903},
                "wg": {"enabled": true, "port": 7901},
                "warp": {"enabled": false, "port": 7898},
                "awg": {"enabled": false, "port": 7899},
                "pawg": {"enabled": false, "port": 7900},
                "psiphon": {"enabled": false, "port": 7902}
            },
            "pac_channel": "paid",
            "paid_profile": "my.yaml"
        });
        let v2 = migrate_v1_with(&v1, true, true, "wg");
        assert_eq!(v2["version"], json!(2));
        let ids = instance_ids(&v2);
        assert_eq!(ids, vec!["paid", "dpi", "wg", "warp", "awg", "pawg", "psiphon"]);
        assert_eq!(v2["instances"]["paid"]["config"]["paid_profile"], json!("my.yaml"));
        assert_eq!(v2["instances"]["paid"]["enabled"], json!(true));
        assert_eq!(v2["instances"]["paid"]["intercept"], json!(true));
        assert_eq!(v2["instances"]["paid"]["slot"], json!(0));
        assert_eq!(v2["instances"]["paid"]["port"], json!(7897));
        assert_eq!(v2["instances"]["dpi"]["slot"], json!(1));
        assert_eq!(v2["instances"]["wg"]["slot"], json!(2));
        assert_eq!(v2["instances"]["wg"]["port"], json!(7901));
        assert_eq!(v2["instances"]["wg"]["enabled"], json!(true));
        assert_eq!(v2["instances"]["wg"]["config"]["wg_creds"], json!("wg"));
        assert_eq!(v2["instances"]["pawg"]["config"]["wg_creds"], json!("wg"));
        assert_eq!(v2["instances"]["pawg"]["slot"], json!(5));
        assert_eq!(v2["pac_instance"], json!("paid"));
    }

    #[test]
    fn v1_migration_without_configs_hides_multi_cells() {
        let v1 = json!({
            "channels": {"paid": {"enabled": false, "port": 7897}},
            "pac_channel": "paid",
            "paid_profile": ""
        });
        let v2 = migrate_v1_with(&v1, false, false, "");
        let ids = instance_ids(&v2);
        assert_eq!(ids, vec!["dpi", "warp", "awg", "psiphon"]);
        assert_eq!(v2["pac_instance"], json!(""), "PAC на несуществующую ячейку сбрасывается");
        assert!(v2["instances"].get("paid").is_none());
    }

    #[test]
    fn v1_migration_drops_dpi_from_pac_and_keeps_single_pac() {
        let v1 = json!({"channels": {}, "pac_channel": "dpi", "paid_profile": ""});
        assert_eq!(migrate_v1_with(&v1, false, false, "")["pac_instance"], json!(""));
        let v1 = json!({"channels": {}, "pac_channel": "warp", "paid_profile": ""});
        assert_eq!(migrate_v1_with(&v1, false, false, "")["pac_instance"], json!("warp"));
    }

    #[test]
    fn allocate_ids_slots_ports_are_unique() {
        let mut st = migrate_v1_with(
            &json!({"channels": {}, "paid_profile": "", "pac_channel": ""}),
            false,
            false,
            "",
        );
        assert_eq!(allocate_instance_id(&st, PAID).unwrap(), "paid");
        assert_eq!(allocate_slot(&st, PAID, "paid").unwrap(), 0);
        let p = allocate_port(&st, PAID).unwrap();
        assert_eq!(p, 7897);
        st["instances"]["paid"] = base_instance(PAID, "A", 0, p, json!({"paid_profile": "x.yaml"}));
        st["order"] = json!(["paid", "dpi", "warp", "awg", "psiphon"]);
        assert_eq!(allocate_instance_id(&st, PAID).unwrap(), "paid-2");
        assert_eq!(allocate_slot(&st, PAID, "paid-2").unwrap(), 7);
        let p2 = allocate_port(&st, PAID).unwrap();
        assert_ne!(p2, p);
        assert_ne!(p2, api_port(p));
        assert_ne!(p2, DPI_DEFAULT_SOCKS_PORT);
        assert_ne!(p2, crate::pac_server::PAC_PORT);
    }

    #[test]
    fn allocate_port_never_takes_service_ports() {
        let mut st = migrate_v1_with(
            &json!({"channels": {}, "paid_profile": "", "pac_channel": ""}),
            false,
            false,
            "",
        );
        // Занимаем все порты ниже служебных — аллокатор обязан перепрыгнуть
        // 7910/9110/7911/10819/7920/9120 и их api-пару (port+1200).
        let mut used = Vec::new();
        for port in 7897u16..7910 {
            used.push(port);
        }
        for port in 7912u16..10820 {
            if port != 9110 && port != 9120 {
                used.push(port);
            }
        }
        let ids: Vec<String> = (0..used.len())
            .map(|n| {
                let id = format!("paid-{}", n + 2);
                st["instances"][&id] = base_instance(
                    PAID,
                    &format!("K{}", n),
                    (7 + n) as u16,
                    used[n],
                    json!({"paid_profile": "x.yaml"}),
                );
                id
            })
            .collect();
        st["order"] = json!(ids);
        let p = allocate_port(&st, PAID).unwrap();
        assert!(!SERVICE_PORTS.contains(&p), "порт {} служебный", p);
        assert!(!SERVICE_PORTS.contains(&api_port(p)), "api-порт {} служебный", api_port(p));
    }

    #[test]
    fn name_validation_rejects_empty_and_duplicates() {
        let st = migrate_v1_with(&json!({"channels": {}, "paid_profile": "p.yaml"}), false, false, "");
        assert!(validate_name(&st, "   ", None).is_err());
        assert!(validate_name(&st, "Платный", None).is_err(), "дубль имени paid-ячейки");
        assert!(validate_name(&st, "платный", None).is_err(), "дубль без учёта регистра");
        assert!(validate_name(&st, "Новый канал", None).is_ok());
        assert!(validate_name(&st, "Платный", Some("paid")).is_ok(), "самого себя переименовать можно");
    }

    #[test]
    fn readiness_requires_binding_for_multi() {
        assert!(readiness("no_such_paid_channel", PAID, &json!({})).is_err());
        assert!(readiness("__wg__", WG, &json!({})).is_err());
        assert!(readiness("__pawg__", PAWG, &json!({})).is_err());
    }

    /// Гейт готовности честно называет TYPE и причину (сообщения идут в UI
    /// ready_error карточки — по ним юзер понимает, что привязать).
    #[test]
    fn readiness_errors_name_the_type_and_binding() {
        let e = readiness("no_such_paid_channel", PAID, &json!({})).unwrap_err();
        assert!(e.contains("подписки"), "{}", e);

        let e = readiness("__wg__", WG, &json!({})).unwrap_err();
        assert!(e.contains("WG"), "{}", e);
        let e = readiness("__wg__", WG, &json!({"wg_creds": "no_such_creds_xyz"})).unwrap_err();
        assert!(e.contains("WG-креды"), "{}", e);

        let e = readiness("__pawg__", PAWG, &json!({})).unwrap_err();
        assert!(e.contains("Proton-over-AWG"), "{}", e);
        let e = readiness("__pawg__", PAWG, &json!({"wg_creds": "no_such_creds_xyz"})).unwrap_err();
        assert!(e.contains("WG-креды"), "{}", e);
    }

    #[test]
    fn failed_persistence_rolls_back_both_enable_directions() {
        for (was_on, next_on) in [(false, true), (true, false)] {
            let restored = std::cell::Cell::new(None);
            let next = json!({"instances": {"dpi": {"enabled": next_on}}});
            let error = persist_enabled_or_rollback(
                was_on,
                &next,
                |requested| {
                    assert_eq!(requested["instances"]["dpi"]["enabled"], json!(next_on));
                    Err("синтетический сбой записи".into())
                },
                |previous| {
                    restored.set(Some(previous));
                    Ok(())
                },
            )
            .expect_err("запись должна отказать");
            assert_eq!(restored.get(), Some(was_on), "next_on={}", next_on);
            assert!(error.contains(&format!("enabled={}", was_on)));
        }
    }

    #[test]
    fn failed_save_and_failed_rollback_are_reported_as_error() {
        let error = persist_enabled_or_rollback(
            false,
            &json!({"instances": {"dpi": {"enabled": true}}}),
            |_| Err("сбой сохранения".into()),
            |_| Err("worker ещё жив".into()),
        )
        .expect_err("две ошибки");
        assert!(error.contains("сбой сохранения"));
        assert!(error.contains("worker ещё жив"));
        assert!(!error.contains("возвращён в прежнее состояние"));
    }

    #[test]
    fn pawg_conflict_blocks_second_enabled_cell() {
        let st = json!({"instances": {
            "pawg": {"kind": "pawg", "name": "AWG WARP", "enabled": true},
            "pawg-2": {"kind": "pawg", "name": "AWG WARP 2", "enabled": false},
            "paid-2": {"kind": "paid", "name": "Платный 2", "enabled": true}
        }});
        assert_eq!(pawg_conflict(&st, "pawg-2").as_deref(), Some("AWG WARP"));
        // Первую при включении вторая (выключенная) не блокирует.
        assert_eq!(pawg_conflict(&st, "pawg"), None);
        // Выключенная соседка не конфликт; другой тип (paid) не в счёт.
        let off = json!({"instances": {
            "pawg": {"kind": "pawg", "enabled": false},
            "pawg-2": {"kind": "pawg", "enabled": false}
        }});
        assert_eq!(pawg_conflict(&off, "pawg-2"), None);
    }

    #[test]
    fn delete_guard_blocks_enabled_pac_and_routed_cells() {
        let free = json!({"instances": {"paid-2": {"kind": "paid", "enabled": false}}, "pac_instance": "paid"});
        assert!(instance_delete_guard(&free, "paid-2", false).is_ok());

        let on = json!({"instances": {"paid-2": {"kind": "paid", "enabled": true}}, "pac_instance": ""});
        assert!(instance_delete_guard(&on, "paid-2", false).unwrap_err().contains("выключи"));

        let pac = json!({"instances": {"paid-2": {"kind": "paid", "enabled": false}}, "pac_instance": "paid-2"});
        assert!(instance_delete_guard(&pac, "paid-2", false).unwrap_err().contains("PAC"));

        let routed = json!({"instances": {"paid-2": {"kind": "paid", "enabled": false}}, "pac_instance": ""});
        assert!(instance_delete_guard(&routed, "paid-2", true).unwrap_err().contains("правилах"));
    }

    /// Спец 22.12.26 Этап 6: ошибка старта DPI глотается ТОЛЬКО при живом
    /// транспорте (owns_transport=true); при Error/StopFailed/dead Running
    /// (owns_transport=false) — Err пробрасывается и enabled=true не пишется.
    #[test]
    fn dpi_enable_start_error_is_swallowed_only_with_live_transport() {
        assert!(!swallow_dpi_enable_error(true, true, false));
        assert!(swallow_dpi_enable_error(true, true, true));
        // Выключение и не-DPI каналы не глотают ошибку никогда.
        assert!(!swallow_dpi_enable_error(false, true, true));
        assert!(!swallow_dpi_enable_error(true, false, true));
        assert!(!swallow_dpi_enable_error(true, false, false));
    }
}
