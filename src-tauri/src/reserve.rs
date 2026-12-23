//! Гард запасного канала (v2 — PMASQUE, 28.11.26). Здоровье: 204-проба
//! через PROTON-WG (выход NL), три провала подряд → рестарт канала.
//!
//! ИСТОРИЯ: v1 гонял WG через паблик-ноды igareck (`dialer-proxy: TR`) и
//! самолечился перебором живых нод REST'ом. Живой стенд 28.11 доказал тупик:
//! хаос-ноды не релеют UDP:51820 — handshake уходит в `context deadline
//! exceeded`. Теперь WG идёт поверх прямого WARP MASQUE (TCP:443, h2),
//! паблик-нод нет вообще; нативный mihomo fallback (lazy health-check) делает
//! переключение, а гард только честно сообщает статус и рестартует при смерти.
//! Требование §9: ≤15с на холодный старт, ≤1 провал подряд.

use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter};

use crate::config;
use crate::proxy_core::PROXY_PORT;

/// PMASQUE: паблик-пул больше не участвует (WG через него мёртв, 28.11.26).
/// Гард наблюдает за туннелем и рестартует канал при трёх провалах подряд.
/// Интервал цикла и число проб (перенос vg_guard: ×3).
const HEALTH_INTERVAL: Duration = Duration::from_secs(60);
const PROBES_PER_ROUND: usize = 3;

#[derive(Clone)]
struct GuardState {
    ok: bool,
    exit_cc: String,
    last_error: String,
    restarts: u32,
}

impl Default for GuardState {
    fn default() -> Self {
        GuardState {
            ok: false,
            exit_cc: String::new(),
            last_error: String::new(),
            restarts: 0,
        }
    }
}

/// Гарды per-instance: у каждой WG-ячейки свой цикл, свой порт/API и свой
/// счётчик. BTreeMap::new() const-usable (в отличие от HashMap) — статик без
/// LazyLock. ACTIVE_GUARDS — (id, generation) циклов, которые должны жить:
/// generation-токен (P1, 02-ответ спеца) не даёт старому циклу снять запись
/// нового гарда того же id после быстрого stop+start.
static GUARDS: Mutex<std::collections::BTreeMap<String, GuardState>> =
    Mutex::new(std::collections::BTreeMap::new());
static ACTIVE_GUARDS: crate::generation::GenerationTokens = crate::generation::GenerationTokens::new();

fn guard_active(id: &str) -> bool {
    ACTIVE_GUARDS.is_active(id)
}

fn guard_active_generation(id: &str, generation: u64) -> bool {
    ACTIVE_GUARDS.is_generation_active(id, generation)
}

fn state_file_for(id: &str) -> std::path::PathBuf {
    let dir = config::get_app_dir().join("proxy");
    if id == crate::channels::WG {
        dir.join("guard_state.json")
    } else {
        dir.join(format!("guard_state_{}.json", id))
    }
}

fn save_state(id: &str) {
    if let Ok(mut map) = GUARDS.lock() {
        let g = map.entry(id.to_string()).or_default();
        // Старые поля `good_node`/`heals` относились к мёртвой схеме «WG через
        // паблик-такси». PMASQUE нод не выбирает и не лечит — пишем только
        // реальные поля, чтобы UI не врал «самолечениями».
        let doc = json!({
            "transport": "PMASQUE",
            "recovery": "restart-on-3-failed-rounds",
            "instance": id,
            "exit_cc": g.exit_cc,
            "restarts": g.restarts,
        });
        let _ = std::fs::write(state_file_for(id), serde_json::to_string_pretty(&doc).unwrap_or_default());
    }
}

fn load_state(id: &str) {
    if let Ok(text) = std::fs::read_to_string(state_file_for(id)) {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) {
            if let Ok(mut map_guards) = GUARDS.lock() {
                let g = map_guards.entry(id.to_string()).or_default();
                g.exit_cc = map.get("exit_cc").and_then(|v| v.as_str()).unwrap_or("").to_string();
                g.restarts = map.get("restarts").and_then(|v| v.as_u64())
                    .or_else(|| map.get("heals").and_then(|v| v.as_u64()))
                    .unwrap_or(0) as u32;
            }
        }
    }
}

/// Статус гарда конкретной WG-ячейки: честно, без «зелёного бейджа» на
/// мёртвом гарде и без старых полей `node`/`heals`.
pub fn guard_status_for(id: &str) -> Value {
    let on = guard_active(id);
    match GUARDS.lock() {
        Ok(mut map_guards) => {
            let g = map_guards.entry(id.to_string()).or_default();
            json!({
                "instance_id": id,
                "guard_on": on,
                "ok": g.ok,
                "transport": "PMASQUE",
                "recovery": "restart-on-3-failed-rounds",
                "exit_cc": g.exit_cc,
                "last_error": g.last_error,
                "restarts": g.restarts,
            })
        }
        Err(_) => json!({
            "instance_id": id, "guard_on": false, "ok": false, "transport": "PMASQUE",
            "recovery": "restart-on-3-failed-rounds", "exit_cc": "",
            "last_error": "состояние недоступно", "restarts": 0,
        }),
    }
}

/// Совместимость: статус канонической WG-ячейки.
pub fn guard_status() -> Value {
    guard_status_for(crate::channels::WG)
}

fn emit_log(app: &AppHandle, msg: String) {
    let _ = app.emit("log", format!("[Канал] {}", msg));
}

/// Клиент для проб конкретной WG-ячейки: всё, что идёт через её порт,
/// вылетает через Proton-WG ячейки — это и есть SSOT-живость её канала.
fn probe_client(instance_id: &str) -> Result<reqwest::blocking::Client, String> {
    let port = crate::proxy_core::instance_port(instance_id)
        .or_else(|| crate::channels::port_of(instance_id))
        .unwrap_or(PROXY_PORT);
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{}", port))
        .map_err(|e| format!("плохой адрес прокси: {}", e))?;
    reqwest::blocking::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(12))
        .connect_timeout(Duration::from_secs(8))
        .build()
        .map_err(|e| format!("не собрать клиент проб: {}", e))
}

/// 204-проба через канал (SSOT живости, как в стенде). Одиночная.
/// Критерий — googlevideo, НЕ youtube/generate_204: тот отдаёт 204 даже на
/// российском PoP DME, где реальный youtube.com таймаутит (проверено 28.11
/// на AWG — тот же ложный «зелёный» вариант).
fn probe_204(client: &reqwest::blocking::Client) -> bool {
    match client
        .get("https://redirector.googlevideo.com/generate_204")
        .send()
    {
        Ok(r) => r.status() == 204,
        Err(_) => false,
    }
}

/// Вердикт выхода по SSOT Ф7: `<html lang="xx-XX">` из первых 2000
/// символов главной ютуба. Тяжёлая проба (~1МБ) — только на старте/после лечения.
fn update_exit_cc(client: &reqwest::blocking::Client, app: &AppHandle, id: &str) {
    let body = match client.get("https://www.youtube.com/").send() {
        Ok(r) => match r.text() {
            Ok(t) => t,
            Err(_) => return,
        },
        Err(_) => return,
    };
    let head: String = body.chars().take(2000).collect();
    let cc = match head.find("lang=\"") {
        Some(pos) => {
            let rest = &head[pos + 6..];
            let end = rest.find('"').unwrap_or(0);
            rest[..end].to_string()
        }
        None => String::new(),
    };
    if !cc.is_empty() {
        let changed = match GUARDS.lock() {
            Ok(mut guards) => {
                let g = guards.entry(id.to_string()).or_default();
                if g.exit_cc != cc {
                    g.exit_cc = cc.clone();
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        };
        if changed {
            emit_log(app, format!("Выход запасного канала «{}»: {}", id, cc));
        }
        save_state(id);
    }
}

fn guard_loop(app: AppHandle, id: String, generation: u64) {
    guard_loop_inner(&app, &id, generation);
    // Любой выход (включая ранние return) снимает ТОЛЬКО свою генерацию:
    // иначе id навсегда оставался в ACTIVE_GUARDS и повторный старт был no-op.
    ACTIVE_GUARDS.unregister(&id, generation);
}

fn guard_loop_inner(app: &AppHandle, id: &str, generation: u64) {
    load_state(id);
    emit_log(app, format!("Гард PMASQUE «{}» запущен (204-проба каждые 60с, 3 провала → рестарт).", id));
    let probe = match probe_client(id) {
        Ok(c) => c,
        Err(e) => {
            emit_log(app, format!("Гард «{}» остановлен: {}", id, e));
            return;
        }
    };
    update_exit_cc(&probe, app, id);

    let mut fails: u32 = 0;
    loop {
        // Сон в мелких тиках: остановка гарда не ждёт минуту.
        for _ in 0..(HEALTH_INTERVAL.as_secs()) {
            if !guard_active_generation(id, generation)
                || crate::proxy_core::instance_port(id).is_none()
            {
                emit_log(app, format!("Гард PMASQUE «{}» остановлен.", id));
                return;
            }
            thread::sleep(Duration::from_secs(1));
        }
        if !guard_active_generation(id, generation) {
            emit_log(app, format!("Гард PMASQUE «{}» остановлен.", id));
            return;
        }
        let mut healthy = true;
        for i in 0..PROBES_PER_ROUND {
            if i > 0 {
                thread::sleep(Duration::from_secs(2));
            }
            if !probe_204(&probe) {
                healthy = false;
                break;
            }
        }
        if healthy {
            if let Ok(mut guards) = GUARDS.lock() {
                let g = guards.entry(id.to_string()).or_default();
                g.ok = true;
                g.last_error.clear();
            }
            fails = 0;
            // Стабильность (Этап 4): ОДНО событие на раунд (правка 1 спеца) —
            // не на каждый из 3 внутренних probe_204 (break завышал бы процент).
            crate::stability::record_probe(id, true, "");
            save_state(id);
            continue;
        }
        fails += 1;
        if let Ok(mut guards) = GUARDS.lock() {
            let g = guards.entry(id.to_string()).or_default();
            g.ok = false;
            g.last_error = format!("204×3 провалов подряд: {}", fails);
        }
        crate::stability::record_probe(id, false, "204-проба не прошла");
        save_state(id);
        if fails >= 3 {
            emit_log(app, format!("PMASQUE «{}»: три раунда без 204 — перезапускаю канал.", id));
            // Три раунда без 204 → рестарт ТОЛЬКО этой ячейки (НЕ выбор ноды:
            // в PMASQUE один транспорт, лечить нечего). Счётчик честно пишется
            // в статус. Чужие WG-ячейки не трогаем.
            if let Ok(mut guards) = GUARDS.lock() {
                let g = guards.entry(id.to_string()).or_default();
                g.restarts += 1;
            }
            save_state(id);
            match crate::proxy_core::restart_instance(app, id) {
                Ok(msg) => emit_log(app, format!("PMASQUE «{}»: канал перезапущен: {}", id, msg)),
                Err(e) => emit_log(app, format!("PMASQUE «{}»: перезапуск не удался: {}", id, e)),
            }
            // restart_instance перезапускает ядро той же ячейки и НЕ трогает
            // гард — цикл продолжает наблюдать тот же id/порт.
            fails = 0;
        } else {
            emit_log(app, format!("PMASQUE «{}»: раунд провален ({}/3) — повтор через минуту.", id, fails));
        }
    }
}

/// Старт гарда конкретной WG-ячейки (идемпотентно: второй вызов — no-op).
pub fn start_guard_for(app: AppHandle, instance_id: &str) {
    let id = instance_id.to_string();
    let Some(generation) = ACTIVE_GUARDS.register_if_absent(&id) else {
        return;
    };
    thread::spawn(move || guard_loop(app, id, generation));
}

/// Остановить гард конкретной ячейки (её выключили/удалили).
pub fn stop_guard_for(instance_id: &str) {
    ACTIVE_GUARDS.stop(instance_id);
}

/// Остановить все reserve-гарды (легаси-«off»/выход из GUI).
pub fn stop_all_guards() {
    ACTIVE_GUARDS.stop_all();
}

/// Совместимость: старт гарда канонической WG-ячейки.
pub fn start_guard(app: AppHandle) {
    start_guard_for(app, crate::channels::WG);
}

// ===================== WG-креды и генерация reserve_profile.yaml =====================
// (PRP «18.11.26 Вкладка Канал»). Личные данные юзера (ключи WireGuard его
// провайдера) живут ТОЛЬКО в AppData/proxy/wg_creds.json и попадают туда
// ТОЛЬКО импортом WG .conf у него на машине. В репо/бандл едет публичный
// шаблон defaults/reserve_template.yaml с плейсхолдерами вместо секретов.

use std::path::{Path, PathBuf};

/// Креды WireGuard-провайдера юзера (личные, хранить только в AppData).
#[derive(Clone)]
pub struct WgCreds {
    pub(crate) private_key: String,
    pub(crate) public_key: String,
    pub(crate) server: String,
    pub(crate) port: u16,
    pub(crate) address: String,
    pub(crate) keepalive: u16,
    pub(crate) psk: Option<String>,
}

fn creds_file() -> PathBuf {
    config::get_app_dir().join("proxy").join("wg_creds.json")
}

fn creds_backup_file() -> PathBuf {
    config::get_app_dir().join("proxy").join("wg_creds.v1.bak.json")
}

fn reserve_path() -> PathBuf {
    config::get_app_dir().join("proxy").join("reserve_profile.yaml")
}

/// Путь регенерированного конфига запасного канала; используется и для
/// обновления защитных исключений адресов прокси-нод.
pub fn reserve_profile_path() -> PathBuf {
    reserve_path()
}

fn creds_to_json(c: &WgCreds, source: &str) -> Value {
    json!({
        "private_key": c.private_key,
        "public_key": c.public_key,
        "server": c.server,
        "port": c.port,
        "address": c.address,
        "keepalive": c.keepalive,
        "psk": c.psk,
        "source": source,
    })
}

fn creds_from_json(v: &Value) -> Option<WgCreds> {
    let port = v.get("port")?.as_u64()? as u16;
    let keepalive = v.get("keepalive").and_then(|x| x.as_u64()).unwrap_or(25) as u16;
    Some(WgCreds {
        private_key: v.get("private_key")?.as_str()?.to_string(),
        public_key: v.get("public_key")?.as_str()?.to_string(),
        server: v.get("server")?.as_str()?.to_string(),
        port,
        address: v.get("address")?.as_str()?.to_string(),
        keepalive,
        psk: v.get("psk").and_then(|x| x.as_str()).map(|s| s.to_string()),
    })
}

fn now_ts() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs().to_string()).unwrap_or_default()
}

fn entry_to_json(c: &WgCreds, name: &str, source: &str, imported_at: &str) -> Value {
    let mut v = creds_to_json(c, source);
    v["name"] = json!(name);
    v["imported_at"] = json!(imported_at);
    v
}

fn creds_doc_default() -> Value {
    json!({ "version": 2, "order": [], "creds": {} })
}

/// v1 (одиночный объект кредов) → v2-документ с записью id="wg".
fn migrate_v1_doc(old: &Value) -> Option<Value> {
    let creds = creds_from_json(old)?;
    let source = old.get("source").and_then(|v| v.as_str()).unwrap_or("импорт");
    let entry = entry_to_json(&creds, "Proton", source, "");
    Some(json!({ "version": 2, "order": ["wg"], "creds": { "wg": entry } }))
}

/// v2-реестр (или in-memory миграция v1, если файл ещё не мигрирован).
fn read_creds_doc() -> Value {
    let Ok(text) = std::fs::read_to_string(creds_file()) else {
        return creds_doc_default();
    };
    let Ok(doc) = serde_json::from_str::<Value>(&text) else {
        return creds_doc_default();
    };
    if doc.get("version").and_then(|v| v.as_u64()) == Some(2)
        && doc.get("creds").map(|c| c.is_object()).unwrap_or(false)
    {
        return doc;
    }
    migrate_v1_doc(&doc).unwrap_or_else(creds_doc_default)
}

fn write_creds_doc(doc: &Value) -> Result<(), String> {
    let path = creds_file();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("не создать {}: {}", parent.display(), e))?;
    }
    let text = serde_json::to_string_pretty(doc).map_err(|e| format!("wg_creds.json: {}", e))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("не записать {}: {}", tmp.display(), e))?;
    crate::atomic_file::replace(&tmp, &path)
}

/// v1 → v2 на диске с бэкапом `wg_creds.v1.bak.json` (однократно, идемпотентно).
pub fn ensure_creds_v2_on_disk() {
    let path = creds_file();
    let Ok(text) = std::fs::read_to_string(&path) else { return };
    let Ok(doc) = serde_json::from_str::<Value>(&text) else { return };
    if doc.get("version").and_then(|v| v.as_u64()) == Some(2) {
        return;
    }
    let Some(migrated) = migrate_v1_doc(&doc) else { return };
    if !creds_backup_file().exists() {
        let _ = std::fs::write(creds_backup_file(), &text);
    }
    let _ = write_creds_doc(&migrated);
}

/// Список id записей кредов в порядке реестра.
pub fn creds_ids() -> Vec<String> {
    let doc = read_creds_doc();
    let mut order: Vec<String> = doc
        .get("order")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if let Some(map) = doc.get("creds").and_then(|v| v.as_object()) {
        for k in map.keys() {
            if !order.contains(k) {
                order.push(k.clone());
            }
        }
    }
    order.retain(|id| doc.get("creds").and_then(|c| c.get(id)).is_some());
    order
}

pub(crate) fn load_creds_by_id(id: &str) -> Option<WgCreds> {
    let doc = read_creds_doc();
    doc.get("creds")?.get(id).and_then(creds_from_json)
}

/// Первая (легаси-совместимость для одиночных путей).
pub(crate) fn load_creds() -> Option<WgCreds> {
    creds_ids().into_iter().find_map(|id| load_creds_by_id(&id))
}

/// Гейт включения WG-канала (есть хоть одна валидная запись кредов).
pub fn has_wg_creds() -> bool {
    creds_ids().iter().any(|id| load_creds_by_id(id).is_some())
}

pub fn has_wg_creds_id(id: &str) -> bool {
    load_creds_by_id(id).is_some()
}

fn next_creds_id(doc: &Value) -> String {
    let creds = doc.get("creds").and_then(|c| c.as_object());
    if creds.map(|m| m.is_empty()).unwrap_or(true) {
        return String::from("wg");
    }
    for n in 2..1000 {
        let id = format!("wg-{}", n);
        if creds.map(|m| !m.contains_key(&id)).unwrap_or(true) {
            return id;
        }
    }
    format!("wg-{}", now_ts())
}

/// Добавить НОВУЮ запись кредов (существующие не затираются). Возвращает id.
fn save_new_creds(c: &WgCreds, name: &str, source: &str) -> Result<String, String> {
    let mut doc = read_creds_doc();
    let id = next_creds_id(&doc);
    let entry = entry_to_json(c, name, source, &now_ts());
    let Some(obj) = doc.get_mut("creds").and_then(|v| v.as_object_mut()) else {
        return Err(String::from("wg_creds.json повреждён"));
    };
    obj.insert(id.clone(), entry);
    if let Some(order) = doc.get_mut("order").and_then(|v| v.as_array_mut()) {
        order.push(json!(id));
    } else {
        doc["order"] = json!([id]);
    }
    doc["version"] = json!(2);
    write_creds_doc(&doc)?;
    Ok(id)
}

/// Статус кредов для фронта: список записей БЕЗ приватных ключей.
pub fn wg_creds_status() -> Value {
    let doc = read_creds_doc();
    let mut list = Vec::new();
    for id in creds_ids() {
        let Some(entry) = doc.get("creds").and_then(|c| c.get(&id)) else { continue };
        let Some(c) = creds_from_json(entry) else { continue };
        list.push(json!({
            "id": id,
            "name": entry.get("name").and_then(|v| v.as_str()).unwrap_or("Proton"),
            "endpoint": format!("{}:{}", c.server, c.port),
            "address": c.address,
            "keepalive": c.keepalive,
            "psk": c.psk.is_some(),
            "source": entry.get("source").and_then(|v| v.as_str()).unwrap_or(""),
            "imported_at": entry.get("imported_at").and_then(|v| v.as_str()).unwrap_or(""),
        }));
    }
    let mut out = json!({ "present": !list.is_empty(), "creds": list });
    if let Some(first) = list.first() {
        for key in ["id", "endpoint", "address", "keepalive", "psk"] {
            out[key] = first[key].clone();
        }
        out["default_id"] = first["id"].clone();
    }
    out
}

/// Парсер INI-style WireGuard .conf ([Interface]/[Peer]) — Proton или любой
/// WG-провайдер. Обязательные поля: PrivateKey, PublicKey, Endpoint, Address.
pub fn parse_wg_conf(text: &str) -> Result<WgCreds, String> {
    let mut iface: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut peer: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut section = String::new();
    for raw in text.lines() {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if l.starts_with('[') {
            section = l.trim_matches(|c| c == '[' || c == ']').to_lowercase();
            continue;
        }
        let Some((k, v)) = l.split_once('=') else {
            continue; // чужой мусор в файле не фатален — добор по обязательным полям ниже
        };
        let key = k.trim().to_lowercase();
        let val = v.trim().to_string();
        match section.as_str() {
            "interface" => { iface.insert(key, val); }
            "peer" => { peer.insert(key, val); }
            _ => {}
        }
    }

    let get = |m: &std::collections::HashMap<String, String>, k: &str| {
        m.get(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };

    let private_key = get(&iface, "privatekey")
        .ok_or("В .conf нет PrivateKey в [Interface]")?;
    let public_key = get(&peer, "publickey")
        .ok_or("В .conf нет PublicKey в [Peer]")?;
    let endpoint = get(&peer, "endpoint")
        .ok_or("В .conf нет Endpoint в [Peer]")?;
    let address_raw = get(&iface, "address")
        .ok_or("В .conf нет Address в [Interface]")?;

    // Address может быть списком через запятую ("10.2.0.2/32, fd00::/128") —
    // берём первый, без префикса длины (mihomo-поле ip ждёт чистый адрес).
    let address = address_raw
        .split(',')
        .next()
        .unwrap_or(&address_raw)
        .trim()
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if address.is_empty() {
        return Err("Address в [Interface] пуст".into());
    }

    // Endpoint "host:port"; IPv6 [2001:db8::1]:51820 — порт после последнего ':'.
    let (server, port) = match endpoint.rsplit_once(':') {
        Some((h, p)) => (
            h.trim_start_matches('[').trim_end_matches(']').to_string(),
            p.trim().parse::<u16>()
                .map_err(|_| format!("Endpoint «{}»: порт не число", endpoint))?,
        ),
        None => return Err(format!("Endpoint «{}» без порта", endpoint)),
    };
    if server.is_empty() {
        return Err("Endpoint: пустой хост".into());
    }

    let keepalive = get(&peer, "persistentkeepalive")
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(25);
    let psk = get(&peer, "presharedkey");

    Ok(WgCreds { private_key, public_key, server, port, address, keepalive, psk })
}

/// Импорт WG .conf: парс → сохранение кредов в AppData → запись канала в
/// реестр (имя — канон метода, канал один — file = «__wg__») → перегенерация
/// reserve_profile.yaml из шаблона + кредов. Возвращает статус для UI.
pub fn wg_creds_import(path: &str, app: &AppHandle) -> Result<Value, String> {
    wg_creds_import_named(path, None, app)
}

/// То же с явным именем записи (мастер мульти-ячейки: юзер задаёт имя сразу).
pub fn wg_creds_import_named(path: &str, name: Option<&str>, app: &AppHandle) -> Result<Value, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("не прочитать {}: {}", path, e))?;
    let creds = parse_wg_conf(&text)?;
    let stem = std::path::Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .trim();
    let explicit = name.map(str::trim).filter(|s| !s.is_empty());
    let name = if let Some(n) = explicit {
        n.to_string()
    } else if stem.is_empty() || stem.eq_ignore_ascii_case("wg") {
        format!("Proton {}", creds_ids().len() + 1)
    } else {
        stem.to_string()
    };
    let id = save_new_creds(&creds, &name, path)?;
    // Единый reconciler (баг №1, ревью спеца 24.11.26): синкает встроенные
    // записи реестра по фактическому состоянию на диске.
    crate::proxy_core::reconcile_builtin_channels(app);
    // C (22-ответ): честный частичный успех. Креды сохранены — это успех сам
    // по себе; конфиг резерва генерим только при выполненной готовности WG
    // (для PMASQUE нужна WARP-учётка). Иначе — `config_generated: false` и
    // причина в `prerequisite_missing`, без тихого `let _ =`.
    let readiness = crate::channels::readiness(&id, crate::channels::WG, &json!({ "wg_creds": id }));
    let (config_generated, prerequisite_missing) = match readiness {
        Ok(()) => {
            // Конфиг генерим для ИМЕННО этих кредов (P1, 02-ответ спеца):
            // generate_reserve_config() брал каноническую запись, и при
            // нескольких WG-ячейках свежий импорт молча не попадал в конфиг.
            match generate_reserve_config_for(&id, &reserve_profile_path()) {
                Ok(_) => (true, None),
                Err(e) => (false, Some(e)),
            }
        }
        Err(e) => (false, Some(e)),
    };
    emit_log(app, format!(
        "WireGuard-креды «{}» импортированы ({}:{})", name, creds.server, creds.port
    ));
    if let Some(reason) = &prerequisite_missing {
        emit_log(app, format!(
            "Креды «{}» сохранены, но конфиг резерва не сгенерирован: {}",
            name, reason
        ));
    }
    let mut st = wg_creds_status();
    st["created_id"] = json!(id);
    st["created_name"] = json!(name);
    st["created_endpoint"] = json!(format!("{}:{}", creds.server, creds.port));
    st["creds_saved"] = json!(true);
    st["config_generated"] = json!(config_generated);
    st["prerequisite_missing"] = json!(prerequisite_missing);
    Ok(st)
}

/// Сброс кредов: удаляем файл кредов, WG-запись реестра и reserve_profile.yaml
/// — после сброса включение WG-канала честно требует повторного импорта.
pub fn wg_creds_reset_id(id: &str, app: &AppHandle) -> Result<String, String> {
    let used = crate::channels::instances_using_creds(id);
    if !used.is_empty() {
        return Err(format!(
            "WG-креды «{}» привязаны к каналам: {} — сначала удали или перепривяжи их",
            id, used.join(", ")
        ));
    }
    let mut doc = read_creds_doc();
    let Some(obj) = doc.get_mut("creds").and_then(|v| v.as_object_mut()) else {
        return Err(String::from("wg_creds.json повреждён"));
    };
    let removed = obj.remove(id).is_some();
    let is_empty = obj.is_empty();
    if !removed {
        return Err(format!("WG-креды «{}» не найдены", id));
    }
    if let Some(order) = doc.get_mut("order").and_then(|v| v.as_array_mut()) {
        order.retain(|x| x.as_str() != Some(id));
    }
    if is_empty {
        let _ = std::fs::remove_file(creds_file());
        let _ = std::fs::remove_file(crate::proxy_core::proxy_dir().join("reserve_profile.yaml"));
    } else {
        write_creds_doc(&doc)?;
    }
    crate::proxy_core::reconcile_builtin_channels(app);
    emit_log(app, format!("WireGuard-креды «{}» удалены.", id));
    Ok(String::from("Креды сброшены."))
}

/// Легаси-сброс: первую (или единственную) запись кредов.
pub fn wg_creds_reset(app: &AppHandle) -> Result<String, String> {
    let Some(id) = creds_ids().into_iter().next() else {
        return Ok(String::from("Кредов нет — сбрасывать нечего."));
    };
    wg_creds_reset_id(&id, app)
}

/// Генерация reserve_profile.yaml: публичный шаблон + подстановка кредов.
/// Плейсхолдеры шаблона — SSOT набора полей; после подстановки проверяем,
/// что ничего не осталось (честность: не стартовать конфиг с дыркой в ключе).
pub fn generate_reserve_config() -> Result<PathBuf, String> {
    let id = creds_ids()
        .into_iter()
        .find(|i| load_creds_by_id(i).is_some())
        .ok_or("Нет WireGuard-кредов — импортируй WG .conf на вкладке «Канал»")?;
    generate_reserve_config_for(&id, &reserve_path())
}

/// Генерация конфига WG-ячейки из кредов `creds_id` в указанный путь.
pub fn generate_reserve_config_for(creds_id: &str, out_path: &Path) -> Result<PathBuf, String> {
    let creds = load_creds_by_id(creds_id)
        .ok_or_else(|| format!("WG-креды «{}» не найдены — импортируй WG .conf на вкладке «Канал»", creds_id))?;
    // PMASQUE (28.11.26): WG через паблик-такси мёртв — паблик-ноды не релеют
    // UDP:51820. Транспорт — прямой WARP MASQUE из учётки WARP-канала;
    // нет учётки → честная ошибка ДО генерации (не конфиг с дыркой).
    let warp = crate::warp::load_account().ok_or(
        "Нет WARP-учётки для PMASQUE — зарегистрируй WARP-канал (1 клик) на вкладке «Канал»",
    )?;
    let tpl = include_str!("../defaults/reserve_template.yaml");
    let mut out = tpl
        .replace("__PRIVATE_KEY__", &creds.private_key)
        .replace("__PUBLIC_KEY__", &creds.public_key)
        .replace("__SERVER__", &creds.server)
        .replace("__PORT__", &creds.port.to_string())
        .replace("__ADDRESS__", &creds.address)
        .replace("__KEEPALIVE__", &creds.keepalive.to_string())
        .replace("__WARP_MASQUE_SERVER__", &warp.server)
        .replace("__WARP_MASQUE_PRIVATE_KEY__", &warp.private_key)
        .replace("__WARP_MASQUE_PUBLIC_KEY__", &warp.peer_public_key)
        .replace("__WARP_MASQUE_IP__", &warp.ip);

    // PSK опционален: дописываем строку сразу после public-key (mihomo-поле).
    if let Some(psk) = &creds.psk {
        let mut lines: Vec<String> = out.lines().map(|l| l.to_string()).collect();
        // В шаблоне ДВА public-key: у MASQUE и у PROTON-WG. PSK — поле
        // WireGuard: ищем его ТОЛЬКО после name: "PROTON-WG", иначе ключ
        // попадёт в masque-outbound и сломается TLS-рукопожатие.
        // Честная ошибка, а не вставка PSK в первый попавшийся public-key
        // (22-ответ, C): без секции PROTON-WG ключ попал бы в masque-outbound.
        let wg_i = lines
            .iter()
            .position(|l| l.contains("name: \"PROTON-WG\""))
            .ok_or_else(|| String::from(
                "Шаблон запасного: секция PROTON-WG не найдена — PSK некуда вставить",
            ))?;
        if let Some(i) = lines.iter().enumerate().skip(wg_i).find_map(|(i, l)| {
            if l.trim_start().starts_with("public-key:") { Some(i) } else { None }
        }) {
            let indent = lines[i].len() - lines[i].trim_start().len();
            lines.insert(i + 1, format!("{}preshared-key: \"{}\"", " ".repeat(indent), psk));
        }
        out = lines.join("\n") + "\n";
    }

    // Конфиг встроенного канала замыкает входящий трафик только на свой WG.
    // Старые групповые режимы больше не заменяют этот шаблонный хвост.
    if !out.lines().any(|line| line.trim() == "- MATCH,PROTON-WG") {
        return Err(String::from("Шаблон запасного: ожидался MATCH,PROTON-WG в rules"));
    }

    const PLACEHOLDERS: [&str; 10] = [
        "__PRIVATE_KEY__", "__PUBLIC_KEY__", "__SERVER__",
        "__PORT__", "__ADDRESS__", "__KEEPALIVE__",
        "__WARP_MASQUE_SERVER__", "__WARP_MASQUE_PRIVATE_KEY__",
        "__WARP_MASQUE_PUBLIC_KEY__", "__WARP_MASQUE_IP__",
    ];
    for ph in PLACEHOLDERS {
        if out.contains(ph) {
            return Err(format!("Шаблон запасного: не подставился плейсхолдер {}", ph));
        }
    }

    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("не создать {}: {}", parent.display(), e))?;
    }
    std::fs::write(out_path, &out)
        .map_err(|e| format!("не записать {}: {}", out_path.display(), e))?;
    Ok(out_path.to_path_buf())
}

/// Миграция автора (тихая, одноразовая): если wg_creds.json ещё нет, а старый
/// reserve_profile.yaml лежит с реальными значениями — вытащить WG-поля в
/// креды. Формат старого файла: WG-секция YAML (private-key: "…", server: …).
pub fn migrate_existing_creds(app: &AppHandle) {
    if creds_file().exists() {
        return;
    }
    let Ok(text) = std::fs::read_to_string(reserve_path()) else { return };
    let pick = |key: &str| -> Option<String> {
        text.lines()
            .find(|l| l.trim_start().starts_with(key))
            .map(|l| l.trim_start()[key.len()..].trim().trim_matches('"').to_string())
            .filter(|s| !s.is_empty())
    };
    let (Some(private_key), Some(public_key), Some(server), Some(address)) = (
        pick("private-key:"),
        pick("public-key:"),
        pick("server:"),
        pick("ip:"),
    ) else {
        return;
    };
    let Ok(port) = pick("port:").unwrap_or_default().parse::<u16>() else { return };
    let keepalive = pick("persistent-keepalive:")
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(25);
    let creds = WgCreds {
        private_key,
        public_key,
        server,
        port,
        address,
        keepalive,
        psk: pick("preshared-key:"),
    };
    if save_new_creds(&creds, "Proton", "миграция reserve_profile.yaml").is_ok() {
        emit_log(app, "Прежние WG-креды перенесены во вкладку «Канал» (wg_creds.json).".into());
    }
}

#[cfg(test)]
mod wg_conf_tests {
    use super::parse_wg_conf;

    const PROTON_STYLE: &str = "\
[Interface]
# comment
PrivateKey = sF1KPF4Wvyw/0BnhbkcAjf0ChAuBXH+8C07dzyRlPlc=
Address = 10.2.0.2/32
DNS = 10.2.0.1

[Peer]
PublicKey = pUY22Gd3zhSoZZO6p0rxg2F96gwNgkpFjYSun4TWf2s=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 185.107.56.22:51820
PersistentKeepalive = 25";

    #[test]
    fn parses_proton_style() {
        let c = parse_wg_conf(PROTON_STYLE).expect("должен парситься");
        assert_eq!(c.private_key, "sF1KPF4Wvyw/0BnhbkcAjf0ChAuBXH+8C07dzyRlPlc=");
        assert_eq!(c.public_key, "pUY22Gd3zhSoZZO6p0rxg2F96gwNgkpFjYSun4TWf2s=");
        assert_eq!(c.server, "185.107.56.22");
        assert_eq!(c.port, 51820);
        assert_eq!(c.address, "10.2.0.2"); // /32 срезан
        assert_eq!(c.keepalive, 25);
        assert!(c.psk.is_none());
    }

    #[test]
    fn default_keepalive_and_psk() {
        let conf = PROTON_STYLE
            .replace("PersistentKeepalive = 25", "")
            .replace("AllowedIPs = 0.0.0.0/0, ::/0", "PresharedKey = uW1c8Hk3cQ==\nAllowedIPs = 0.0.0.0/0");
        let c = parse_wg_conf(&conf).expect("должен парситься");
        assert_eq!(c.keepalive, 25); // дефолт при отсутствии поля
        assert_eq!(c.psk.as_deref(), Some("uW1c8Hk3cQ=="));
    }

    #[test]
    fn ipv6_endpoint_and_address_list() {
        let conf = PROTON_STYLE
            .replace("Address = 10.2.0.2/32", "Address = 10.2.0.2/32, fd42::2/128")
            .replace("Endpoint = 185.107.56.22:51820", "Endpoint = [2001:db8::1]:443");
        let c = parse_wg_conf(&conf).expect("должен парситься");
        assert_eq!(c.address, "10.2.0.2"); // первый из списка, без /32
        assert_eq!(c.server, "2001:db8::1"); // скобки срезаны
        assert_eq!(c.port, 443);
    }

    #[test]
    fn bundled_reserve_template_keeps_its_own_wg_target() {
        let tpl = include_str!("../defaults/reserve_template.yaml");
        assert!(tpl.contains("  - MATCH,PROTON-WG"));
        assert!(!tpl.contains("  - MATCH,DIRECT"));
    }

    #[test]
    fn missing_fields_are_honest_errors() {
        assert!(parse_wg_conf("[Interface]\nAddress = 10.2.0.2/32").is_err());
        let no_key = PROTON_STYLE.replace("PrivateKey = sF1KPF4Wvyw/0BnhbkcAjf0ChAuBXH+8C07dzyRlPlc=", "");
        assert!(parse_wg_conf(&no_key).is_err());
        assert!(parse_wg_conf("").is_err());
    }
}

#[cfg(test)]
mod guard_per_instance_tests {
    /// Шаг 6 PRP «мульти-ячейки»: reserve-гард per-instance — рестарт только
    /// своей ячейки. guard_loop требует AppHandle/живого порта, поэтому
    /// здесь покрыт реестр активных гардов и раздельные файлы состояния.
    use super::{guard_active, guard_active_generation, state_file_for, stop_all_guards, stop_guard_for, ACTIVE_GUARDS, GUARDS};

    #[test]
    fn reserve_guard_owners_and_state_are_per_instance() {
        stop_all_guards();
        let g_wg = ACTIVE_GUARDS.register_replace("wg");
        let g_wg2 = ACTIVE_GUARDS.register_replace("wg-2");
        assert!(guard_active("wg"));
        assert!(guard_active("wg-2"));
        assert!(guard_active_generation("wg", g_wg));
        assert!(
            !guard_active_generation("wg", g_wg.wrapping_add(1000)),
            "чужая генерация не должна считаться живой"
        );
        let _ = g_wg2;
        stop_guard_for("wg-2");
        assert!(
            !guard_active("wg-2"),
            "остановка wg-2 не должна гасить гард чужой WG-ячейки"
        );
        assert!(guard_active("wg"), "гард живой ячейки обязан остаться");
        // Счётчики рестартов/фейлов — у каждой ячейки своя запись (не смешиваются).
        {
            let mut guards = GUARDS.lock().expect("GUARDS");
            guards.entry(String::from("wg")).or_default().restarts = 3;
            guards.entry(String::from("wg-2")).or_default().restarts = 1;
        }
        assert_eq!(
            GUARDS.lock().expect("GUARDS").get("wg").map(|g| g.restarts),
            Some(3),
            "счётчик чужой ячейки не должен перезаписываться"
        );
        // Файл состояния — свой у каждой ячейки (каноническая wg — легаси-имя).
        assert!(state_file_for("wg").ends_with("guard_state.json"));
        assert!(state_file_for("wg-2").ends_with("guard_state_wg-2.json"));
        stop_all_guards();
        assert!(!guard_active("wg"));
    }
}
