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

use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter};

use crate::config;
use crate::proxy_core::{GUARD_ON, PROXY_PORT};

/// PMASQUE: паблик-пул больше не участвует (WG через него мёртв, 28.11.26).
/// Гард наблюдает за туннелем и рестартует канал при трёх провалах подряд.
/// Интервал цикла и число проб (перенос vg_guard: ×3).
const HEALTH_INTERVAL: Duration = Duration::from_secs(60);
const PROBES_PER_ROUND: usize = 3;

struct GuardState {
    ok: bool,
    exit_cc: String,
    last_error: String,
    restarts: u32,
}

static STATE: Mutex<GuardState> = Mutex::new(GuardState {
    ok: false,
    exit_cc: String::new(),
    last_error: String::new(),
    restarts: 0,
});

fn state_file() -> std::path::PathBuf {
    config::get_app_dir().join("proxy").join("guard_state.json")
}

fn save_state() {
    if let Ok(g) = STATE.lock() {
        // v2 (28.11.26): старые поля `good_node`/`heals` относились к мёртвой
        // схеме «WG через паблик-такси». PMASQUE нод не выбирает и не лечит —
        // пишем только реальные поля, чтобы UI не врал «самолечениями».
        let doc = json!({
            "transport": "PMASQUE",
            "recovery": "restart-on-3-failed-rounds",
            "exit_cc": g.exit_cc,
            "restarts": g.restarts,
        });
        let _ = std::fs::write(state_file(), serde_json::to_string_pretty(&doc).unwrap_or_default());
    }
}

fn load_state() {
    if let Ok(text) = std::fs::read_to_string(state_file()) {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) {
            if let Ok(mut g) = STATE.lock() {
                g.exit_cc = map.get("exit_cc").and_then(|v| v.as_str()).unwrap_or("").to_string();
                g.restarts = map.get("restarts").and_then(|v| v.as_u64())
                    .or_else(|| map.get("heals").and_then(|v| v.as_u64()))
                    .unwrap_or(0) as u32;
            }
        }
    }
}

/// Статус для channel_status(): честно, без «зелёного бейджа» на мёртвом гарде
/// и без старых полей `node`/`heals` (их больше нет в PMASQUE).
pub fn guard_status() -> Value {
    match STATE.lock() {
        Ok(g) => json!({
            "guard_on": GUARD_ON.load(Ordering::SeqCst),
            "ok": g.ok,
            "transport": "PMASQUE",
            "recovery": "restart-on-3-failed-rounds",
            "exit_cc": g.exit_cc,
            "last_error": g.last_error,
            "restarts": g.restarts,
        }),
        Err(_) => json!({
            "guard_on": false, "ok": false, "transport": "PMASQUE",
            "recovery": "restart-on-3-failed-rounds", "exit_cc": "",
            "last_error": "состояние недоступно", "restarts": 0,
        }),
    }
}

fn emit_log(app: &AppHandle, msg: String) {
    let _ = app.emit("log", format!("[Канал] {}", msg));
}

/// Страна выхода по SSOT Ф7: `<html lang="xx-XX">` из первых 2000 символов
/// главной ютуба. Тяжёлая проба (~1МБ) — только на старте, не в цикле.
/// Клиент для проб через канал (7897): всё, что идёт через него, вылетает
/// через Proton-WG — это и есть SSOT-живость запасного канала.
fn probe_client() -> Result<reqwest::blocking::Client, String> {
    // Порт wg-инстанса (мульти-инстанс): боевой фолбэк, если инстанс не поднят.
    let port = crate::proxy_core::instance_port(crate::channels::WG).unwrap_or(PROXY_PORT);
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
fn update_exit_cc(client: &reqwest::blocking::Client, app: &AppHandle) {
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
        if let Ok(mut g) = STATE.lock() {
            if g.exit_cc != cc {
                g.exit_cc = cc.clone();
                emit_log(app, format!("Выход запасного канала: {}", cc));
            }
        }
        save_state();
    }
}

fn guard_loop(app: AppHandle) {
    load_state();
    emit_log(&app, "Гард PMASQUE запущен (204-проба каждые 60с, 3 провала → рестарт).".into());
    let probe = match probe_client() {
        Ok(c) => c,
        Err(e) => {
            emit_log(&app, format!("Гард остановлен: {}", e));
            return;
        }
    };
    update_exit_cc(&probe, &app);

    let mut fails: u32 = 0;
    loop {
        // Сон в мелких тиках: остановка гарда не ждёт минуту.
        for _ in 0..(HEALTH_INTERVAL.as_secs()) {
            if !GUARD_ON.load(Ordering::SeqCst)
                || crate::proxy_core::instance_port(crate::channels::WG).is_none()
            {
                emit_log(&app, "Гард PMASQUE остановлен.".into());
                return;
            }
            thread::sleep(Duration::from_secs(1));
        }
        if !GUARD_ON.load(Ordering::SeqCst) {
            emit_log(&app, "Гард PMASQUE остановлен.".into());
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
            if let Ok(mut g) = STATE.lock() {
                g.ok = true;
                g.last_error.clear();
            }
            fails = 0;
            save_state();
            continue;
        }
        fails += 1;
        if let Ok(mut g) = STATE.lock() {
            g.ok = false;
            g.last_error = format!("204×3 провалов подряд: {}", fails);
        }
        save_state();
        if fails >= 3 {
            emit_log(&app, "PMASQUE: три раунда без 204 — перезапускаю канал.".into());
            // Три раунда без 204 → рестарт канала (НЕ выбор ноды: в PMASQUE
            // один транспорт, лечить нечего). Счётчик честно пишется в статус.
            if let Ok(mut g) = STATE.lock() {
                g.restarts += 1;
            }
            save_state();
            match crate::proxy_core::restart_instance(&app, crate::channels::WG) {
                Ok(msg) => emit_log(&app, format!("PMASQUE: канал перезапущен: {}", msg)),
                Err(e) => emit_log(&app, format!("PMASQUE: перезапуск не удался: {}", e)),
            }
            // channel_set поднял НОВЫЙ гард — этот поток завершается, чтобы
            // не дублировать пробы и не крутить рестарты.
            return;
        }
        emit_log(&app, format!("PMASQUE: раунд провален ({}/3) — повтор через минуту.", fails));
    }
}

/// Старт гарда (идемпотентно: второй вызов при живом цикле — no-op).
pub fn start_guard(app: AppHandle) {
    if GUARD_ON.swap(true, Ordering::SeqCst) {
        return;
    }
    thread::spawn(move || guard_loop(app));
}

// ===================== WG-креды и генерация reserve_profile.yaml =====================
// (PRP «18.11.26 Вкладка Канал»). Личные данные юзера (ключи WireGuard его
// провайдера) живут ТОЛЬКО в AppData/proxy/wg_creds.json и попадают туда
// ТОЛЬКО импортом WG .conf у него на машине. В репо/бандл едет публичный
// шаблон defaults/reserve_template.yaml с плейсхолдерами вместо секретов.

use std::path::PathBuf;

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

fn reserve_path() -> PathBuf {
    config::get_app_dir().join("proxy").join("reserve_profile.yaml")
}

/// Путь регенерированного конфига запасного канала (публичная обёртка для
/// refresh_channel_exclude / routing_set_mode — Этап A, 19.11.26).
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

fn save_creds(c: &WgCreds, source: &str) -> Result<(), String> {
    let doc = creds_to_json(c, source);
    std::fs::write(creds_file(), serde_json::to_string_pretty(&doc).unwrap_or_default())
        .map_err(|e| format!("не записать {}: {}", creds_file().display(), e))
}

pub(crate) fn load_creds() -> Option<WgCreds> {
    std::fs::read_to_string(creds_file())
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| creds_from_json(&v))
}

/// Гейт channel_set("reserve") и условие перегенерации.
pub fn has_wg_creds() -> bool {
    load_creds().is_some()
}

/// Статус кредов для фронта. Приватный ключ НЕ отдаём — фронт показывает
/// только endpoint/address и наличие PSK (§2.2: честный статус, без утечек).
pub fn wg_creds_status() -> Value {
    match load_creds() {
        Some(c) => json!({
            "present": true,
            "endpoint": format!("{}:{}", c.server, c.port),
            "address": c.address,
            "keepalive": c.keepalive,
            "psk": c.psk.is_some(),
        }),
        None => json!({ "present": false }),
    }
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
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("не прочитать {}: {}", path, e))?;
    let creds = parse_wg_conf(&text)?;
    save_creds(&creds, path)?;
    // Единый reconciler (баг №1, ревью спеца 24.11.26): синкает ВСЕ встроенные
    // каналы (WG + pawg + AWG + Psiphon) по фактическому состоянию на диске.
    // Раньше здесь был только wg_channel_sync → pawg не появлялся, если AWG
    // уже зарегистрирован (корень бага №1).
    crate::proxy_core::reconcile_builtin_channels(app);
    let out = generate_reserve_config()?;
    emit_log(app, format!(
        "WireGuard-креды импортированы ({}:{}), запасной конфиг собран: {}",
        creds.server, creds.port, out.display()
    ));
    Ok(wg_creds_status())
}

/// Сброс кредов: удаляем файл кредов, WG-запись реестра и reserve_profile.yaml
/// — после сброса включение WG-канала честно требует повторного импорта.
pub fn wg_creds_reset(app: &AppHandle) -> Result<String, String> {
    let _ = std::fs::remove_file(creds_file());
    let _ = std::fs::remove_file(crate::proxy_core::proxy_dir().join("reserve_profile.yaml"));
    // Единый reconciler: уберёт WG из реестра + удалит осиротевший pawg
    // (pawg_possible = false без кредов) + корректно обработает active.
    crate::proxy_core::reconcile_builtin_channels(app);
    emit_log(app, "WireGuard-креды сброшены — для WG-канала нужен повторный импорт.".into());
    Ok(String::from("Креды сброшены."))
}

/// Генерация reserve_profile.yaml: публичный шаблон + подстановка кредов.
/// Плейсхолдеры шаблона — SSOT набора полей; после подстановки проверяем,
/// что ничего не осталось (честность: не стартовать конфиг с дыркой в ключе).
pub fn generate_reserve_config() -> Result<PathBuf, String> {
    let creds = load_creds()
        .ok_or("Нет WireGuard-кредов — импортируй WG .conf на вкладке «Канал»")?;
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
        let wg_i = lines.iter().position(|l| l.contains("name: \"PROTON-WG\"")).unwrap_or(0);
        if let Some(i) = lines.iter().enumerate().skip(wg_i).find_map(|(i, l)| {
            if l.trim_start().starts_with("public-key:") { Some(i) } else { None }
        }) {
            let indent = lines[i].len() - lines[i].trim_start().len();
            lines.insert(i + 1, format!("{}preshared-key: \"{}\"", " ".repeat(indent), psk));
        }
        out = lines.join("\n") + "\n";
    }

    // Правила маршрутизации от компилятора групп (Этап A, 19.11.26):
    // selective → channel-домены → PROTON-WG + MATCH,DIRECT (остальное
    // напрямую), fullport → MATCH,PROTON-WG (весь трафик через канал).
    // Шаблонный хвост rules заменяется — применились режимы юзера из
    // routing.json, а не зашитые в шаблоне. Домены нод сюда не нужны
    // (mihomo-правила их не используют) — их добавит apply_channel_exclude
    // в channel_set, когда конфиг уже сгенерирован.
    {
        let modes = crate::routing::load_modes()?;
        let art = crate::routing::compile_from_fs(
            &modes,
            true,
            Some("PROTON-WG"),
            &[],
            crate::proxy_core::PROXY_PORT,
        )?;
        let mut lines: Vec<String> = out.lines().map(|l| l.to_string()).collect();
        let Some(ri) = lines.iter().position(|l| l.trim() == "rules:") else {
            return Err(String::from("Шаблон запасного: не найдена секция rules"));
        };
        lines.truncate(ri);
        lines.push(String::from("rules:"));
        lines.extend(art.mihomo_rules);
        out = lines.join("\n") + "\n";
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

    let path = reserve_path();
    std::fs::write(&path, &out)
        .map_err(|e| format!("не записать {}: {}", path.display(), e))?;
    Ok(path)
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
    if save_creds(&creds, "миграция reserve_profile.yaml").is_ok() {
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
    fn missing_fields_are_honest_errors() {
        assert!(parse_wg_conf("[Interface]\nAddress = 10.2.0.2/32").is_err());
        let no_key = PROTON_STYLE.replace("PrivateKey = sF1KPF4Wvyw/0BnhbkcAjf0ChAuBXH+8C07dzyRlPlc=", "");
        assert!(parse_wg_conf(&no_key).is_err());
        assert!(parse_wg_conf("").is_err());
    }
}
