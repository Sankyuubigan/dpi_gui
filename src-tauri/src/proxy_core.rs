//! Прокси-движок ProxyHydra (PRP «18.11.26 Кнопка запасного канала» v3):
//! платный и запасной каналы на ОДНОМ процессе mihomo.exe, proxy-only,
//! ноль внешних зависимостей. Переключение режима = рестарт ядра с другим
//! конфигом (<1с). Управление из фронта — команды channel_status/channel_set
//! (обёртки в main.rs). Самолечение запасного — reserve.rs (гард на REST API).

use std::net::{TcpStream, ToSocketAddrs};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter};

use crate::config;
use crate::proc_own::OwnedProcess;
use crate::process;

pub(crate) const MIHOMO_EXE: &str = "mihomo.exe";
const CREATE_NO_WINDOW: u32 = 0x08000000;
/// Порт, который mihomo держит для программ (браузер-расширение и т.п.).
pub const PROXY_PORT: u16 = 7897;
/// REST API ядра: единственная точка управления нодами из гарда (reserve.rs).
pub const API_PORT: u16 = 9097;
/// Koala Clash гасится при первом переключении канала: юзер сам решил её
/// выключить, канал 7897 переезжает к нам. Файлы Koala не трогаем.
const KOALA_PROCESS: &str = "Koala Clash.exe";

/// Экземпляр движка канала (этап 2, мульти-инстанс): каждый канал — СВОЙ
/// mihomo со своим портом/API-портом/каталогом (-d), поэтому cache.db,
/// провайдеры и выбор страны не дерутся между процессами. Процессом владеет
/// `proc` (09-ответ Блок 1.2): Spawned в этой сессии или Adopted (усыновлён
/// при старте GUI — пережил закрытие прошлой GUI).
pub struct InstanceState {
    proc: OwnedProcess,
    mode: String,
    port: u16,
    api_port: u16,
    dir: PathBuf,
}

struct ChannelTable {
    /// Живые инстансы по id канала (channels.rs); id фиксирован типом.
    instances: std::collections::HashMap<String, InstanceState>,
    /// «Основной» канал для легаси-полей статуса/PAC: последний включённый.
    primary: String,
}

static CHANNEL: std::sync::LazyLock<Mutex<ChannelTable>> =
    std::sync::LazyLock::new(|| {
        Mutex::new(ChannelTable {
            instances: std::collections::HashMap::new(),
            primary: String::new(),
        })
    });

/// Наблюдение за внешним завершением живых mihomo при открытой GUI (B3,
/// 20.12.26). Ключ — id канала; значение — (pid, creation_time, уже_залогирован).
/// Штатный стоп (stop_instance/stop_channel/kill_mihomo_any) сначала убирает
/// запись из CHANNEL, поэтому watcher не считает его внешним завершением.
static EXIT_WATCH: Mutex<Option<std::collections::HashMap<String, (u32, u64, bool)>>> =
    Mutex::new(None);
static EXIT_WATCHER_ON: AtomicBool = AtomicBool::new(false);

/// Один фоновый watcher на процесс GUI. Смерть mihomo ПОСЛЕ закрытия GUI
/// вживую поймать нельзя — её фиксирует сверка live_state.json при следующем
/// старте (adopt_live_instances).
fn ensure_exit_watcher(app: &AppHandle) {
    if EXIT_WATCHER_ON.swap(true, Ordering::SeqCst) {
        return;
    }
    let app = app.clone();
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(2));
        let mut logs: Vec<String> = Vec::new();
        if let Ok(mut g) = CHANNEL.lock() {
            if let Ok(mut guard) = EXIT_WATCH.lock() {
                let seen = guard.get_or_insert_with(std::collections::HashMap::new);
                let ids: std::collections::HashSet<String> = g.instances.keys().cloned().collect();
                seen.retain(|id, _| ids.contains(id));
                for (id, inst) in g.instances.iter_mut() {
                    let alive = inst.proc.is_alive();
                    let pid = inst.proc.pid();
                    let ct_now = inst.proc.creation_time();
                    let entry = seen.entry(id.clone()).or_insert((pid, ct_now, false));
                    if alive {
                        if entry.0 != pid {
                            *entry = (pid, ct_now, false);
                        } else if entry.1 == 0 && ct_now != 0 {
                            entry.1 = ct_now;
                        }
                        entry.2 = false;
                    } else if !entry.2 {
                        let ct = if entry.1 != 0 {
                            entry.1
                        } else {
                            crate::proc_own::load_live_state()
                                .instances
                                .iter()
                                .find(|r| r.id == *id && r.pid == pid)
                                .map(|r| r.creation_time)
                                .unwrap_or(0)
                        };
                        let exit_code = inst.proc.exit_code();
                        logs.push(format!(
                            "[mihomo] канал «{}» завершился вне GUI: pid={} creation_time={} exit_code={} expected=false",
                            id,
                            pid,
                            ct,
                            exit_code
                                .map(|c| c.to_string())
                                .unwrap_or_else(|| "unknown".to_string())
                        ));
                        entry.1 = ct;
                        entry.2 = true;
                    }
                }
            }
        }
        for line in logs {
            emit_log(&app, line);
        }
    });
}

/// Владельцы warp_ops-гардов (мульти-инстанс): порт/API-порт гарда берётся по
/// владельцу, а не по primary. В мульти-ячейках у каждой warp-типа ячейки свой
/// гард, поэтому это СПИСОК (каждый включённый warp-тип добавляет себя).
pub static GUARD_OWNERS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

pub fn guard_owner_add(id: &str) {
    if let Ok(mut g) = GUARD_OWNERS.lock() {
        if !g.iter().any(|x| x == id) {
            g.push(id.to_string());
        }
    }
}

pub fn guard_owner_remove(id: &str) {
    if let Ok(mut g) = GUARD_OWNERS.lock() {
        g.retain(|x| x != id);
    }
}

pub fn guard_owner_clear() {
    if let Ok(mut g) = GUARD_OWNERS.lock() {
        g.clear();
    }
}

/// Совместимость (легаси channel_set): гард одного владельца.
pub fn guard_owner_set(id: &str) {
    if let Ok(mut g) = GUARD_OWNERS.lock() {
        *g = vec![id.to_string()];
    }
}

/// Первый владелец (легаси-статусы) или пустая строка.
pub fn guard_owner_id() -> String {
    GUARD_OWNERS
        .lock()
        .ok()
        .and_then(|g| g.first().cloned())
        .unwrap_or_default()
}

/// Порт инстанса канала по id (None = инстанс не поднят).
pub fn instance_port(id: &str) -> Option<u16> {
    CHANNEL.lock().ok().and_then(|g| g.instances.get(id).map(|i| i.port))
}

/// API-порт инстанса канала по id (None = не поднят).
pub fn instance_api_port(id: &str) -> Option<u16> {
    CHANNEL.lock().ok().and_then(|g| g.instances.get(id).map(|i| i.api_port))
}

/// Порт инстанса канала по id правила релея: пустой channel / не поднят → боевой.
pub fn port_for_channel_id(id: &str) -> u16 {
    if id.is_empty() {
        return PROXY_PORT;
    }
    instance_port(id).unwrap_or(PROXY_PORT)
}

/// Все служебные порты живых инстансов (WinDivert-фильтр перехватчика):
/// proxy+api каждого поднятого ядра.
pub fn live_service_ports() -> Vec<u16> {
    let mut v = Vec::new();
    if let Ok(g) = CHANNEL.lock() {
        for i in g.instances.values() {
            v.push(i.port);
            v.push(i.api_port);
        }
    }
    v
}

/// Флаг гарда запасного канала (reserve.rs): true = цикл здоровья работает.
pub static GUARD_ON: AtomicBool = AtomicBool::new(false);

/// Служба-сторож FlClashX/Koala (AUTO_START, LocalSystem): рестартит sidecar
/// mihomo после нашего taskkill. Инцидент 19.11.26: мы погасили Koala при
/// переключении канала, сторож воскресил её через минуту, а fake-ip-хвосты
/// (маршруты 198.18.x + DNS-кэш Windows) парализовали весь системный трафик.
const KOALA_WATCHDOG_SERVICE: &str = "FlClashHelperService";

/// Кэш детекта перехвата: фронт опрашивает статус каждые 3с, полный проход
/// (таблица маршрутов + системный резолв) — не чаще 1 раза в 10с.
static HIJACK_TS: AtomicU64 = AtomicU64::new(0);
static HIJACK_DETECTED: AtomicBool = AtomicBool::new(false);
static HIJACK_DETAIL: Mutex<String> = Mutex::new(String::new());

/// Каталог прокси-движка в AppData: источники конфигов + сгенерированный paid.yaml.
pub(crate) fn proxy_dir() -> PathBuf {
    config::get_app_dir().join("proxy")
}

// ===================== Платные профили (PRP «18.11.26 Вкладка Канал») =====================
// Список платных YAML-профилей — у каждого юзера СВОЙ (личные платные подписки,
// делиться ими юзер не обязан). Файлы копируются в AppData/proxy/paid_profiles/,
// реестр — paid_profiles.json. В репо/бандл личное не попадает: новые юзеры
// стартуют с пустым списком и добавляют свои профили импортом на вкладке «Канал».

fn profiles_dir() -> PathBuf {
    proxy_dir().join("paid_profiles")
}

fn registry_file() -> PathBuf {
    proxy_dir().join("paid_profiles.json")
}

fn read_registry() -> Value {
    match std::fs::read_to_string(registry_file()) {
        Ok(t) => serde_json::from_str(&t)
            .unwrap_or_else(|_| json!({"profiles": [], "active": ""})),
        Err(_) => json!({"profiles": [], "active": ""}),
    }
}

/// Есть ли профиль с таким id файла в реестре и на диске (ячейка paid).
pub fn paid_profile_exists(file_id: &str) -> bool {
    let file_id = file_id.trim();
    if file_id.is_empty() || file_id.starts_with("__") {
        return false;
    }
    let reg = read_registry();
    let Some(profiles) = reg["profiles"].as_array() else { return false };
    let found = profiles.iter().any(|p| p["file"].as_str() == Some(file_id));
    found && profiles_dir().join(file_id).is_file()
}

/// Id канала WireGuard в реестре (креды глобальные — запись одна).
pub const WG_CHANNEL_ID: &str = "__wg__";

/// Id канала WARP в реестре (учётка глобальная — запись одна; Этап B).
pub const WARP_CHANNEL_ID: &str = "__warp__";

/// Id канала AWG (WARP-ключи + amnezia-junk, loc=RU, ютуб) в реестре.
pub const AWG_CHANNEL_ID: &str = "__awg__";

/// Id канала Proton-over-AWG (Proton WG поверх AWG-туннеля, loc=NL) в реестре.
pub const PAWG_CHANNEL_ID: &str = "__pawg__";

/// Id канала Psiphon (aether sidecar, резерв §9) в реестре.
pub const PSIPHON_CHANNEL_ID: &str = "__psiphon__";

/// Имя канала по id записи (file) — для честного статуса и логов.
fn entry_name_by_file(reg: &Value, file_id: &str) -> Option<String> {
    reg["profiles"].as_array()?.iter()
        .find(|p| p["file"].as_str() == Some(file_id))
        .and_then(|p| p["name"].as_str())
        .map(|s| s.to_string())
}

fn write_registry(v: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    std::fs::write(registry_file(), text)
        .map_err(|e| format!("не записать {}: {}", registry_file().display(), e))
}

/// Реестр для фронта: приватный `url` подписки (токен) наружу не отдаётся.
/// `can_refresh` — SSOT-признак кнопки «Обновить»: только подписка по ссылке
/// с непустым URL (у `type:"uri"` сети нет — обновлять нечего).
fn public_registry(mut reg: Value) -> Value {
    if let Some(arr) = reg["profiles"].as_array_mut() {
        for p in arr.iter_mut() {
            let is_sub = p.get("type").and_then(|v| v.as_str()) == Some("subscription");
            let has_url = p
                .get("url")
                .and_then(|v| v.as_str())
                .map(|u| !u.trim().is_empty())
                .unwrap_or(false);
            if let Some(obj) = p.as_object_mut() {
                obj.insert("can_refresh".into(), json!(is_sub && has_url));
                if is_sub {
                    obj.remove("url");
                }
            }
        }
    }
    reg
}

/// Список платных профилей для фронта (реестр без приватного URL подписок).
pub fn paid_profiles_list() -> Value {
    public_registry(read_registry())
}

/// Безопасное имя файла профиля: из стема исходника, только [a-z0-9_-].
/// Пустой результат → «profile».
fn sanitize_profile_file(stem: &str) -> String {
    let s: String = stem
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-' || *c == '_')
        .collect();
    let s = s.trim_matches('-').to_string();
    if s.is_empty() { "profile".to_string() } else { s }
}

/// Канонические имена платных YAML-каналов (21.11.26: имя канала = метод,
/// переименование руками убрано): «Платная подписка», дубль → «Платная
/// подписка 2» по порядку реестра. Идемпотентно, вызывается из ensure —
/// юзерские имена не переживают запуск.
/// Единственный yaml-профиль реестра — кандидат на автовыбор платного канала
/// (редизайн 08.12.26 завёл channels.json с пустым paid_profile и не засеял
/// его из старого реестра: профиль есть, а карточка «Платный» пуста).
fn single_paid_yaml(reg: &Value) -> Option<String> {
    let mut found: Vec<String> = Vec::new();
    if let Some(profiles) = reg["profiles"].as_array() {
        for p in profiles {
            if let Some(f) = p["file"].as_str() {
                if !f.starts_with("__") && (f.ends_with(".yaml") || f.ends_with(".yml")) {
                    found.push(f.to_string());
                }
            }
        }
    }
    if found.len() == 1 { found.into_iter().next() } else { None }
}

/// Если yaml в реестре ровно один, а привязки paid нет — засеять её этим
/// файлом (v2: ячейка paid с config.paid_profile; нет ячейки — создаём её).
/// Существующие привязки не трогаем.
fn paid_profile_seed_single_selection() {
    let Some(file) = single_paid_yaml(&read_registry()) else {
        return;
    };
    let st = crate::channels::load_state();
    let paid_ids: Vec<String> = crate::channels::instance_ids(&st)
        .into_iter()
        .filter(|id| {
            crate::channels::instance_kind_in(&st, id).as_deref() == Some(crate::channels::PAID)
        })
        .collect();
    if paid_ids.is_empty() {
        let _ = crate::channels::add_instance(
            crate::channels::PAID,
            crate::channels::title_of(crate::channels::PAID),
            json!({ "paid_profile": file }),
        );
        return;
    }
    for id in paid_ids {
        if crate::channels::instance_config_in(&st, &id, "paid_profile")
            .trim()
            .is_empty()
        {
            let _ = crate::channels::bind_config(&id, "paid_profile", &file);
            return;
        }
    }
}

pub fn paid_names_canonicalize(app: &AppHandle) {
    let mut reg = read_registry();
    let mut n = 0u32;
    let mut changed = false;
    if let Some(profiles) = reg["profiles"].as_array_mut() {
        for p in profiles.iter_mut() {
            // Подписки (type: "subscription") и URI-каналы (type: "uri")
            // сохраняют своё имя/тип — их переименование делает пользователь.
            if matches!(
                p.get("type").and_then(|v| v.as_str()),
                Some("subscription") | Some("uri")
            ) {
                continue;
            }
            // Платные — записи с файловым id (не «__…»). У старых миграций
            // type может отсутствовать (смоук 21.11: paid_source остался без
            // канона) — критерий по id, не по type.
            let is_paid = p["file"].as_str()
                .map(|f| !f.starts_with("__") && (f.ends_with(".yaml") || f.ends_with(".yml")))
                .unwrap_or(false);
            if is_paid {
                // Legacy-миграции могли не записать type (paid_source без type
                // молча выпадал из UI-фильтра e.type === "yaml").
                if p.get("type").and_then(|v| v.as_str()) != Some("yaml") {
                    p["type"] = json!("yaml");
                    changed = true;
                }
                n += 1;
                let canon = if n == 1 {
                    String::from("Платная подписка")
                } else {
                    format!("Платная подписка {}", n)
                };
                if p["name"].as_str() != Some(&canon) {
                    p["name"] = json!(canon);
                    changed = true;
                }
            }
        }
    }
    if changed {
        let _ = write_registry(&reg);
        emit_log(app, "Имена платных каналов приведены к канону метода («Платная подписка»).".into());
    }
}

/// Добавление канала юзера: копия YAML-профиля в AppData (личное не должно
/// зависеть от внешнего пути — юзер может удалить исходник), лёгкая валидация
/// «это похоже на профиль clash/mihomo», регистрация в реестре. ИМЯ канала —
/// канон метода (21.11.26: переименование руками убрано, имя задаёт код).
pub fn paid_profile_add(src: &str, app: &AppHandle) -> Result<Value, String> {
    let text = std::fs::read_to_string(src)
        .map_err(|e| format!("не прочитать {}: {}", src, e))?;
    let looks_like_profile = ["proxies:", "proxy-providers:", "proxy-groups:"]
        .iter()
        .any(|k| text.contains(k));
    if !looks_like_profile {
        return Err(String::from(
            "Файл не похож на профиль mihomo/clash: нет секций proxies / proxy-providers / proxy-groups",
        ));
    }
    let stem = std::path::Path::new(src)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("profile");
    // Имя канала — канон метода: «Платная подписка», при существующих
    // платных — следующий свободный номер (счётчик по реестру).
    let display_name = {
        let reg = read_registry();
        let existing: Vec<String> = reg["profiles"].as_array()
            .map(|arr| arr.iter().filter_map(|p| p["name"].as_str().map(String::from)).collect())
            .unwrap_or_default();
        let base = String::from("Платная подписка");
        if !existing.contains(&base) {
            base
        } else {
            let mut n = 2u32;
            while existing.contains(&format!("{} {}", base, n)) { n += 1; }
            format!("{} {}", base, n)
        }
    };
    let base = sanitize_profile_file(stem);

    let dir = profiles_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
    let mut file = String::new();
    for attempt in 0.. {
        file = if attempt == 0 {
            format!("{}.yaml", base)
        } else {
            format!("{}_{}.yaml", base, attempt + 1)
        };
        if !dir.join(&file).exists() {
            break;
        }
    }
    let dst = dir.join(&file);
    std::fs::write(&dst, &text).map_err(|e| format!("не записать {}: {}", dst.display(), e))?;

    let mut reg = read_registry();
    if let Some(arr) = reg["profiles"].as_array_mut() {
        arr.push(json!({
            "name": display_name,
            "file": file,
            "type": "yaml",
            "added": chrono_now_str(),
            "added_ts": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            "size": text.len(),
        }));
    }
    let was_empty = reg["active"].as_str().unwrap_or("").is_empty();
    if was_empty {
        reg["active"] = json!(file);
    }
    write_registry(&reg)?;
    emit_log(app, format!("Канал «{}» добавлен{}.", display_name,
        if was_empty { " и сделан активным" } else { "" }));
    Ok(public_registry(reg))
}

/// Удаление канала по его id (имени файла в реестре): файл + запись. Если
/// удалили активный — активным честно становится первый оставшийся (или никого).
pub fn paid_profile_delete(file_id: &str, app: &AppHandle) -> Result<Value, String> {
    // Защита мульти-ячеек: профиль, привязанный к живой/настроенной ячейке,
    // не удаляем — иначе ячейка станет мёртвой без явного решения юзера.
    let used = crate::channels::instances_using_paid_profile(file_id);
    if !used.is_empty() {
        return Err(format!(
            "профиль используется ячейками: {} — отвяжи их (смени профиль или удали ячейки)",
            used.join(", ")
        ));
    }
    let reg = read_registry();
    let profiles = reg["profiles"].as_array().ok_or("Реестр каналов повреждён")?;
    let found = profiles.iter()
        .find(|p| p["file"].as_str() == Some(file_id))
        .ok_or_else(|| format!("Канал «{}» не найден в списке", file_id))?;
    let gone_file = found["file"].as_str().unwrap_or("").to_string();
    let gone_name = found["name"].as_str().unwrap_or("").to_string();
    let active = reg["active"].as_str().unwrap_or("").to_string();

    let mut reg = reg;
    let profiles = reg["profiles"].as_array_mut().ok_or("Реестр каналов повреждён")?;
    profiles.retain(|p| p["file"].as_str() != Some(file_id));
    // Файл удалённого — в мусор (личные данные юзера не должны переживать его выбор).
    let _ = std::fs::remove_file(profiles_dir().join(&gone_file));
    // Активный удалён? → первый оставшийся, иначе пусто.
    if active == gone_file {
        reg["active"] = json!(profiles.first().and_then(|p| p["file"].as_str()).unwrap_or(""));
    }
    write_registry(&reg)?;
    emit_log(app, format!("Канал «{}» удалён.", gone_name));
    Ok(public_registry(reg))
}

// ===================== Подписки по ссылке (HAPP / URI / YAML) =====================
// Личная ссылка подписки содержит токен/учётку: в логи и ошибки попадает
// только маскированный вид (схема+хост), полный URL живёт лишь в реестре
// AppData. Сеть/валидация — здесь, чистый парсер — в subscription.rs.

const SUBSCRIPTION_MAX_BYTES: u64 = 5 * 1024 * 1024;
const SUBSCRIPTION_TIMEOUT_SECS: u64 = 30;

/// Маскированный вид URL подписки для логов/статусов: только схема и хост.
pub fn mask_subscription_url(raw: &str) -> String {
    match url::Url::parse(raw.trim()) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("?");
            let port = u.port().map(|p| format!(":{}", p)).unwrap_or_default();
            format!("{}://{}{}/…", u.scheme(), host, port)
        }
        Err(_) => String::from("<некорректный URL>"),
    }
}

/// Проверка ссылки до сетевого запроса: только http/https и непустой хост.
pub fn validate_subscription_url(raw: &str) -> Result<url::Url, String> {
    let u = url::Url::parse(raw.trim())
        .map_err(|e| format!("ссылка подписки некорректна: {}", e))?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return Err(format!(
            "поддерживаются только http/https-ссылки, получено «{}»{}",
            u.scheme(),
            if u.scheme() == "happ" {
                " (зашифрованную happ://crypt… ссылку вставляй как есть — она расшифруется при добавлении)"
            } else {
                ""
            }
        ));
    }
    if u.host_str().map(|h| h.is_empty()).unwrap_or(true) {
        return Err(String::from("в ссылке подписки нет хоста"));
    }
    Ok(u)
}

/// Текст ошибки скачивания подписки: полная цепочка source (reqwest Display
/// показывает только «error sending request»), а сырой URL вырезается
/// (`replace(raw_url, masked)`) — иначе токен подписки утекает в лог/отчёт
/// (инцидент 22.12.26).
fn fetch_error_text(raw_url: &str, masked: &str, e: reqwest::Error) -> String {
    let base = e.without_url();
    let mut parts: Vec<String> = vec![base.to_string()];
    let mut src = std::error::Error::source(&base);
    while let Some(s) = src {
        let t = s.to_string();
        if !t.is_empty() && !parts.iter().any(|p| p == &t) {
            parts.push(t);
        }
        src = s.source();
    }
    let mut detail = parts.join(": ");
    if !raw_url.is_empty() {
        detail = detail.replace(raw_url, masked);
    }
    // Подстраховка: query-часть токена не должна утечь даже в составе
    // сообщения, если кто-то из слоёв вставил URL в ином виде.
    if let Some(q) = raw_url.split_once('?').map(|(_, q)| q) {
        if q.len() >= 6 {
            detail = detail.replace(q, "…");
        }
    }
    format!("не скачать подписку {}: {}", masked, detail)
}

/// Транспорт скачивания подписки (22-ответ, B2): сначала напрямую, затем —
/// только при транспортной ошибке/403/451 — через живой канал.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchTransport {
    Direct,
    /// Живой канал: id ячейки, локальный порт, socks5h (DPI) или http (mihomo).
    Channel { id: String, port: u16, socks: bool },
}

impl FetchTransport {
    fn label(&self) -> String {
        match self {
            FetchTransport::Direct => String::from("напрямую"),
            FetchTransport::Channel { id, .. } => {
                format!("через канал «{}»", crate::channels::instance_name(id))
            }
        }
    }
}

/// Хост — локальный/приватный? Такой адрес не гоняем через сторонние каналы.
fn host_is_local_or_private(host: &str) -> bool {
    let h = host.trim_matches(['[', ']']).to_ascii_lowercase();
    if h == "localhost" || h.ends_with(".localhost") {
        return true;
    }
    match h.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
        Err(_) => false,
    }
}

/// Порядок каналов-фолбэков (детерминированный): платный → WG → PAWG → WARP →
/// AWG → DPI → Psiphon.
const FETCH_KIND_ORDER: [&str; 7] = [
    crate::channels::PAID,
    crate::channels::WG,
    crate::channels::PAWG,
    crate::channels::WARP,
    crate::channels::AWG,
    crate::channels::DPI,
    crate::channels::PSIPHON,
];

/// Максимум фолбэк-каналов после Direct (иначе fetch висит минутами).
const FETCH_MAX_CHANNELS: usize = 3;

/// Чистое ядро выбора транспортов (тестируется без живого состояния).
/// `live` — (id, kind, paid_profile, порт) живых mihomo-инстансов; `dpi_port` —
/// живой bound-порт DPI-канала (None = DPI не поднят).
fn candidates_core(
    target: &url::Url,
    live: &[(String, String, String, u16)],
    dpi_port: Option<u16>,
    exclude_profile_file: Option<&str>,
) -> Vec<FetchTransport> {
    let mut out = vec![FetchTransport::Direct];
    let host = target.host_str().unwrap_or("");
    // Локальный адрес или незашифрованный http (URL с токеном!) — только Direct.
    if host_is_local_or_private(host) || target.scheme() != "https" {
        return out;
    }
    for kind in FETCH_KIND_ORDER {
        if out.len() > FETCH_MAX_CHANNELS {
            break;
        }
        if kind == crate::channels::DPI {
            if let Some(port) = dpi_port {
                out.push(FetchTransport::Channel {
                    id: String::from(crate::channels::DPI),
                    port,
                    socks: true,
                });
            }
            continue;
        }
        for (id, k, paid_profile, port) in live {
            if k != kind {
                continue;
            }
            // Само-петля при refresh: ячейка, привязанная к обновляемому профилю,
            // качает подписку через конфиг, который мы и перезаписываем.
            if kind == crate::channels::PAID
                && exclude_profile_file.is_some_and(|f| !f.is_empty() && paid_profile == f)
            {
                continue;
            }
            out.push(FetchTransport::Channel { id: id.clone(), port: *port, socks: false });
        }
    }
    out.truncate(FETCH_MAX_CHANNELS + 1);
    out
}

/// Транспорты скачивания подписки по текущему живому состоянию каналов.
pub fn subscription_proxy_candidates(
    target: &url::Url,
    exclude_profile_file: Option<&str>,
) -> Vec<FetchTransport> {
    let st = crate::channels::load_state();
    let live: Vec<(String, String, String, u16)> = live_instance_ids()
        .into_iter()
        .filter_map(|id| {
            let kind = crate::channels::instance_kind_in(&st, &id)?;
            let paid = crate::channels::instance_config_in(&st, &id, "paid_profile");
            let port = instance_port(&id)?;
            Some((id, kind, paid, port))
        })
        .collect();
    let dpi_port = {
        let s = crate::dpi_channel::status_json();
        if s["running"].as_bool().unwrap_or(false) {
            s["bound_port"].as_u64().map(|p| p as u16)
        } else {
            None
        }
    };
    candidates_core(target, &live, dpi_port, exclude_profile_file)
}

/// Почему попытку стоит повторить через другой транспорт.
enum FetchFailure {
    /// Транспортная ошибка (connect/timeout/TLS/DNS/reset) или 403/451.
    Transport(String),
    /// 401/404/5xx, лимит размера, расшифровка — по каналам гонять бессмысленно.
    Fatal(String),
}

/// Одна попытка скачивания через конкретный транспорт.
fn fetch_subscription_once(
    raw_url: &str,
    u: &url::Url,
    transport: &FetchTransport,
) -> Result<String, FetchFailure> {
    let masked = mask_subscription_url(raw_url);
    let mut builder = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(SUBSCRIPTION_TIMEOUT_SECS))
        .connect_timeout(std::time::Duration::from_secs(10))
        .user_agent("HAPP/2.14.0");
    builder = match transport {
        FetchTransport::Direct => builder.no_proxy(),
        FetchTransport::Channel { port, socks, .. } => {
            let proxy_url = if *socks {
                format!("socks5h://127.0.0.1:{}", port)
            } else {
                format!("http://127.0.0.1:{}", port)
            };
            let proxy = reqwest::Proxy::all(&proxy_url)
                .map_err(|e| FetchFailure::Transport(format!("прокси {}: {}", proxy_url, e)))?;
            builder.proxy(proxy)
        }
    };
    let client = builder
        .build()
        .map_err(|e| FetchFailure::Fatal(format!("не создать HTTP-клиент: {}", e)))?;
    let key_param: Option<String> = u
        .query_pairs()
        .find(|(k, _)| k == "key")
        .map(|(_, v)| v.into_owned());
    let resp = client
        .get(u.clone())
        .send()
        .map_err(|e| FetchFailure::Transport(fetch_error_text(raw_url, &masked, e)))?;
    let status = resp.status();
    if !status.is_success() {
        let text = format!("подписка {} ответила HTTP {}", masked, status.as_u16());
        // 403/451 — типичный гео-блок панели: пробуем через канал.
        return Err(if matches!(status.as_u16(), 403 | 451) {
            FetchFailure::Transport(text)
        } else {
            FetchFailure::Fatal(text)
        });
    }
    // Заголовок читаем до потребления тела (Encrypt-Tag: base64 GCM-тега).
    let encrypt_tag: Option<String> = resp
        .headers()
        .get("encrypt-tag")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    if let Some(len) = resp.content_length() {
        if len > SUBSCRIPTION_MAX_BYTES {
            return Err(FetchFailure::Fatal(format!(
                "ответ подписки {} слишком большой ({} байт, лимит {})",
                masked, len, SUBSCRIPTION_MAX_BYTES
            )));
        }
    }
    use std::io::Read;
    let mut buf = Vec::new();
    resp.take(SUBSCRIPTION_MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| FetchFailure::Transport(format!("не прочитать ответ подписки {}: {}", masked, e)))?;
    if buf.len() as u64 > SUBSCRIPTION_MAX_BYTES {
        return Err(FetchFailure::Fatal(format!(
            "ответ подписки {} превысил лимит {}",
            masked, SUBSCRIPTION_MAX_BYTES
        )));
    }
    let body =
        String::from_utf8(buf).map_err(|_| FetchFailure::Fatal(format!("ответ подписки {} не в UTF-8", masked)))?;
    match (encrypt_tag, key_param) {
        (Some(tag), Some(key_id)) => crate::happ_crypt::decrypt_body(&key_id, &tag, &body)
            .map_err(|e| FetchFailure::Fatal(format!("не расшифровать зашифрованное тело подписки {}: {}", masked, e))),
        (Some(_), None) => Err(FetchFailure::Fatal(format!(
            "тело подписки {} зашифровано (заголовок Encrypt-Tag), но в ссылке нет параметра key=…",
            masked
        ))),
        (None, _) => Ok(body),
    }
}

/// Скачать тело подписки: Direct первым, затем живые каналы (только при
/// транспортной ошибке/403/451). Тело может быть зашифровано AES-128-GCM
/// (HAPP `Encrypt-Tag` + `?key=keyNN`) — тогда расшифровываем.
fn fetch_subscription(raw_url: &str, exclude_profile_file: Option<&str>) -> Result<String, String> {
    let u = validate_subscription_url(raw_url)?;
    let masked = mask_subscription_url(raw_url);
    let candidates = subscription_proxy_candidates(&u, exclude_profile_file);
    if candidates.len() > 1 {
        log::info!(
            "Подписка {}: порядок транспортов: {}",
            masked,
            candidates
                .iter()
                .map(|t| t.label())
                .collect::<Vec<_>>()
                .join(" → ")
        );
    }
    let mut last: Option<String> = None;
    for (idx, transport) in candidates.iter().enumerate() {
        match fetch_subscription_once(raw_url, &u, transport) {
            Ok(body) => {
                if *transport != FetchTransport::Direct {
                    log::info!("Подписка {} скачана {}", masked, transport.label());
                }
                return Ok(body);
            }
            Err(FetchFailure::Fatal(e)) => return Err(e),
            Err(FetchFailure::Transport(e)) => {
                let has_next = idx + 1 < candidates.len();
                if has_next {
                    log::info!(
                        "Подписка {}: {} не удалось ({}) — пробую следующий транспорт",
                        masked,
                        transport.label(),
                        e
                    );
                } else {
                    log::info!(
                        "Подписка {}: {} не удалось ({}); других транспортов нет",
                        masked,
                        transport.label(),
                        e
                    );
                }
                last = Some(e);
            }
        }
    }
    match last {
        Some(e) => {
            // Единственный транспорт Direct (живых каналов нет) — честная
            // подсказка, что делать: подписка обычно блокируется без обхода.
            if candidates.len() == 1 && candidates[0] == FetchTransport::Direct {
                Err(format!(
                    "{} (напрямую недоступно — включи канал и повтори, тогда подписка скачается через него)",
                    e
                ))
            } else {
                Err(e)
            }
        }
        None => Err(format!("не скачать подписку {}: нет доступных транспортов", masked)),
    }
}

/// Валидация профиля реальным ядром `mihomo -t -f <tmp>` до записи в реестр.
fn mihomo_validate_profile(text: &str) -> Result<(), String> {
    let exe = process::runtime_file(MIHOMO_EXE)?;
    let dir = profiles_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
    let tmp = dir.join(format!(".validate_{}.yaml", std::process::id()));
    std::fs::write(&tmp, text)
        .map_err(|e| format!("не записать временный профиль: {}", e))?;
    use std::os::windows::process::CommandExt;
    let out = std::process::Command::new(&exe)
        .args(["-t", "-f"])
        .arg(&tmp)
        .current_dir(&dir)
        .creation_flags(0x08000000)
        .output();
    let _ = std::fs::remove_file(&tmp);
    let out = out.map_err(|e| format!("не запустить {} -t: {}", MIHOMO_EXE, e))?;
    if !out.status.success() {
        let detail = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let detail: String = detail.trim().chars().take(600).collect();
        return Err(format!("mihomo отклонил профиль подписки: {}", detail));
    }
    Ok(())
}

/// Атомарная запись YAML профиля в profiles_dir (tmp → replace).
fn write_profile_atomic(file: &str, text: &str) -> Result<(), String> {
    let dir = profiles_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
    let target = dir.join(file);
    let tmp = dir.join(format!("{}.tmp", file));
    std::fs::write(&tmp, text)
        .map_err(|e| format!("не записать {}: {}", tmp.display(), e))?;
    crate::atomic_file::replace(&tmp, &target).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn subscription_display_name(reg: &Value) -> String {
    let existing: Vec<String> = reg["profiles"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|p| p["name"].as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let base = String::from("Подписка");
    if !existing.contains(&base) {
        base
    } else {
        let mut n = 2u32;
        while existing.contains(&format!("{} {}", base, n)) {
            n += 1;
        }
        format!("{} {}", base, n)
    }
}

fn subscription_unique_file() -> String {
    let dir = profiles_dir();
    for attempt in 0.. {
        let file = if attempt == 0 {
            String::from("subscription.yaml")
        } else {
            format!("subscription_{}.yaml", attempt + 1)
        };
        if !dir.join(&file).exists() {
            return file;
        }
    }
    unreachable!()
}

/// Скачать и разобрать подписку в YAML (с валидацией mihomo -t).
/// `exclude_profile_file` — профиль, который сейчас обновляем (защита от
/// само-петли: ячейка на нём не должна качать подписку через себя).
fn build_subscription_profile(
    raw_url: &str,
    exclude_profile_file: Option<&str>,
) -> Result<(crate::subscription::ProfileBuild, String), String> {
    let body = fetch_subscription(raw_url, exclude_profile_file)?;
    let decoded = crate::subscription::decode_body(&body)?;
    let build = crate::subscription::build_profile(&decoded)?;
    mihomo_validate_profile(&build.yaml)?;
    Ok((build, mask_subscription_url(raw_url)))
}

/// Схемы одиночных/списковых proxy-URI: такой вход уже содержит тело
/// (сеть не нужна) — 22-ответ, B1.
const URI_SCHEMES: [&str; 7] = [
    "vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://",
];

/// Вход — одиночный proxy-URI или список URI (первая непустая строка)?
/// `happ://crypt…` уже расшифрован нормализацией до этой проверки.
fn looks_like_uri_input(input: &str) -> Option<&'static str> {
    let first = input.lines().map(str::trim).find(|l| !l.is_empty())?;
    let lower = first.to_ascii_lowercase();
    URI_SCHEMES.iter().copied().find(|s| lower.starts_with(s))
}

/// Добавить канал по ссылке подписки (HAPP / URI-список / YAML mihomo).
/// Вход нормализуется (`happ_crypt`): `happ://crypt…` расшифровывается,
/// `happ://add/…` разворачивается, ссылка без схемы дополняется `https://`.
/// Одиночный proxy-URI/список URI принимается БЕЗ сети (`type:"uri"`, без
/// фейкового `url`). Для https-подписки в реестр пишется расшифрованный URL —
/// refresh работает без диплинка; в логи/`source` только маскированный вид.
pub fn paid_subscription_add(raw_url: &str, app: &AppHandle) -> Result<Value, String> {
    let trimmed = crate::happ_crypt::normalize_subscription_input(raw_url)?;
    let uri_scheme = looks_like_uri_input(&trimmed);
    let (build, source, entry_type, stored_url) = match uri_scheme {
        Some(scheme) => {
            let decoded = crate::subscription::decode_body(&trimmed)?;
            let build = crate::subscription::build_profile(&decoded)?;
            mihomo_validate_profile(&build.yaml)?;
            // В source — только схема: URI несёт uuid/пароль.
            (build, format!("{}…", scheme), "uri", None)
        }
        None => {
            validate_subscription_url(&trimmed)?;
            let (build, masked) = build_subscription_profile(&trimmed, None)?;
            (build, masked, "subscription", Some(trimmed.clone()))
        }
    };
    let mut reg = read_registry();
    let display_name = subscription_display_name(&reg);
    let file = subscription_unique_file();
    write_profile_atomic(&file, &build.yaml)?;
    let ts = now_unix();
    let added = chrono_now_str();
    if let Some(arr) = reg["profiles"].as_array_mut() {
        let mut entry = json!({
            "name": display_name,
            "file": file,
            "type": entry_type,
            "added": added,
            "added_ts": ts,
            "updated": added,
            "updated_ts": ts,
            "size": build.yaml.len(),
            "nodes": build.nodes,
            "warnings": build.warnings,
            "source": source,
        });
        if let Some(url) = stored_url {
            entry["url"] = json!(url);
        }
        arr.push(entry);
    }
    let was_empty = reg["active"].as_str().unwrap_or("").is_empty();
    if was_empty {
        reg["active"] = json!(file);
    }
    write_registry(&reg)?;
    emit_log(
        app,
        format!(
            "Канал «{}» добавлен {} (узлов: {}{}).",
            display_name,
            if entry_type == "uri" {
                format!("из URI-ссылки {}", source)
            } else {
                format!("по ссылке {}", source)
            },
            build.nodes,
            if build.warnings.is_empty() {
                String::new()
            } else {
                format!(", предупреждений: {}", build.warnings.len())
            }
        ),
    );
    for w in &build.warnings {
        emit_log(app, format!("Подписка «{}»: пропущено — {}", display_name, w));
    }
    Ok(public_registry(reg))
}

/// Обновить существующую подписку: перекачать, перегенерировать, атомарно
/// заменить файл (живой канал не трогаем — новый профиль подхватится при
/// следующем запуске канала). Выбор/имя/активность сохраняются.
pub fn paid_subscription_refresh(file_id: &str, app: &AppHandle) -> Result<Value, String> {
    let mut reg = read_registry();
    let (name, url) = {
        let entry = reg["profiles"]
            .as_array()
            .and_then(|arr| arr.iter().find(|p| p["file"].as_str() == Some(file_id)))
            .ok_or_else(|| format!("Канал «{}» не найден в списке", file_id))?;
        if entry["type"].as_str() == Some("uri") {
            return Err(format!(
                "Канал «{}» добавлен из URI-ссылки — обновлять нечего (сети у него нет)",
                file_id
            ));
        }
        if entry["type"].as_str() != Some("subscription") {
            return Err(format!("Канал «{}» не является подпиской по ссылке", file_id));
        }
        let url = entry["url"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| String::from("у записи подписки не сохранена ссылка"))?
            .to_string();
        let name = entry["name"].as_str().unwrap_or(file_id).to_string();
        (name, url)
    };
    // Записанные ранее URL — https, но нормализация идемпотентна и подстрахует
    // записи, сохранённые до появления happ://-поддержки.
    let url = crate::happ_crypt::normalize_subscription_input(&url)?;
    let (build, masked) = build_subscription_profile(&url, Some(file_id))?;
    write_profile_atomic(file_id, &build.yaml)?;
    let ts = now_unix();
    let updated = chrono_now_str();
    if let Some(arr) = reg["profiles"].as_array_mut() {
        if let Some(entry) = arr.iter_mut().find(|p| p["file"].as_str() == Some(file_id)) {
            entry["size"] = json!(build.yaml.len());
            entry["nodes"] = json!(build.nodes);
            entry["warnings"] = json!(build.warnings);
            entry["source"] = json!(masked);
            entry["updated"] = json!(updated);
            entry["updated_ts"] = json!(ts);
        }
    }
    write_registry(&reg)?;
    emit_log(
        app,
        format!(
            "Подписка «{}» обновлена ({}, узлов: {}{}).",
            name,
            masked,
            build.nodes,
            if build.warnings.is_empty() {
                String::new()
            } else {
                format!(", предупреждений: {}", build.warnings.len())
            }
        ),
    );
    for w in &build.warnings {
        emit_log(app, format!("Подписка «{}»: пропущено — {}", name, w));
    }
    Ok(public_registry(reg))
}

/// Синхронизация WG-записи в реестре каналов: креды глобальные, канал один —
/// запись с file = WG_CHANNEL_ID. Есть (по file) → обновить имя; нет → добавить.
/// Активный канал не трогаем: импорт кредов сам по себе не переключает канал.
/// Канон имени WG-канала (28.11.26): имя = реальный метод. Старое имя
/// «WireGuard через паблик Xray/V2Ray» врёт — публичные такси больше НЕ
/// участвуют: канал = Proton WireGuard через прямой WARP MASQUE (PMASQUE).
/// Провайдер кредов не вшивается в имя — у любого юзера свой .conf;
/// страну выхода показывает «Тест каналов».
pub const WG_CHANNEL_NAME: &str = "WG через WARP MASQUE (PMASQUE)";

pub fn wg_channel_sync(app: &AppHandle) -> Result<Value, String> {
    let mut reg = read_registry();
    let display = WG_CHANNEL_NAME;
    let profiles = reg["profiles"].as_array_mut().ok_or("Реестр каналов повреждён")?;
    if let Some(entry) = profiles.iter_mut().find(|p| p["file"].as_str() == Some(WG_CHANNEL_ID)) {
        entry["name"] = json!(display);
    } else {
        profiles.push(json!({
            "name": display,
            "file": WG_CHANNEL_ID,
            "type": "wg",
            "added": chrono_now_str(),
            "added_ts": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            "size": 0,
        }));
    }
    write_registry(&reg)?;
    emit_log(app, format!("Канал «{}» (WireGuard) готов к включению.", display));
    Ok(reg)
}

/// Удаление WG-записи из реестра (при сбросе кредов). Активный «__wg__»?
/// → первый оставшийся канал, иначе пусто.
pub fn wg_channel_remove(app: &AppHandle) -> Result<Value, String> {
    let mut reg = read_registry();
    let active = reg["active"].as_str().unwrap_or("").to_string();
    if let Some(profiles) = reg["profiles"].as_array_mut() {
        profiles.retain(|p| p["file"].as_str() != Some(WG_CHANNEL_ID));
    }
    if active == WG_CHANNEL_ID {
        let first = reg["profiles"].as_array()
            .and_then(|a| a.first())
            .and_then(|p| p["file"].as_str())
            .unwrap_or("")
            .to_string();
        reg["active"] = json!(first);
    }
    write_registry(&reg)?;
    emit_log(app, "WG-канал убран из списка каналов.".into());
    Ok(reg)
}

/// Синхронизация WARP-записи в реестре каналов (Этап B): учётка глобальная —
/// запись одна, file = WARP_CHANNEL_ID, type = "warp". Имя фиксированное:
/// учётка анонимная и одна — переименовывать нечего (в отличие от платных).
pub fn warp_channel_sync(app: &AppHandle) -> Result<Value, String> {
    let mut reg = read_registry();
    let display = String::from("WARP (Cloudflare)");
    let profiles = reg["profiles"].as_array_mut().ok_or("Реестр каналов повреждён")?;
    if let Some(entry) = profiles.iter_mut().find(|p| p["file"].as_str() == Some(WARP_CHANNEL_ID)) {
        entry["name"] = json!(display);
    } else {
        profiles.push(json!({
            "name": display,
            "file": WARP_CHANNEL_ID,
            "type": "warp",
            "added": chrono_now_str(),
            "added_ts": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            "size": 0,
        }));
    }
    write_registry(&reg)?;
    emit_log(app, format!("Канал «{}» готов к включению.", display));
    Ok(reg)
}

/// Синхронизация «специальных» каналов (AWG / Proton-over-AWG / Psiphon) с
/// реестром: запись есть ⇔ есть данные (AWG-учётка / учётка+креды Proton /
/// Psiphon всегда — недостающие данные дают честную ошибку в channel_set).
/// Вызывается из ensure_proxy_files при каждом запуске и после регистрации/сброса AWG.
pub fn special_channels_sync(app: &AppHandle) {
    let has_awg = crate::awg::has_account();
    let rows: [(&str, &str, &str, bool); 3] = [
        (AWG_CHANNEL_ID, "WARP AWG", "awg", has_awg),
        (
            PAWG_CHANNEL_ID,
            "AWG Proton WARP",
            "pawg",
            has_awg && crate::reserve::load_creds().is_some(),
        ),
        (PSIPHON_CHANNEL_ID, "Psiphon", "psiphon", true),
    ];
    let mut reg = read_registry();
    if let Some(profiles) = reg["profiles"].as_array_mut() {
        for (id, name, ctype, want) in rows {
            if want {
                if let Some(entry) = profiles.iter_mut().find(|p| p["file"].as_str() == Some(id)) {
                    entry["name"] = json!(name);
                } else {
                    profiles.push(json!({
                        "name": name,
                        "file": id,
                        "type": ctype,
                        "added": chrono_now_str(),
                        "added_ts": std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0),
                        "size": 0,
                    }));
                    emit_log(app, format!("Канал «{}» добавлен в селектор (стабильность не подтверждена — §9).", name));
                }
            } else if profiles.iter().any(|p| p["file"].as_str() == Some(id)) {
                profiles.retain(|p| p["file"].as_str() != Some(id));
                emit_log(app, format!("Канал «{}» убран из селектора (данных не хватает).", name));
            }
        }
        let _ = write_registry(&reg);
    }
}

/// Единый идемпотентный reconciler встроенных каналов (баги №1+№5, ревью спеца
/// 24.11.26). Читает ФАКТИЧЕСКОЕ состояние на диске и приводит реестр + конфиги
/// в соответствие. Заменяет разрозненные `special_channels_sync` + `wg_channel_sync`
/// + `warp_channel_sync` в точках мутаций — чтобы следующий хендлер не забыл
/// ресинк (корень бага №1: `wg_creds_import` не ресинкал pawg).
///
/// Инварианты:
/// - pawg ⇔ `has_awg && load_creds().is_some()`; при генерации конфига ошибка
///   логируется, битый pawg НЕ добавляется в реестр.
/// - Psiphon — всегда в реестре (как сейчас), но `psiphon_profile.yaml`
///   генерится только при `has_warp_account()`.
/// - WG ⇔ `has_wg_creds()`, WARP ⇔ `has_warp_account()`, AWG ⇔ `has_account()`.
/// - При удалении активного канала → `active` = первый оставшийся.
/// - Ошибки не роняют (как `special_channels_sync` — `let _ = write_registry`).
pub fn reconcile_builtin_channels(app: &AppHandle) {
    let has_warp = crate::warp::has_warp_account();
    let has_awg = crate::awg::has_account();
    let has_wg = crate::reserve::has_wg_creds();
    let pawg_possible = has_awg && crate::reserve::load_creds().is_some();

    // pawg: конфиг генерим ТОЛЬКО если возможен; иначе удаляем осиротевший.
    if pawg_possible {
        if let Err(e) = crate::awg_config::generate_pawg_config() {
            emit_log(app, format!("[PAWG] генерация pawg_profile.yaml не удалась: {}", e));
            // Не добавляем pawg в реестр с битым конфигом — honest fail.
        }
    } else {
        let orphan = proxy_dir().join("pawg_profile.yaml");
        if orphan.exists() {
            let _ = std::fs::remove_file(&orphan);
            emit_log(app, "PAWG: pawg_profile.yaml удалён (нет AWG-учётки или WG-кредов).".into());
        }
    }

    // AWG: конфиг генерим если есть учётка.
    if has_awg {
        if let Err(e) = crate::awg_config::generate_awg_config() {
            emit_log(app, format!("[AWG] генерация awg_profile.yaml не удалась: {}", e));
        }
    }

    // Psiphon: конфиг генерим если есть WARP-учётка (Psiphon ходит через WARP).
    if has_warp {
        if let Err(e) = crate::psiphon::generate_psiphon_config() {
            emit_log(app, format!("[PSIPHON] генерация psiphon_profile.yaml не удалась: {}", e));
        }
    }

    // Реестр: единый find-or-push/retain для всех встроенных каналов.
    // Порядок: WG, WARP, AWG, pawg, Psiphon, DPI — как в UI.
    let rows: [(&str, &str, &str, bool); 6] = [
        (WG_CHANNEL_ID, WG_CHANNEL_NAME, "wg", has_wg),
        (WARP_CHANNEL_ID, "WARP (Cloudflare)", "warp", has_warp),
        (AWG_CHANNEL_ID, "WARP AWG", "awg", has_awg),
        (PAWG_CHANNEL_ID, "AWG Proton WARP", "pawg", pawg_possible),
        (PSIPHON_CHANNEL_ID, "Psiphon", "psiphon", true), // всегда в реестре
        // DPI-канал не требует учёток — доступен всегда (§9: метка честности в UI).
        (crate::dpi_channel::DPI_CHANNEL_ID, crate::dpi_channel::DPI_CHANNEL_NAME, "dpi", true),
    ];
    let mut reg = read_registry();
    let active = reg["active"].as_str().unwrap_or("").to_string();
    let mut removed_active = false;
    if let Some(profiles) = reg["profiles"].as_array_mut() {
        for (id, name, ctype, want) in rows {
            let present = profiles.iter().any(|p| p["file"].as_str() == Some(id));
            if want {
                if let Some(entry) = profiles.iter_mut().find(|p| p["file"].as_str() == Some(id)) {
                    entry["name"] = json!(name);
                } else {
                    profiles.push(json!({
                        "name": name,
                        "file": id,
                        "type": ctype,
                        "added": chrono_now_str(),
                        "added_ts": std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0),
                        "size": 0,
                    }));
                    // C (22-ответ): без WARP-учётки WG-канал в селекторе не
                    // включится (PMASQUE) — не обещаем «добавлен», а честно
                    // называем недостающее.
                    if id == WG_CHANNEL_ID && !has_warp {
                        emit_log(app, format!(
                            "WG-креды сохранены; для включения канала «{}» не хватает WARP-учётки (PMASQUE).",
                            name
                        ));
                    } else {
                        emit_log(app, format!("Канал «{}» добавлен в селектор (стабильность не подтверждена — §9).", name));
                    }
                }
            } else if present {
                if active == id { removed_active = true; }
                profiles.retain(|p| p["file"].as_str() != Some(id));
                emit_log(app, format!("Канал «{}» убран из селектора (данных не хватает).", name));
            }
        }
    }
    // Если удалили активный канал → active = первый оставшийся (паттерн
    // wg_channel_remove; special_channels_sync этого не делал — латентный баг).
    if removed_active {
        let first = reg["profiles"].as_array()
            .and_then(|a| a.first())
            .and_then(|p| p["file"].as_str())
            .unwrap_or("")
            .to_string();
        reg["active"] = json!(first);
    }
    let _ = write_registry(&reg);
}

/// Удаление WARP-записи из реестра (при сбросе учётки). Активный «__warp__»?
/// → первый оставшийся канал, иначе пусто (как wg_channel_remove).
pub fn warp_channel_remove(app: &AppHandle) -> Result<Value, String> {
    let mut reg = read_registry();
    let active = reg["active"].as_str().unwrap_or("").to_string();
    if let Some(profiles) = reg["profiles"].as_array_mut() {
        profiles.retain(|p| p["file"].as_str() != Some(WARP_CHANNEL_ID));
    }
    if active == WARP_CHANNEL_ID {
        let first = reg["profiles"].as_array()
            .and_then(|a| a.first())
            .and_then(|p| p["file"].as_str())
            .unwrap_or("")
            .to_string();
        reg["active"] = json!(first);
    }
    write_registry(&reg)?;
    emit_log(app, "WARP-канал убран из списка каналов.".into());
    Ok(reg)
}

/// Дата-время «18.11.26 21:45» для реестра (без внешних крейтов).
fn chrono_now_str() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86400;
    // Гражданское время из дней с эпохи (алгоритм Говарда Хиннанта, UTC+0
    // достаточно: дата добавления — справочная метка, не бизнес-логика).
    let z = days as i64 + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let sod = secs % 86400;
    format!("{:02}.{:02}.{} {:02}:{:02}", d, m, y % 100, sod / 3600, (sod % 3600) / 60)
}

/// Ensure-файлы движка (вызывается из init_app при каждом запуске):
/// 1) шаблон запасного и пул нод — жёсткая перезапись из встроенных исходников
///    (контракт владельца, как дефолтные списки config.rs: правки едут релизами);
/// 2) тихая миграция автора: старый paid_source.yaml регистрируется профилем,
///    WG-поля старого reserve_profile.yaml парсятся в wg_creds.json;
/// 3) перегенерация reserve_profile.yaml из ТЕКУЩЕГО шаблона + кредов (если
///    креды есть) — обновления шаблона доезжают до юзера без его действий.
pub fn ensure_proxy_files(app: &AppHandle) -> Result<(), String> {
    let dir = proxy_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
    let writes: &[(&str, &str)] = &[
        ("reserve_template.yaml", include_str!("../defaults/reserve_template.yaml")),
        ("warp_template.yaml", include_str!("../defaults/warp_template.yaml")),
        ("providers/igareck_ss.yaml", include_str!("../defaults/igareck_ss.yaml")),
        ("providers/igareck_vless.yaml", include_str!("../defaults/igareck_vless.yaml")),
    ];
    for (rel, content) in writes {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("не создать {}: {}", parent.display(), e))?;
        }
        std::fs::write(&p, content)
            .map_err(|e| format!("не записать {}: {}", p.display(), e))?;
    }

    // Миграция платного: реестра нет, а paid_source.yaml есть → профиль «NeVPN (импорт)».
    if !registry_file().exists() {
        let old = dir.join("paid_source.yaml");
        if old.exists() {
            let old_str = old.to_string_lossy().to_string();
            if let Err(e) = paid_profile_add(&old_str, app) {
                emit_log(app, format!("Миграция платного профиля не удалась: {}", e));
            } else {
                emit_log(app, "Прежний платный профиль перенесён во вкладку «Канал».".into());
            }
        }
    }

    // Миграция WG-кредов + перегенерация reserve_profile.yaml из текущего шаблона.
    crate::reserve::migrate_existing_creds(app);
    if crate::reserve::has_wg_creds() {
        if let Err(e) = crate::reserve::generate_reserve_config() {
            // Некритично для старта (баг 22.12.26): без WARP-учётки PMASQUE
            // конфиг не генерится честной ошибкой, но init_app обязан идти
            // дальше — иначе усыновление живого winws2 не происходит и DPI
            // навсегда блокируется «обнаружен другой winws2.exe».
            emit_log(
                app,
                format!(
                    "[WG] резервный конфиг не сгенерирован (канал честно не готов): {}",
                    e
                ),
            );
        }
    }
    // WARP (Этап B): регенерация warp_profile.yaml из ТЕКУЩЕГО шаблона + учётки —
    // обновления шаблона доезжают до юзера без его действий. Без учётки файла
    // быть не должно (сброс удаляет его сам).
    if crate::warp::has_warp_account() {
        if let Err(e) = crate::warp::generate_warp_config() {
            emit_log(app, format!("[WARP] регенерация warp_profile.yaml не удалась: {}", e));
        }
    }
    // Единый reconciler (баги №1+№5, ревью спеца 24.11.26): приводит реестр
    // каналов + генерит pawg/awg/psiphon конфиги по фактическому состоянию на
    // диске. Заменяет разрозненные wg_channel_sync + special_channels_sync +
    // per-channel generators (которые мог забыть следующий хендлер — корень
    // бага №1). Ошибки не роняют запуск — честный лог.
    reconcile_builtin_channels(app);
    // Канонические имена платных (21.11.26: имя = метод, юзерские не выживают).
    paid_names_canonicalize(app);
    paid_profile_seed_single_selection();
    Ok(())
}

/// TCP-живость порта: соединение с коротким таймаутом. Не «HTTP-успех», но
/// для честного статуса процесса этого достаточно (порт занят = процесс жив).
pub(crate) fn port_alive(port: u16) -> bool {
    let addr = format!("127.0.0.1:{}", port);
    match addr.to_socket_addrs().ok().and_then(|mut it| it.next()) {
        Some(sa) => TcpStream::connect_timeout(&sa, Duration::from_millis(700)).is_ok(),
        None => false,
    }
}

/// Честный статус канала для фронта. Мёртвый процесс = не «активен» (§2.2):
/// mode при этом может оставаться «paid», но running=false — честнее зелёного бейджа.
pub fn status() -> serde_json::Value {
    let (mode, has_child, port) = match CHANNEL.lock() {
        Ok(g) => match g.instances.get(&g.primary) {
            // is_alive(&self) — единый Win32 путь: живой процесс, а не факт
            // записи в карте (Adopted без Spawned-Child тоже честно живы).
            Some(i) => (i.mode.clone(), i.proc.is_alive(), i.port),
            None => (String::new(), false, PROXY_PORT),
        },
        Err(_) => (String::from("off"), false, PROXY_PORT),
    };
    // Снимок реестра под локом — и сразу отпускаем: port_alive (TCP-connect
    // с таймаутом) и чтение channels.json обязаны идти ВНЕ CHANNEL-лока
    // (22-ответ), иначе статус N ячеек держит глобальный лок N×timeout.
    let rows: Vec<(String, String, u16, u16, bool)> = match CHANNEL.lock() {
        Ok(g) => g
            .instances
            .iter()
            .map(|(id, i)| {
                (
                    id.clone(),
                    i.mode.clone(),
                    i.port,
                    i.api_port,
                    i.proc.is_alive(),
                )
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    let instances: Vec<Value> = rows
        .into_iter()
        .map(|(id, mode, port, api_port, alive)| {
            json!({
                "id": id,
                "kind": crate::channels::instance_kind(&id).unwrap_or_default(),
                "name": crate::channels::instance_name(&id),
                "mode": mode,
                "port": port,
                "api_port": api_port,
                "running": alive && port_alive(port),
            })
        })
        .collect();
    let port_alive = port_alive(port);
    // Человеческое имя канала из реестра юзера (id файла / «__wg__» → имя,
    // заданное юзером); «off» и незнакомый id — честная пустота.
    let mode_name = if mode.is_empty() {
        String::new()
    } else if let Some(iid) = mode.strip_prefix("inst:") {
        crate::channels::instance_name(iid)
    } else {
        entry_name_by_file(&read_registry(), &mode).unwrap_or_else(|| mode.clone())
    };
    let (hijack, hijack_detail) = hijack_check();
    // PAC-подхват браузеров (Этап A, 19.11.26): на что настроен системный
    // PAC, чтобы UI честно показывал «браузеры подхвачены / нет».
    let pac_url = crate::pac_server::pac_configured();
    let pac_on = pac_url.as_deref() == Some(crate::pac_server::PAC_URL);
    // DPI не имеет mihomo instance, поэтому его primary-mode восстанавливаем
    // только из принадлежащего нами scoped winws. До SOCKS-ready это не доказательство listener;
    // полноценные desired/bound/pаckets поля добавляет DpiRuntime.
    let dpi_status = crate::dpi_channel::status_json();
    let dpi_running = dpi_status.get("running").and_then(|v| v.as_bool()).unwrap_or(false);
    let dpi_scoped = dpi_status.get("transparent")
        .and_then(|v| v.get("winws_scoped")).and_then(|v| v.as_bool()).unwrap_or(false);
    let dpi_phase = dpi_status.get("phase").and_then(|v| v.as_str()).unwrap_or("error");
    let is_dpi = mode == crate::dpi_channel::DPI_CHANNEL_ID || dpi_phase != "disabled";
    let mode = if is_dpi && mode.is_empty() {
        crate::dpi_channel::DPI_CHANNEL_ID.to_string()
    } else {
        mode
    };
    let mode_name = if mode_name.is_empty() && is_dpi {
        crate::dpi_channel::DPI_CHANNEL_NAME.to_string()
    } else {
        mode_name
    };
    json!({
        "mode": if mode.is_empty() { "off".to_string() } else { mode },
        "mode_name": mode_name,
        "running": has_child && port_alive,
        "proxy_alive": port_alive,
        "proxy_port": port,
        // Мульти-инстанс (этап 2): живые каналы списком; primary — «основной».
        "instances": instances,
        // DPI: прокси-порт не используется — UI рисует «выключен», не «мёртв».
        "dpi_mode": is_dpi,
        "dpi_running": dpi_running,
        "dpi_scoped": dpi_scoped,
        "dpi": dpi_status,
        "dpi_note": if is_dpi { crate::dpi_channel::DPI_STATUS_NOTE } else { "" },
        "reserve": crate::reserve::guard_status(),
        // WARP (Этап B): последний trace-гард (warp=on/off, loc) для честного UI.
        "warp": crate::warp::warp_health_json(),
        // §честность: зелёный «порт жив» при перехваченном системном
        // трафике — ложь, поэтому детект перехвата едет рядом с портом.
        "hijack": hijack,
        "hijack_detail": hijack_detail,
        "pac_on": pac_on,
        "pac_url": pac_url.unwrap_or_default(),
    })
}

/// Живой режим канала (in-memory CHANNEL.mode): "off" или id канала, который
/// включён ПРЯМО СЕЙЧАС. Не путать с реестром `active` — тот переживает
/// рестарт (последний выбранный канал), а движок после рестарта не поднят
/// (инцидент 22.11.26: тест каналов решал «активный» по реестру и ложно
/// отдавал «МЁРТВ» для не поднятого боевого порта).
pub fn channel_mode() -> String {
    CHANNEL
        .lock()
        .map(|g| {
            g.instances
                .get(&g.primary)
                .map(|i| i.mode.clone())
                .unwrap_or_default()
        })
        .unwrap_or_default()
}

/// Живые каналы сейчас: id-шники инстансов (мульти-инстанс, этап 2).
/// Релей и фильтр правил сверяются с этим набором, а не с одним primary.
pub fn live_instance_ids() -> Vec<String> {
    CHANNEL
        .lock()
        .map(|g| g.instances.keys().cloned().collect())
        .unwrap_or_default()
}

/// Есть ли живой ПРОКСИ-инстанс (DPI-канал инстанс не создаёт — он не proxy).
pub fn has_live_proxy_instance() -> bool {
    CHANNEL.lock().map(|g| !g.instances.is_empty()).unwrap_or(false)
}

/// API-порт платного инстанса (paid_countries/reserve): если платный не поднят —
/// честно боевой 9097, чтобы методы не падали раньше проверки port_alive.
pub fn paid_api_port() -> u16 {
    match CHANNEL.lock() {
        Ok(g) => g
            .instances
            .get(crate::channels::PAID)
            .map(|i| i.api_port)
            .or_else(|| {
                g.instances
                    .iter()
                    .find(|(id, _)| {
                        crate::channels::instance_kind(id).as_deref()
                            == Some(crate::channels::PAID)
                    })
                    .map(|(_, i)| i.api_port)
            })
            .unwrap_or(API_PORT),
        Err(_) => API_PORT,
    }
}

/// API-порт платной ячейки по id: сначала живой инстанс, потом реестр
/// (порт+1200), иначе каноничный paid_api_port (честный фолбэк как раньше).
pub fn paid_api_port_for(id: &str) -> u16 {
    instance_api_port(id)
        .or_else(|| crate::channels::port_of(id).map(crate::channels::api_port))
        .unwrap_or_else(paid_api_port)
}

fn emit_log(app: &AppHandle, msg: String) {
    let line = format!("[Канал] {}", msg);
    log::info!("{}", line);
    let _ = app.emit("log", line);
}

// ===================== Системный перехват: сторож, мины, честный детект =====================
// Инцидент 19.11.26: системный трафик целиком уходил в чужой fake-ip TUN
// (198.18.0.x — трассировка «1 хоп <1мс»), а наш статус рисовал зелёный
// «порт жив». Наш движок proxy-only (TUN всегда off, DNS на 53 не слушает),
// поэтому ЛЮБОЙ след 198.18.0.0/15 в системе — чужой перехватчик, о котором
// софт обязан говорить прямо (§честность) и предлагать починку.

/// Сторож-служба FlClashX: остановить и отключить, иначе она воскресит
/// sidecar после нашего taskkill (инцидент: воскресла через минуту).
/// Koala GUI при ЯВНОМ запуске юзером включит службу сама — её выбор,
/// а тихого воскресения за нашей спиной больше не будет.
fn stop_koala_watchdog() -> Vec<String> {
    let mut log = Vec::new();
    let stop = Command::new("sc")
        .args(["stop", KOALA_WATCHDOG_SERVICE])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let cfg = Command::new("sc")
        .args(["config", KOALA_WATCHDOG_SERVICE, "start=", "disabled"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    if let (Ok(s), Ok(c)) = (stop, cfg) {
        if c.status.success() {
            log.push(format!(
                "Сторож-служба {} остановлена ({}) и отключена — Koala не воскреснет за нами.",
                KOALA_WATCHDOG_SERVICE,
                if s.status.success() { "была жива" } else { "не была запущена" }
            ));
            thread::sleep(Duration::from_millis(600));
        } else if s.status.success() {
            log.push(format!(
                "Сторож-служба {} остановлена, но отключить не удалось (проверь вручную: sc qc {}).",
                KOALA_WATCHDOG_SERVICE, KOALA_WATCHDOG_SERVICE
            ));
        }
        // Обе команды с ошибкой = службы в системе нет: шум не логируем.
    }
    log
}

/// Маршруты-мины 198.18.0.0/15 в таблице маршрутов Windows: (назначение, маска).
fn fakeip_routes_in_table() -> Vec<(String, String)> {
    let out = match Command::new("route")
        .args(["print", "-4"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => return Vec::new(),
    };
    parse_fakeip_routes(&out)
}

/// Чистый парс вывода route print -4 (тестируемый без живой системы).
/// OEM-кодировка заголовков не важна: парсятся только ASCII-поля IP.
fn parse_fakeip_routes(text: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 2 {
            continue;
        }
        let dest = match f[0].parse::<std::net::Ipv4Addr>() {
            Ok(d) => d,
            Err(_) => continue,
        };
        if f[1].parse::<std::net::Ipv4Addr>().is_err() {
            continue;
        }
        let o = dest.octets();
        // 198.18.0.0/15 (RFC 2544; диапазон fake-ip mihomo/clash 198.18.0.1/16 внутри).
        if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
            found.push((f[0].to_string(), f[1].to_string()));
        }
    }
    found
}

/// Снятие маршрутов-мин из таблицы. DNS-кэш здесь не трогаем — решение
/// за вызывающим (channel_set сбрасывает только при снятых минах, фикс — всегда).
pub fn cleanup_stale_fakeip() -> Vec<String> {
    let mut removed = Vec::new();
    for (dest, mask) in fakeip_routes_in_table() {
        let del = Command::new("route")
            .args(["delete", &dest, "mask", &mask])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if del.map(|o| o.status.success()).unwrap_or(false) {
            removed.push(format!("{}/{}", dest, mask));
        }
    }
    removed
}

/// Сброс DNS-кэша Windows: резолвер мог насвиновать fake-ip-ответами,
/// которые переживут смерть перехватчика (кейс 198.18.0.98 в tracert).
fn flush_dns() {
    let _ = Command::new("ipconfig")
        .args(["/flushdns"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

/// Системный резолв контрольного домена без прокси: Ok(Some(ip)) — резолв
/// отдаёт fake-ip (перехват DNS-слоя); Ok(None) — чисто; Err — не ответил
/// за 3с (это не вердикт перехвата, сеть может быть просто мертва).
fn system_resolve_fakeip() -> Result<Option<String>, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let bad = ("github.com", 0)
            .to_socket_addrs()
            .ok()
            .and_then(|it| {
                it.filter_map(|sa| match sa {
                    std::net::SocketAddr::V4(v4) => Some(*v4.ip()),
                    std::net::SocketAddr::V6(_) => None,
                })
                .find(|ip| {
                    let o = ip.octets();
                    o[0] == 198 && (o[1] == 18 || o[1] == 19)
                })
                .map(|ip| ip.to_string())
            });
        let _ = tx.send(bad);
    });
    match rx.recv_timeout(Duration::from_secs(3)) {
        Ok(res) => Ok(res),
        Err(_) => Err(String::from("системный резолв не ответил за 3с")),
    }
}

/// Детект перехвата с троттлингом: (обнаружен, человеческое пояснение).
/// Перехват = маршруты-мины в 198.18.0.0/15 ИЛИ fake-ip в системном резолве.
fn hijack_check() -> (bool, String) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let last = HIJACK_TS.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < 10 {
        let detail = HIJACK_DETAIL.lock().map(|g| g.clone()).unwrap_or_default();
        return (HIJACK_DETECTED.load(Ordering::Relaxed), detail);
    }
    HIJACK_TS.store(now, Ordering::Relaxed);

    let routes = fakeip_routes_in_table().len();
    let (detected, detail) = match system_resolve_fakeip() {
        Ok(Some(ip)) => (
            true,
            format!(
                "системный резолв отдаёт fake-ip {} (чужой перехватчик){}",
                ip,
                if routes > 0 { format!(", маршрутов-мин: {}", routes) } else { String::new() }
            ),
        ),
        Ok(None) if routes > 0 => (
            true,
            format!("в таблице маршрутов {} мин(ы) 198.18.0.0/15 — остатки чужого TUN", routes),
        ),
        Ok(None) => (false, String::new()),
        Err(e) if routes > 0 => (
            true,
            format!("в таблице маршрутов {} мин(ы) 198.18.0.0/15 — остатки чужого TUN; {}", routes, e),
        ),
        Err(_) => (false, String::new()),
    };
    HIJACK_DETECTED.store(detected, Ordering::Relaxed);
    if let Ok(mut g) = HIJACK_DETAIL.lock() {
        *g = detail.clone();
    }
    (detected, detail)
}

/// Гасим Koala Clash, если она держит канал (taskkill; отсутствие процесса — норма).
/// СНАЧАЛА сторож-служба: без её гашения Koala воскресит sidecar через
/// минуту после taskkill (инцидент 19.11.26) и оставит мины в сети.
fn kill_koala(app: &AppHandle) {
    for line in stop_koala_watchdog() {
        emit_log(app, line);
    }
    let out = Command::new("taskkill")
        .args(["/F", "/IM", KOALA_PROCESS])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    if let Ok(o) = out {
        if o.status.success() {
            emit_log(app, "Koala Clash остановлена — порт 7897 освобождён для канала.".into());
            thread::sleep(Duration::from_millis(800));
        }
    }
}

/// Убиваем ЛЮБОЙ mihomo.exe: наш дочерний handle теряется при рестарте GUI,
/// а сирота продолжает держать 7897 и сорвал бы новый спавн. Наш движок —
/// единственный владелец этого имени процесса в системе (PRP v3). Семантику
/// «по имени» НЕ трогаем (легаси channel_set переключения); записи живут
/// через OwnedProcess::terminate (Adopted умирает по (pid, creation_time),
/// taskkill по имени добивает остальное).
fn kill_mihomo_any() {
    // Sidecar прежнего канала (aether Psiphon) гасим первее ядра — висячий
    // aether держал бы datastore и socks-порт следующего запуска.
    crate::psiphon::stop_sidecar();
    let _ = Command::new("taskkill")
        .args(["/F", "/IM", MIHOMO_EXE])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    // Все инстансы погибли вместе с именем процесса: карта чистится, handle
    // закрывается (зомби-дескриптор не копится).
    if let Ok(mut g) = CHANNEL.lock() {
        for (id, mut inst) in g.instances.drain() {
            inst.proc.terminate();
            crate::proc_own::remove_instance(&id);
        }
        g.primary = String::new();
    }
}

/// Остановка канала (без убийства по имени — только наш процесс). Для «off».
fn stop_channel(app: Option<&AppHandle>) -> bool {
    GUARD_ON.store(false, Ordering::SeqCst);
    crate::reserve::stop_all_guards();
    crate::warp_ops::stop_all_guards();
    crate::warp::WARP_GUARD_ON.store(false, Ordering::SeqCst);
    guard_owner_clear();
    crate::psiphon::stop_sidecar(); // sidecar Psiphon умирает вместе с каналом
    let had_child = if let Ok(mut g) = CHANNEL.lock() {
        let had = !g.instances.is_empty();
        for (id, mut inst) in g.instances.drain() {
            let was_alive = inst.proc.is_alive();
            inst.proc.terminate();
            crate::proc_own::remove_instance(&id);
            if was_alive {
                if let Some(a) = app {
                    emit_log(a, "Процесс mihomo остановлен.".into());
                }
            }
        }
        g.primary = String::new();
        had
    } else {
        false
    };
    had_child
}

/// Выход из приложения (09-ответ Блок 1.1): mihomo-ядра каналов НЕ убиваем —
/// они переживают закрытие GUI, следующая GUI усыновит их при старте. Только
/// останавливаем гарды здоровья (они крутились бы на мёртвую GUI) и фиксируем
/// live_state для усыновления. Исключение — psiphon: aether-sidecar умирает
/// kill-on-close вместе с GUI (TreeChild, psiphon.rs), поэтому mihomo psiphon
/// без sidecar — мёртвый порт; гасим его здесь, чтобы следующая GUI не
/// усыновляла его и не блокировалась на 40с в start_sidecar. Явное «Выключить»
/// канала — это stop_instance/stop_channel, а не этот путь.
pub fn shutdown_for_exit() {
    GUARD_ON.store(false, Ordering::SeqCst);
    crate::reserve::stop_all_guards();
    crate::warp_ops::stop_all_guards();
    crate::warp::WARP_GUARD_ON.store(false, Ordering::SeqCst);
    // Проберы стабильности гасим и дописываем историю на диск (Этап 4).
    crate::stability::stop_all_probers();
    crate::stability::save_now();
    crate::node_stability::save_now();
    guard_owner_clear();
    let mut stopped_psiphon = false;
    if let Ok(mut g) = CHANNEL.lock() {
        if let Some(mut inst) = g.instances.remove(crate::channels::PSIPHON) {
            inst.proc.terminate();
            crate::proc_own::remove_instance(crate::channels::PSIPHON);
            stopped_psiphon = true;
        }
        if g.primary == crate::channels::PSIPHON {
            g.primary = g.instances.keys().next().cloned().unwrap_or_default();
        }
    }
    if stopped_psiphon {
        crate::psiphon::stop_sidecar();
    }
    save_live_state_from_table();
}

/// Порты в тексте конфига: меняются ТОЛЬКО top-level `mixed-port` и
/// `external-controller` (22-ответ). Слепая замена «:7897» переписывала и
/// `proxies[].port: 7897` — порт ноды-сервера, ломая маршрут канала.
/// Строковая правка по ключам верхнего уровня (без YAML-ре-сериализации):
/// комментарии/якоря/порядок ключей юзерского конфига сохраняются байт-в-байт.
fn patch_instance_ports(text: &str, port: u16, api_port: u16) -> String {
    if port == PROXY_PORT && api_port == API_PORT {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + 64);
    let mut seen_mixed = false;
    let mut seen_api = false;
    for line in text.split_inclusive('\n') {
        let eol = if line.ends_with("\r\n") { "\r\n" } else { "\n" };
        let body = line.trim_end_matches(['\r', '\n']);
        let top_level = !body.starts_with(' ') && !body.starts_with('\t');
        let key = body.split(':').next().unwrap_or("").trim();
        if top_level && key == "mixed-port" {
            seen_mixed = true;
            if port != PROXY_PORT {
                out.push_str(&format!("mixed-port: {}{}", port, eol));
                continue;
            }
        }
        if top_level && key == "external-controller" {
            seen_api = true;
            if api_port != API_PORT {
                let host = body
                    .split_once(':')
                    .map(|(_, rest)| rest.trim())
                    .and_then(|addr| addr.rsplit_once(':'))
                    .map(|(h, _)| h.trim())
                    .filter(|h| !h.is_empty())
                    .unwrap_or("127.0.0.1");
                out.push_str(&format!("external-controller: {}:{}{}", host, api_port, eol));
                continue;
            }
        }
        out.push_str(line);
    }
    // Ключа нет в конфиге — добавляем в начало (top-level), иначе инстанс
    // молча сядет на боевой порт и упадёт на bind-конфликте.
    let mut prefix = String::new();
    if port != PROXY_PORT && !seen_mixed {
        prefix.push_str(&format!("mixed-port: {}\n", port));
    }
    if api_port != API_PORT && !seen_api {
        prefix.push_str(&format!("external-controller: 127.0.0.1:{}\n", api_port));
    }
    if prefix.is_empty() {
        out
    } else {
        prefix + &out
    }
}

/// Каталог инстанса: изолированный cache.db и копии провайдеров (mihomo ищет
/// proxy-providers относительно -d). Два ядра на одном -d = конфликт cache.db
/// (bbolt держит эксклюзивную блокировку) — каталог на канал обязателен.
pub(crate) fn instance_dir(id: &str) -> PathBuf {
    proxy_dir().join("instances").join(id)
}

/// Скопировать верхнеуровневые файлы proxy_dir в каталог инстанса (провайдеры,
/// geo-файлы). mtime переносится fs::copy — сравнение размер+дата решает.
fn sync_instance_files(dir: &PathBuf) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
    let src = proxy_dir();
    let entries = std::fs::read_dir(&src).map_err(|e| format!("{}: {}", src.display(), e))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };
        let dst = dir.join(&name);
        let need = match (std::fs::metadata(&dst), std::fs::metadata(&path)) {
            (Ok(a), Ok(b)) => a.len() != b.len() || a.modified().ok() != b.modified().ok(),
            _ => true,
        };
        if need {
            std::fs::copy(&path, &dst)
                .map_err(|e| format!("не копировать {} → {}: {}", path.display(), dst.display(), e))?;
        }
    }
    Ok(())
}

/// Старт mihomo-ИНСТАНСА канала: свой порт, API-порт и каталог. Ребёнок
/// кладётся в карту инстансов по id канала.
fn start_mihomo(
    app: &AppHandle,
    id: &str,
    config_path: &PathBuf,
    port: u16,
    api_port: u16,
) -> Result<(), String> {
    // Runtime-копия (AppData/runtime): боевой mihomo не лочит exe в бандле/
    // папке сборки — запущенный канал не мешает ни пересборке, ни обновлению
    // (инцидент 22.11.26: три случая os error 32 из-за процессов из release/bin).
    let mihomo_path = process::runtime_file(MIHOMO_EXE)?;
    let work_dir = instance_dir(id);
    sync_instance_files(&work_dir)?;

    // Конфиг инстанса: исходник + порты этого инстанса (patch_instance_ports).
    let text = std::fs::read_to_string(config_path)
        .map_err(|e| format!("конфиг {} не прочитан: {}", config_path.display(), e))?;
    let inst_config = work_dir.join("instance.yaml");
    std::fs::write(&inst_config, patch_instance_ports(&text, port, api_port))
        .map_err(|e| format!("не записать {}: {}", inst_config.display(), e))?;

    let mut child = Command::new(&mihomo_path)
        .arg("-d")
        .arg(&work_dir)
        .arg("-f")
        .arg(&inst_config)
        .current_dir(&work_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Ошибка запуска {}: {}", MIHOMO_EXE, e))?;

    emit_log(app, format!("mihomo запущен (PID {}, конфиг {})", child.id(), config_path.display()));

    // stdout/stderr ядра → вкладка «Логи» (§2.5), как у winws.
    let app_out = app.clone();
    if let Some(out) = child.stdout.take() {
        thread::spawn(move || {
            use std::io::{BufRead, BufReader};
            for line in BufReader::new(out).lines().flatten() {
                let _ = app_out.emit("log", format!("[mihomo] {}", line));
            }
        });
    }
    let app_err = app.clone();
    if let Some(err) = child.stderr.take() {
        thread::spawn(move || {
            use std::io::{BufRead, BufReader};
            for line in BufReader::new(err).lines().flatten() {
                let _ = app_err.emit("log", format!("[mihomo ERROR] {}", line));
            }
        });
    }

    // Ожидание порта до 10с: старт ядра <1с, но правило модифицирует провайдеры —
    // запас времени на их загрузку (медленная машина не должна дать ложный отказ).
    let mut up = false;
    for _ in 0..20 {
        if port_alive(port) {
            up = true;
            break;
        }
        // Мёртвый ребёнок дальше ждать бессмысленно — честная ошибка сейчас.
        if let Ok(Some(_)) = child.try_wait() {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
    if !up {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "Порт {} не поднялся за 10с — смотри логи mihomo во вкладке «Логи»",
            port
        ));
    }
    emit_log(app, format!("Канал жив: порт {} принимает соединения.", port));

    if let Ok(mut g) = CHANNEL.lock() {
        // Прежний владелец этого id обязан умереть ДО перезаписи (09 Блок
        // 1.2): иначе старый Adopted/Spawned остался бы сиротой на тех же
        // портах и каталоге -d.
        if let Some(old) = g.instances.get_mut(id) {
            old.proc.terminate();
        }
        let entry = g.instances.entry(id.to_string()).or_insert_with(|| InstanceState {
            proc: OwnedProcess::Adopted { pid: 0, creation_time: 0 },
            mode: String::new(),
            port,
            api_port,
            dir: work_dir.clone(),
        });
        entry.proc = OwnedProcess::Spawned(child);
        entry.port = port;
        entry.api_port = api_port;
        entry.dir = work_dir.clone();
    }
    // Реестр для усыновления следующей GUI (09 Блок 1.3): mode ставит
    // set_primary вызывающая сторона; здесь — процесс+порты, без mode
    // усыновление само подставит paid_profile/__<id>__ ниже.
    ensure_exit_watcher(app);
    save_live_state_from_table();
    Ok(())
}

/// Чистый патч строк yaml-профиля (тестируемый без ФС; инвариант proxy-only).
/// 1) TUN off: в tun-блоке (от `tun:` до следующего ключа первого уровня)
///    `enable: true` с ЛЮБЫМ отступом → `enable: false` (старый матч через
///    trim_end() не снимал ведущий отступ — матч не срабатывал никогда, TUN
///    поднимался на yaml-каналах: весь трафик системы уходил в наш mihomo
///    через TUN + auto-route + dns-hijack any:53, инцидент 19.11.26); если
///    enable в блоке нет вообще — вставляется `enable: false` сразу после
///    `tun:` (гарантия инварианта); flow-style `tun: {enable: true, ...}` —
///    замена прямо в строке. dns.enable, sniffer.enable и прочие enable вне
///    блока не задеваются.
/// 2) Порты НЕ трогает: их вписывает generate_paid_config (замена/вставка
///    после log-level) — иначе они применятся дважды.
/// Структурный патчер платного профиля (v2, Этап A 19.11.26 — по ревью спеца,
/// замена построчного patch_yaml_lines): платные подписки бывают ЛЮБЫМИ —
/// якоря/алиасы, flow-style, глубокие вложенности. serde_yaml разворачивает
/// якоря при парсинге и сохраняет все неизвестные поля (Value-based).
/// Гарантии инвариантов proxy-only (каждая — юнит-тест в patcher_tests):
///  1) tun.enable = false, если tun-блок есть (вставляется при отсутствии) —
///     инцидент 19.11.26: TUN перехватывал ВСЮ систему;
///  2) dns.listen — УДАЛЯЕТСЯ: mihomo-DNS-сервер на :53 перехватывает
///     системный резолв даже при выключенном TUN (мины fake-ip в DNS-кэше);
///  3) dns.enhanced-mode: fake-ip → redir-host (адреса 198.18.x в proxy-only
///     бессмысленны для браузера: чистый обход их никуда не маршрутизирует);
///  4) mixed-port/external-controller — порты канала (7897/9097).
/// Битый yaml / не-словарь — честная ошибка наверх (молча не стартуем).
pub(crate) fn patch_paid_yaml_tree(text: &str) -> Result<String, String> {
    let mut root: serde_yaml::Mapping = serde_yaml::from_str(text)
        .map_err(|e| format!("профиль канала не является корректным YAML-словарём: {}", e))?;

    let s = |k: &str| serde_yaml::Value::String(String::from(k));

    // 1) TUN off — инвариант обязан быть ВИДИМ в конфиге (enable: false).
    if let Some(serde_yaml::Value::Mapping(tm)) = root.get_mut(&s("tun")) {
        tm.insert(s("enable"), serde_yaml::Value::Bool(false));
    }

    // 2) + 3) DNS: listen удалить, fake-ip → redir-host. dns.enable НЕ трогаем
    // (mihomo нужен DNS для своих запросов; без listen он не слушает систему).
    if let Some(serde_yaml::Value::Mapping(dm)) = root.get_mut(&s("dns")) {
        dm.remove(&s("listen"));
        if let Some(serde_yaml::Value::String(em)) = dm.get_mut(&s("enhanced-mode")) {
            if em == "fake-ip" {
                *em = String::from("redir-host");
            }
        }
    }

    // 4) Порты канала: перезапись существующих / вставка новых.
    root.insert(
        s("mixed-port"),
        serde_yaml::Value::Number(serde_yaml::Number::from(PROXY_PORT as u64)),
    );
    root.insert(
        s("external-controller"),
        s(&format!("127.0.0.1:{}", API_PORT)),
    );

    serde_yaml::to_string(&root).map_err(|e| format!("профиль не сериализуется обратно: {}", e))
}

/// Записать сгенерированный paid.yaml, создав каталог инстанса при
/// необходимости (ячейку могли только что создать — instances/<id> ещё нет).
fn write_paid_config_file(out_path: &std::path::Path, text: &str) -> Result<(), String> {
    if let Some(dir) = out_path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
    }
    std::fs::write(out_path, text)
        .map_err(|e| format!("не записать {}: {}", out_path.display(), e))
}

/// Патч yaml-канала юзера: структурная переработка patch_paid_yaml_tree
/// (юнит-тесты patcher_tests). Источник — id канала из реестра (имя файла
/// без пути): патч-защита от path traversal (mode со «/», «\», «..» не дойдёт
/// до файловой системы), плюс канал обязан быть в реестре юзера — чужой
/// файл не патчим.
fn generate_paid_config(src_file: &str) -> Result<PathBuf, String> {
    generate_paid_config_for(crate::channels::PAID, src_file)
}

/// Патч yaml-канала юзера в конфиг КОНКРЕТНОЙ ячейки paid: у каждой ячейки
/// свой paid.yaml в её instance-каталоге (instances/<id>/), ячейки не делят
/// один файл. Источник — id канала из реестра (см. патч-защита выше).
fn generate_paid_config_for(instance_id: &str, src_file: &str) -> Result<PathBuf, String> {
    if src_file.contains('\\') || src_file.contains('/') || src_file.contains("..") {
        return Err(format!("Недопустимый id канала: «{}»", src_file));
    }
    let reg = read_registry();
    if entry_name_by_file(&reg, src_file).is_none() {
        return Err(format!("Канал «{}» не найден в списке — добавь его заново", src_file));
    }
    let src_path = profiles_dir().join(src_file);
    let out_path = instance_dir(instance_id).join("paid.yaml");
    let text = std::fs::read_to_string(&src_path)
        .map_err(|e| format!("не прочитать {}: {}", src_path.display(), e))?;

    // Структурный патчер v2 (Этап A 19.11.26, по ревью спеца): одним проходом
    // по yaml-дереву — TUN off, dns.listen удалён (mihomo-DNS на :53 ловил бы
    // системный резолв даже без TUN), fake-ip → redir-host, порты канала.
    // Построчный патчер заменён: якоря/алиасы и любые вложенности переживает
    // парсер, инцидент 19.11.26 показал цену наивной обработки yaml.
    let patched = patch_paid_yaml_tree(&text)?;

    // Каталог инстанса мог ещё не существовать: ячейку только что создали,
    // а start_mihomo (который его создаёт) вызовется позже — без create_dir_all
    // запись падала с os error 3 (лог юзера 22.12.26).
    write_paid_config_file(&out_path, &patched)?;
    Ok(out_path)
}

/// Проверка запасного конфига каноничной ячейки (легаси-путь).
fn validate_reserve_config() -> Result<PathBuf, String> {
    validate_reserve_config_at(&proxy_dir().join("reserve_profile.yaml"))
}

/// Проверка запасного конфига ячейки: файл и ключевые поля (порты, WG-сервер).
/// У мульти-ячейки WG свой reserve.yaml в её instance-каталоге.
fn validate_reserve_config_at(path: &std::path::Path) -> Result<PathBuf, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|_| format!("Нет запасного профиля {} — положи валидированный шаблон в эту папку", path.display()))?;
    if !text.contains(&format!("mixed-port: {}", PROXY_PORT)) {
        return Err(format!("{}: ожидался mixed-port: {} — файл не тот?", path.display(), PROXY_PORT));
    }
    if !text.contains("type: wireguard") {
        return Err(format!("{}: нет wireguard outbound — запасной канал без WG невозможен", path.display()));
    }
    Ok(path.to_path_buf())
}

/// Основной инстанс для легаси-полей (status/active_channel_id/channel_mode).
fn set_primary(id: &str, mode: &str) {
    if let Ok(mut g) = CHANNEL.lock() {
        if let Some(inst) = g.instances.get_mut(id) {
            inst.mode = mode.to_string();
        }
        g.primary = id.to_string();
    }
}

/// Снимок живой таблицы в live_state.json (09: усыновление при следующем
/// старте GUI). Пишется при успешном старте ядра, усыновлении и штатном
/// закрытии окна — реестр всегда отражает реально поднятые процессы.
pub fn save_live_state_from_table() {
    let mut st = crate::proc_own::load_live_state();
    let mut rows: Vec<crate::proc_own::LiveInstance> = Vec::new();
    if let Ok(g) = CHANNEL.lock() {
        for (id, inst) in g.instances.iter() {
            if inst.proc.is_alive() {
                rows.push(crate::proc_own::LiveInstance {
                    id: id.clone(),
                    mode: inst.mode.clone(),
                    port: inst.port,
                    api_port: inst.api_port,
                    pid: inst.proc.pid(),
                    creation_time: inst.proc.creation_time(),
                });
            }
        }
    }
    st.instances = rows;
    crate::proc_own::save_live_state(&st);
}

/// Метка «усыновлённый (переживший прошлую GUI) инстанс» для лога/диагностики:
/// в карте живёт как обычный InstanceState с OwnedProcess::Adopted.
fn is_adopted(proc: &OwnedProcess) -> bool {
    matches!(proc, OwnedProcess::Adopted { .. })
}

/// Порты инстанса из его instance.yaml (усыновление, когда live_state пуст
/// или запись устарела): mixed-port / external-controller. Значения
/// валидируются диапазоном; битый файл — None (вызывающий возьмёт дефолт).
fn ports_from_instance_yaml(id: &str) -> Option<(u16, u16)> {
    let text = std::fs::read_to_string(instance_dir(id).join("instance.yaml")).ok()?;
    let value: serde_yaml::Value = serde_yaml::from_str(&text).ok()?;
    let port = value.get("mixed-port")?.as_i64()?;
    let api = value
        .get("external-controller")?
        .as_str()?
        .rsplit(':')
        .next()?
        .parse::<u16>()
        .ok()?;
    if (1..=65535).contains(&port) && api != 0 {
        Some((port as u16, api))
    } else {
        None
    }
}

/// Усыновление живых mihomo-инстансов при старте GUI (09-ответ Блок 1.3):
/// процессы из ТОЧНОГО runtime-пути, с `-d …/instances/<id>` в командной
/// строке и живым смешанным портом, записываются в карту как Adopted —
/// GUI не перезапускает ядро (связь на 7897 не рвётся), а сразу показывает
/// канал зелёным. Чужие mihomo (Koala, ручные запуски из других папок)
/// никогда не усыновляются: путь не совпадает строго.
///
/// Гарды здоровья перезапускаются как при обычном включении. Флаги
/// channels.json синхронизируются: усыновлённые → enabled=true,
/// отсутствующие mihomo-каналы → enabled=false (DPI не трогаем — его
/// восстанавливает dpi_channel::restore_on_startup).
/// Запись live_state доверяем только процессу с тем же (pid, creation_time):
/// id сам по себе не защищает от ручного рестарта/переиспользования PID.
fn live_row_matches(
    row: &crate::proc_own::LiveInstance,
    pid: u32,
    creation_time: u64,
) -> bool {
    creation_time != 0 && row.pid == pid && row.creation_time == creation_time
}

pub fn adopt_live_instances(app: &AppHandle) {
    use sysinfo::System;
    ensure_exit_watcher(app);
    let expected_exe = process::runtime_dir().join(MIHOMO_EXE);
    let mut sys = System::new_all();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, false);

    // live_state даёт справочные mode/порты прошлого запуска; cmdline —
    // источник истины по id инстанса (каталог -d). Используем запись только
    // при совпадении (pid, creation_time) — иначе берём instance.yaml/дефолт.
    let live = crate::proc_own::load_live_state();
    let live_by_id: std::collections::HashMap<&str, &crate::proc_own::LiveInstance> =
        live.instances.iter().map(|i| (i.id.as_str(), i)).collect();

    let mut adopted: Vec<String> = Vec::new();
    let mut adopted_rows: Vec<(String, u32, u64)> = Vec::new();
    for process in sys.processes().values() {
        let exe = process.exe();
        if !crate::proc_own::exe_path_matches(exe.as_deref(), &expected_exe) {
            let is_mihomo = exe
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().eq_ignore_ascii_case(MIHOMO_EXE))
                .unwrap_or(false);
            if is_mihomo {
                emit_log(
                    app,
                    format!(
                        "[adopt] mihomo.exe PID {} пропущен: путь {} не совпадает с runtime {}",
                        process.pid().as_u32(),
                        exe.map(|p| p.display().to_string())
                            .unwrap_or_else(|| "<недоступен>".to_string()),
                        expected_exe.display()
                    ),
                );
            }
            continue;
        }
        let args: Vec<String> = process
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        let pid = process.pid().as_u32();
        let Some(id) = crate::proc_own::parse_instance_id_from_args(&args) else {
            emit_log(
                app,
                format!(
                    "[adopt] runtime mihomo PID {} пропущен: в командной строке нет -d .../instances/<id>",
                    pid
                ),
            );
            continue;
        };
        if crate::channels::instance_kind(&id).is_none() || id == crate::channels::DPI {
            emit_log(
                app,
                format!(
                    "[adopt] runtime mihomo PID {} пропущен: id «{}» не является mihomo-каналом",
                    pid, id
                ),
            );
            continue;
        }
        let creation_time = crate::proc_own::proc_creation_time(pid).unwrap_or(0);
        let matched_live = live_by_id
            .get(id.as_str())
            .copied()
            .filter(|row| live_row_matches(row, pid, creation_time));

        // Порты: live_state (только при совпадении pid+ct) → instance.yaml → дефолт.
        let (mut port, mut api_port) = match matched_live {
            Some(row) if row.port != 0 => (row.port, row.api_port),
            _ => match ports_from_instance_yaml(&id) {
                Some(pair) => pair,
                None => {
                    let p = crate::channels::port_of(&id)
                        .unwrap_or_else(|| crate::channels::default_port(&id));
                    (p, crate::channels::api_port(p))
                }
            },
        };
        if port == 0 {
            port = crate::channels::port_of(&id)
                .unwrap_or_else(|| crate::channels::default_port(&id));
        }
        if api_port == 0 {
            api_port = crate::channels::api_port(port);
        }
        if !port_alive(port) {
            emit_log(
                app,
                format!(
                    "[adopt] runtime mihomo «{}» (PID {}) найден, но порт {} не отвечает — не усыновляю",
                    id, pid, port
                ),
            );
            continue;
        }

        let mode = mode_for_adopted(&id, matched_live);
        let state = InstanceState {
            proc: OwnedProcess::Adopted { pid, creation_time },
            mode: mode.clone(),
            port,
            api_port,
            dir: instance_dir(&id),
        };
        let mut replaced_old: Option<InstanceState> = None;
        {
            let mut g = CHANNEL.lock().expect("CHANNEL poisoned");
            replaced_old = g.instances.insert(id.clone(), state);
            if g.primary.is_empty() {
                g.primary = id.clone();
            }
        }
        // Прежний владелец этого id (тот же процесс при двойом скане) —
        // усыновляем НОВЫЙ Adopted, старый обязан умереть, иначе два ядра
        // на одном -d/портах. При старте GUI карта пуста — это чистый путь.
        if let Some(mut old) = replaced_old {
            old.proc.terminate();
        }
        crate::proc_own::record_instance(crate::proc_own::LiveInstance {
            id: id.clone(),
            mode: mode.clone(),
            port,
            api_port,
            pid,
            creation_time,
        });
        emit_log(
            app,
            format!(
                "[adopt] канал «{}» усыновлён (runtime mihomo PID {}, порт {}, api {}) — процесс НЕ перезапускался",
                id, pid, port, api_port
            ),
        );
        adopted.push(id.clone());
        adopted_rows.push((id, pid, creation_time));
    }

    // Сверка прошлого live_state с реально усыновлёнными: каждый пропавший
    // канал — явная строка в лог (причина видна без сниффера и догадок).
    for row in &live.instances {
        let found = adopted_rows.iter().any(|(id, pid, ct)| {
            *id == row.id
                && *pid == row.pid
                && (*ct == row.creation_time || *ct == 0)
        });
        if !found {
            emit_log(
                app,
                format!(
                    "[adopt] канал «{}» (PID {}, порт {}) из live_state.json не найден — завершился вне GUI",
                    row.id, row.pid, row.port
                ),
            );
        }
    }

    // Гарды здоровья — как при обычном включении (по KIND ячейки).
    for id in &adopted {
        let kind = crate::channels::instance_kind(id).unwrap_or_default();
        match kind.as_str() {
            crate::channels::WG => {
                crate::reserve::start_guard_for(app.clone(), id);
            }
            crate::channels::WARP | crate::channels::AWG | crate::channels::PAWG
            | crate::channels::PSIPHON => {
                guard_owner_add(id);
                crate::warp_ops::start_guard_for(app.clone(), id);
                // Psiphon: aether-sidecar прошлая GUI унесла kill-on-close'ом
                // (TreeChild, psiphon.rs); mihomo усыновлён,
                // поднимаем НОВЫЙ sidecar, иначе порт жив, а туннеля нет.
                if kind == crate::channels::PSIPHON {
                    if let Err(e) = crate::psiphon::start_sidecar(app) {
                        emit_log(app, format!("[adopt] psiphon sidecar не поднялся: {}", e));
                    }
                }
            }
            // Платный канал: гарда нет — поднимаем пробер стабильности заново.
            crate::channels::PAID => {
                crate::stability::start_prober(app, id);
            }
            _ => {}
        }
    }

    // Синхронизация channels.json: живые усыновлённые → enabled, отсутствующие
    // mihomo-каналы → выключены (DPI — отдельно). Читаем→правим→пишем под
    // тем же локом транзакций, что и channels::enable.
    if let Ok(_tx) = crate::channels::channel_config_tx() {
        let mut st = crate::channels::load_state();
        for iid in crate::channels::instance_ids(&st) {
            if iid == crate::channels::DPI {
                continue;
            }
            let on = adopted.iter().any(|a| *a == iid);
            if let Some(entry) = st.get_mut("instances").and_then(|m| m.get_mut(&iid)) {
                entry["enabled"] = json!(on);
            }
        }
        if let Err(e) = crate::channels::save_state(&st) {
            emit_log(app, format!("[adopt] channels.json не синхронизирован: {}", e));
        }
    }

    if let Err(e) = refresh_channel_exclude() {
        emit_log(app, format!("[adopt] channel-exclude не пересобран: {}", e));
    }
    // Чистим live_state.json от мёртвых PID (winws save не трогает) — иначе
    // следующая сверка снова логировала бы призраков.
    save_live_state_from_table();
    if !adopted.is_empty() {
        emit_log(
            app,
            format!("[adopt] усыновлено каналов: {} ({})", adopted.len(), adopted.join(", ")),
        );
    }
}

/// Mode усыновлённого инстанса: live_state.mode → привязка ячейки из реестра
/// (mode_for_instance: paid → профиль, остальные → "__<id>__").
fn mode_for_adopted(id: &str, live: Option<&crate::proc_own::LiveInstance>) -> String {
    if let Some(row) = live {
        if !row.mode.is_empty() {
            return row.mode.clone();
        }
    }
    match crate::channels::instance_kind(id) {
        Some(kind) => {
            let mode = mode_for_instance(id, &kind);
            if mode.is_empty() {
                format!("__{}__", id)
            } else {
                mode
            }
        }
        None => format!("__{}__", id),
    }
}


/// Защита адресов прокси-нод: свежий конфиг плюс конфиги всех остальных
/// живых инстансов. Доменных групп здесь нет: исключение защищает транспорт
/// канала от winws, а не выбирает сайты. Ошибки не роняют старт канала.
fn apply_channel_exclude(app: &AppHandle, config_text: &str) {
    let nodes = crate::channel_endpoints::node_domains_from_yaml(config_text);
    match refresh_channel_exclude_from(&nodes) {
        Ok(n) => emit_log(app, format!("[ROUTING] channel-exclude обновлён: {} доменов узлов (winws их не дизсинкит).", n)),
        Err(e) => emit_log(app, format!("[ROUTING] channel-exclude не обновлён: {}", e)),
    }
}

/// Активный канал («off», если ничего не включено) для health-guard'ов.
/// PAC использует канонический id через channels::id_of_live_mode.
pub fn active_channel_id() -> String {
    match CHANNEL.lock() {
        Ok(g) => {
            let empty = g.primary.is_empty();
            let mode = if empty {
                String::new()
            } else {
                g.instances.get(&g.primary).map(|i| i.mode.clone()).unwrap_or_default()
            };
            if mode.is_empty() { String::from("off") } else { mode }
        }
        Err(_) => String::from("off"),
    }
}

/// После выключения канала объединяем адреса только оставшихся инстансов.
pub fn refresh_channel_exclude() -> Result<usize, String> {
    refresh_channel_exclude_from(&[])
}

/// Один конфиг из нескольких не прочитан — остальные всё равно применяем;
/// для единственного живого канала ошибка остаётся честной.
fn return_if_single(
    live: &[String],
    id: &str,
    path: &std::path::Path,
    e: &std::io::Error,
) -> Result<(), String> {
    if live.len() == 1 {
        return Err(format!(
            "конфиг канала «{}» не прочитан ({}): {}",
            id,
            path.display(),
            e
        ));
    }
    Ok(())
}

fn refresh_channel_exclude_from(fresh_nodes: &[String]) -> Result<usize, String> {
    // Мульти-инстанс: union адресов свежего конфига и всех живых каналов,
    // иначе включение следующего канала снимает защиту нод предыдущего.
    let live = live_instance_ids();
    if live.is_empty() && fresh_nodes.is_empty() {
        return crate::channel_endpoints::write_channel_exclude(&[]);
    }
    let mut nodes = fresh_nodes.to_vec();
    for id in &live {
        // У каждой ячейки (включая WG) рабочий конфиг — instance.yaml в её
        // каталоге (start_mihomo пишет его перед спавном). Фолбэк — источник
        // WG-ячейки: рабочий файл мог ещё не записаться.
        let path = instance_dir(id).join("instance.yaml");
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => Some(t),
            Err(e) => {
                let kind = crate::channels::instance_kind(id).unwrap_or_default();
                if kind == crate::channels::WG {
                    let src = if id == crate::channels::WG {
                        crate::reserve::reserve_profile_path()
                    } else {
                        instance_dir(id).join("reserve.yaml")
                    };
                    match std::fs::read_to_string(&src) {
                        Ok(t) => Some(t),
                        Err(e2) => {
                            return_if_single(&live, id, &src, &e2)?;
                            None
                        }
                    }
                } else {
                    return_if_single(&live, id, &path, &e)?;
                    None
                }
            }
        };
        if let Some(text) = text {
            for d in crate::channel_endpoints::node_domains_from_yaml(&text) {
                if !nodes.contains(&d) {
                    nodes.push(d);
                }
            }
        }
    }
    crate::channel_endpoints::write_channel_exclude(&nodes)
}

/// Активный канал в реестре фиксируется только на УСПЕХЕ переключения
/// (упавший старт не должен переписывать прошлый выбор юзера).
fn mark_active_channel(file_id: &str) {
    let mut reg = read_registry();
    reg["active"] = json!(file_id);
    let _ = write_registry(&reg);
}


/// Mode-строка ячейки по контракту v2: множественные (paid/wg/pawg) —
/// `inst:<id>`; одиночные — `__<kind>__`.
fn mode_for_instance(id: &str, kind: &str) -> String {
    if crate::channels::is_multi(kind) {
        format!("inst:{}", id)
    } else {
        format!("__{}__", kind)
    }
}

/// Живая конфигурация канала для restart_instance: mode-строка инстанса.
/// По id: встроенный тип = "__<id>__", paid = «__paid__» не бывает — paid инстанс
/// хранит mode = id yaml-файла.
fn instance_mode(id: &str) -> Option<String> {
    if let Ok(g) = CHANNEL.lock() {
        if let Some(i) = g.instances.get(id) {
            return Some(if i.mode.is_empty() {
                format!("__{}__", id)
            } else {
                i.mode.clone()
            });
        }
    }
    None
}

/// Перезапуск ОДНОГО инстанса гардом (reserve/warp_ops): тот же mode,
/// тот же порт, только свой ребёнок. Чужие инстансы не трогаем —
/// критично для мульти-инстанса (канал юзера живёт на том же хосте).
pub fn restart_instance(app: &AppHandle, id: &str) -> Result<String, String> {
    let mode = instance_mode(id)
        .ok_or_else(|| format!("инстанс «{}» не поднят — рестарт невозможен", id))?;
    let kind = crate::channels::instance_kind(id)
        .ok_or_else(|| format!("неизвестный канал «{}»", id))?;
    // Вид решает генератор (мульти-ячейки: у каждой свои креды/профиль).
    let st = crate::channels::load_state();
    let config_path = match kind.as_str() {
        crate::channels::WG => {
            // Связка ячейки: креды из config.wg_creds → reserve.yaml ячейки.
            let creds = crate::channels::instance_config_in(&st, id, "wg_creds");
            let out = instance_dir(id).join("reserve.yaml");
            crate::reserve::generate_reserve_config_for(&creds, &out)?;
            validate_reserve_config_at(&out)?
        }
        crate::channels::WARP => {
            crate::warp::generate_warp_config()?;
            crate::warp::validate_warp_config()?
        }
        crate::channels::AWG => {
            crate::awg_config::generate_awg_config()?;
            crate::awg_config::validate_awg_config()?
        }
        crate::channels::PAWG => {
            let creds = crate::channels::instance_config_in(&st, id, "wg_creds");
            let out = instance_dir(id).join("pawg.yaml");
            crate::awg_config::generate_pawg_config_for(&creds, &out)?;
            crate::awg_config::validate_pawg_config_at(&out)?
        }
        crate::channels::PSIPHON => {
            crate::psiphon::generate_psiphon_config()?;
            crate::psiphon::validate_psiphon_config()?
        }
        crate::channels::PAID => {
            let prof = crate::channels::instance_config_in(&st, id, "paid_profile");
            generate_paid_config_for(id, &prof)?
        }
        _ => return Err(format!("неизвестный канал «{}»", id)),
    };
    let (port, api_port) = match (instance_port(id), instance_api_port(id)) {
        (Some(p), Some(a)) => (p, a),
        _ => (PROXY_PORT, API_PORT),
    };
    start_mihomo(app, id, &config_path, port, api_port)?;
    set_primary(id, &mode);
    Ok(format!("инстанс «{}» перезапущен (порт {}).", id, port))
}

/// Выключение ОДНОГО инстанса канала (этап 2): свой ребёнок + его конфиг/
/// гард. Чужие инстансы живы. DPI: единый owner listener/sessions/pool/winws.
/// После выключения channel-exclude собираю по ОСТАВШИМСЯ инстансам.
pub fn stop_instance(app: &AppHandle, id: &str) -> Result<String, String> {
    // Пробер стабильности не должен крутиться на выключенной ячейке.
    crate::stability::stop_prober(id);
    if id == crate::channels::DPI {
        crate::dpi_channel::stop(app)?;
        if let Ok(mut g) = CHANNEL.lock() {
            if g.primary == id {
                g.primary = String::new();
            }
        }
        if let Err(e) = refresh_channel_exclude() {
            emit_log(app, format!("[ROUTING] channel-exclude после выключения DPI не пересобран: {}", e));
        }
        return Ok("DPI-канал выключен.".into());
    }
    let mut killed = false;
    if let Ok(mut g) = CHANNEL.lock() {
        if let Some(mut inst) = g.instances.remove(id) {
            let was_alive = inst.proc.is_alive();
            inst.proc.terminate();
            crate::proc_own::remove_instance(id);
            killed = was_alive;
        }
        if g.primary == id {
            g.primary = g.instances.keys().next().cloned().unwrap_or_default();
        }
    }
    if id == crate::channels::PSIPHON {
        crate::psiphon::stop_sidecar();
    }
    // Перехват ячейки не должен пережить её live-процесс (22-ответ): relay
    // без SOCKS-цели копит мёртвые соединения. Drain — ВНЕ CHANNEL-лока
    // (join до 250мс+): глобальный лок реестра держать нельзя. Ошибка drain'а
    // честная, но не отменяет уже выполненное выключение канала.
    let mut drain_error: Option<String> = None;
    if let Err(e) = crate::app_capture::stop_channel(id) {
        emit_log(
            app,
            format!("[ROUTING] перехват «{}» не остановлен полностью: {}", id, e),
        );
        drain_error = Some(e);
    }
    // Гард канала не должен крутиться впустую: wg-гард привязан к своей
    // wg-ячейке, warp-гарды — к своим ячейкам (мульти-инстанс: гасим по kind).
    let kind = crate::channels::instance_kind(id).unwrap_or_default();
    if kind == crate::channels::WG {
        crate::reserve::stop_guard_for(id);
    }
    if matches!(
        kind.as_str(),
        crate::channels::WARP | crate::channels::AWG | crate::channels::PAWG
            | crate::channels::PSIPHON
    ) {
        guard_owner_remove(id);
        crate::warp_ops::stop_guard_for(id);
    }
    if let Err(e) = refresh_channel_exclude() {
        emit_log(app, format!("[ROUTING] channel-exclude после выключения «{}» не пересобран: {}", id, e));
    }
    let mut message = if killed {
        format!("Канал «{}» выключен.", id)
    } else {
        format!("Канал «{}» и так был выключен.", id)
    };
    if let Some(e) = drain_error {
        message.push_str(&format!(" Перехват остановлен не полностью: {}", e));
    }
    Ok(message)
}

/// Включение/выключение канала по ID (этап 2): мульти-инстанс.
/// on=true: гейты -> свой порт (channels.json) -> старт инстанса. Чужие живые
/// инстансы не трогаем. Порт-конфликт с живым инстансом — честная ошибка.
/// on=false: stop_instance.
pub fn channel_enable_id(app: &AppHandle, id: &str, on: bool) -> Result<String, String> {
    if !on {
        return stop_instance(app, id);
    }
    // Гейты ДО любых убийств. SSOT готовности типа — channels::readiness
    // (та же функция, что рисует ready/ready_error в state() и фильтре списка).
    let kind = crate::channels::instance_kind(id)
        .ok_or_else(|| format!("неизвестный канал «{}»", id))?;
    let st_cfg = crate::channels::load_state();
    let inst_cfg = st_cfg
        .get("instances")
        .and_then(|m| m.get(id))
        .and_then(|i| i.get("config"))
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    crate::channels::readiness(&kind, &inst_cfg)?;
    if kind == crate::channels::DPI {
        crate::dpi_channel::selected_profile()?;
        crate::channels::validate_port(
            crate::channels::DPI,
            crate::channels::port_for_mode(crate::dpi_channel::DPI_CHANNEL_ID),
        )?;
        crate::dpi_direct::ensure_source_port_pool()?;
        if crate::channels::intercept_enabled(crate::channels::DPI) {
            // Правила нужны только дополнительному перехвату, не явному SOCKS5.
            if !crate::app_routing::has_enabled_rules_for(crate::channels::DPI) {
                return Err("для DPI-перехвата добавь и включи правило программы в карточке DPI".into());
            }
        }
    }

    // mode: v2-контракт — мульти `inst:<id>`, одиночные `__<kind>__`.
    let mode = mode_for_instance(id, &kind);
    // Токен для легаси-реестра paid_profiles.active (как до v2: "__<id>__"
    // для не-paid, имя профиля для paid).
    let active_token = if kind == crate::channels::PAID {
        crate::channels::instance_config_in(&st_cfg, id, "paid_profile")
    } else {
        format!("__{}__", id)
    };
    // Порт — по id ячейки из реестра (у каждой ячейки свой; id_of_mode тут
    // не годится: две paid-ячейки могут делить один профиль-файл).
    let (port, api_port) = if kind == crate::channels::DPI {
        (crate::channels::port_for_mode(crate::dpi_channel::DPI_CHANNEL_ID), 0)
    } else {
        let p = crate::channels::port_of(id)
            .ok_or_else(|| format!("порт ячейки «{}» не назначен — пересоздай канал", id))?;
        (p, crate::channels::api_port(p))
    };

    // Конфликт портов с другим ЖИВЫМ инстансом — честная ошибка (не убиваем чужого).
    // DPI не создаёт instance/API, но его listener всё равно участвует в проверке.
    if let Ok(g) = CHANNEL.lock() {
        for (other_id, inst) in g.instances.iter() {
            let proxy_collision = other_id != id && (inst.port == port || inst.api_port == port);
            let api_collision = other_id != id && api_port != 0
                && (inst.port == api_port || inst.api_port == api_port);
            if proxy_collision || api_collision {
                return Err(format!(
                    "порт {} занят живым каналом «{}» — выключи его или смени порт в карточке",
                    port, other_id
                ));
            }
        }
    }

    // Идемпотентность (09 Блок 1): канал уже жив — НЕ перезапускаем ядро
    // (усыновлённый после рестарта GUI или повторное включение из UI).
    // Сменился mode при живом процессе — гасим прежний OwnedProcess и ждём
    // освобождения порта до 500 мс; обычный путь рестарта ниже добьёт хвост.
    if id != crate::channels::DPI {
        let mut already_live = false;
        let mut restarted_old = false;
        if let Ok(mut g) = CHANNEL.lock() {
            if let Some(inst) = g.instances.get_mut(id) {
                let alive = inst.proc.is_alive();
                if alive && inst.port == port && port_alive(port) {
                    let same = inst.mode == mode
                        || inst.mode.is_empty()
                        || crate::channels::id_of_mode(&inst.mode, "") == id;
                    if same {
                        already_live = true;
                    } else {
                        inst.proc.terminate();
                        restarted_old = true;
                    }
                }
            }
        }
        if already_live {
            set_primary(id, &mode);
            mark_active_channel(&active_token);
            emit_log(app, format!("[Канал] «{}» уже жив на порту {} — перезапуск не нужен.", id, port));
            return Ok(format!("Канал «{}» уже включён (порт {}).", id, port));
        }
        if restarted_old {
            crate::proc_own::remove_instance(id);
            let _ = crate::proc_own::wait_port_free(port, Duration::from_millis(500));
        }
    }

    // Koala Clash на первом включении (порт 7897) — как раньше.
    kill_koala(app);

    // DPI — отдельная ветка без mihomo.
    if id == crate::channels::DPI {
        let profile = crate::dpi_channel::selected_profile()?;
        crate::dpi_channel::start(app)?;
        set_primary(crate::channels::DPI, &mode);
        mark_active_channel(&active_token);
        // Стабильность DPI (Этап 4): пробер TCP через SOCKS5-listener ячейки.
        crate::stability::start_prober(app, id);
        emit_log(app, format!("[DPI] Канал «{}» включён (профиль «{}»). {}", crate::dpi_channel::DPI_CHANNEL_NAME, profile, crate::dpi_channel::DPI_STATUS_NOTE));
        return Ok(format!("Канал «{}» включён.", crate::dpi_channel::DPI_CHANNEL_NAME));
    }

    // Наш инстанс уже поднят — рестарт только его (kill только своего процесса).
    let already = instance_port(id).is_some();
    if already {
        if let Ok(mut g) = CHANNEL.lock() {
            if let Some(mut inst) = g.instances.remove(id) {
                inst.proc.terminate();
                crate::proc_own::remove_instance(id);
            }
        }
    }

    // Чужие mihomo-сироты на нашем порту (остатки дорестартной GUI): порт занят
    // процессом вне нашей карты — гасим по имени ТОЛЬКО если порт свободен
    // после stop наших. kill_mihomo_any по имени в мульти-режиме НЕ зовём.
    if port_alive(port) {
        return Err(format!(
            "порт {} уже занят чужим процессом (не нашим каналом) — закрой его или смени порт канала",
            port
        ));
    }

    let removed = cleanup_stale_fakeip();
    if !removed.is_empty() {
        emit_log(app, format!("Сняты чужие fake-ip маршруты (остатки перехватчика): {}", removed.join(", ")));
        flush_dns();
    }

    // Конфиг — по KIND ячейки и её привязке (креды/профиль), у мульти-ячеек
    // свои файлы в instance-каталоге.
    let config_path = match kind.as_str() {
        crate::channels::WG => {
            let creds = crate::channels::instance_config_in(&st_cfg, id, "wg_creds");
            let out = instance_dir(id).join("reserve.yaml");
            crate::reserve::generate_reserve_config_for(&creds, &out)?;
            validate_reserve_config_at(&out)?
        }
        crate::channels::WARP => {
            crate::warp::generate_warp_config()?;
            crate::warp::validate_warp_config()?
        }
        crate::channels::AWG => {
            crate::awg_config::generate_awg_config()?;
            crate::awg_config::validate_awg_config()?
        }
        crate::channels::PAWG => {
            let creds = crate::channels::instance_config_in(&st_cfg, id, "wg_creds");
            let out = instance_dir(id).join("pawg.yaml");
            crate::awg_config::generate_pawg_config_for(&creds, &out)?;
            crate::awg_config::validate_pawg_config_at(&out)?
        }
        crate::channels::PSIPHON => {
            crate::psiphon::generate_psiphon_config()?;
            crate::psiphon::validate_psiphon_config()?
        }
        crate::channels::PAID => {
            let prof = crate::channels::instance_config_in(&st_cfg, id, "paid_profile");
            generate_paid_config_for(id, &prof)?
        }
        _ => unreachable!(),
    };

    start_mihomo(app, id, &config_path, port, api_port)?;

    if let Ok(text) = std::fs::read_to_string(&config_path) {
        apply_channel_exclude(app, &text);
    } else {
        emit_log(app, "[ROUTING] конфиг канала не прочитан — channel-exclude не обновлён".into());
    }

    // Sidecar Psiphon ПОСЛЕ mihomo (как в channel_set).
    if id == crate::channels::PSIPHON {
        if let Err(e) = crate::psiphon::start_sidecar(app) {
            let _ = stop_instance(app, id);
            return Err(e);
        }
    }

    // Гарды — по KIND ячейки (каждая warp-ячейка под своим гардом).
    match kind.as_str() {
        crate::channels::WG => {
            crate::reserve::start_guard_for(app.clone(), id);
            emit_log(app, "PMASQUE-канал: гард здоровья запущен (204×3 → рестарт).".into());
        }
        crate::channels::WARP | crate::channels::AWG | crate::channels::PAWG
        | crate::channels::PSIPHON => {
            guard_owner_add(id);
            crate::warp_ops::start_guard_for(app.clone(), id);
            emit_log(app, "health-check туннеля запущен.".into());
        }
        // Платный канал гарда не имеет — собственный лёгкий пробер (Этап 4).
        crate::channels::PAID => {
            crate::stability::start_prober(app, id);
        }
        _ => {}
    }
    set_primary(id, &mode);
    mark_active_channel(&active_token);
    Ok(format!("Канал «{}» включён (порт {}).", id, port))
}

/// «Починить систему» — действие под честный баннер перехвата: гасим сторожа
/// Koala и ЧУЖИЕ mihomo-процессы (ядро перехватчика обязано умереть ДО снятия
/// маршрутов, иначе успеет накласть их заново; наш ребёнок, если канал
/// включён, не трогаем — починка не должна убивать канал юзера), снимаем
/// маршруты-мины, сбрасываем DNS-кэш. Построчный отчёт — в лог фронта.
pub fn channel_fix_system(app: &AppHandle) -> Result<Vec<String>, String> {
    let mut log = Vec::new();
    log.extend(stop_koala_watchdog());

    // Свои mihomo — ВСЕ живые инстансы (мульти-ячейки), а не только первый:
    // иначе «починка» убивала бы вторую/третью ячейку юзера как «чужую».
    let our_pids: std::collections::HashSet<u32> = CHANNEL
        .lock()
        .map(|g| {
            g.instances
                .values()
                .filter(|i| i.proc.is_alive())
                .map(|i| i.proc.pid())
                .collect()
        })
        .unwrap_or_default();
    let mut killed = Vec::new();
    if our_pids.is_empty() {
        // Наш канал выключен: имя mihomo.exe в системе может носить только чужой.
        let _ = Command::new("taskkill")
            .args(["/F", "/IM", MIHOMO_EXE])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = Command::new("taskkill")
            .args(["/F", "/IM", KOALA_PROCESS])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        killed.push(String::from("mihomo.exe и Koala Clash (по имени)"));
    } else {
        // Канал(ы) включены: чужие mihomo гасим по PID через sysinfo
        // (wmic удалён в новых Windows и медленный), свои ячейки не задеваем.
        let mut sys = sysinfo::System::new_all();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, false);
        for process in sys.processes().values() {
            if !process
                .name()
                .to_string_lossy()
                .eq_ignore_ascii_case(MIHOMO_EXE)
            {
                continue;
            }
            let pid = process.pid().as_u32();
            if our_pids.contains(&pid) {
                continue;
            }
            let _ = Command::new("taskkill")
                .args(["/F", "/PID", &pid.to_string()])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            killed.push(format!("mihomo PID {}", pid));
        }
    }
    if !killed.is_empty() {
        log.push(format!("Погашены чужие процессы: {}.", killed.join(", ")));
    }

    let removed = cleanup_stale_fakeip();
    if removed.is_empty() {
        log.push(String::from("Маршрутов-мин 198.18.0.0/15 в таблице нет."));
    } else {
        log.push(format!("Сняты маршруты-мины перехватчика: {}.", removed.join(", ")));
    }
    flush_dns();
    log.push(String::from("DNS-кэш Windows сброшен — fake-ip-ответы перехватчика вычищены."));

    // Детект пересчитываем немедленно (троттлинг сброшен) — честный вердикт.
    HIJACK_TS.store(0, Ordering::Relaxed);
    let (detected, detail) = hijack_check();
    if detected {
        log.push(format!("ПРЕДУПРЕЖДЕНИЕ: признаки перехвата остались — {}.", detail));
    } else {
        log.push(String::from("Система чиста: следов fake-ip нет."));
    }
    for line in &log {
        emit_log(app, line.clone());
    }
    Ok(log)
}

#[cfg(test)]
mod instance_ports_tests {
    use super::{
        instance_port, live_row_matches, patch_instance_ports, port_for_channel_id, API_PORT,
        PROXY_PORT,
    };

    const CFG: &str = "mixed-port: 7897\nexternal-controller: 127.0.0.1:9097\n\
        proxies:\n  - name: x\n    server: example.com\n    port: 7897\n";

    /// Боевые порты — текст не трогаем (идентичность).
    #[test]
    fn combat_ports_unchanged() {
        assert_eq!(patch_instance_ports(CFG, PROXY_PORT, API_PORT), CFG);
    }

    /// Небоевой канал: mixed-port и external-controller переписываются, а
    /// `proxies[].port: 7897` (порт ноды-сервера!) остаётся нетронутым —
    /// слепая замена «:7897» ломала маршрут канала (22-ответ).
    #[test]
    fn custom_ports_rewritten() {
        let out = patch_instance_ports(CFG, 7898, 9098);
        assert!(out.contains("mixed-port: 7898"), "out: {}", out);
        assert!(out.contains("127.0.0.1:9098"), "out: {}", out);
        assert!(
            out.contains("port: 7897"),
            "порт ноды-сервера обязан остаться: {}",
            out
        );
        assert!(!out.contains("mixed-port: 7897"), "боевой mixed-port не должен остаться: {}", out);
        assert!(!out.contains(":9097"), "боевой API не должен остаться: {}", out);
    }

    /// Ключей нет в конфиге — добавляются в начало, чтобы инстанс не сел на
    /// боевой порт (bind-конфликт с живым каналом).
    #[test]
    fn missing_port_keys_are_inserted() {
        let out = patch_instance_ports("proxies:\n  - name: x\n    port: 7897\n", 7898, 9098);
        assert!(out.starts_with("mixed-port: 7898\n"), "out: {}", out);
        assert!(out.contains("external-controller: 127.0.0.1:9098"), "out: {}", out);
        assert!(out.contains("port: 7897"), "порт ноды не тронут: {}", out);
    }

    /// CRLF-конфиг: заменённые строки сохраняют \r\n (mihomo читает оба, но
    /// байтовая стабильность важна для диффов и сравнения mtime/размера).
    #[test]
    fn crlf_line_endings_preserved() {
        let cfg = "mixed-port: 7897\r\nexternal-controller: 127.0.0.1:9097\r\n";
        let out = patch_instance_ports(cfg, 7898, 9098);
        assert_eq!(out, "mixed-port: 7898\r\nexternal-controller: 127.0.0.1:9098\r\n");
    }

    /// Частичная замена: только proxy не боевой, API боевой — API не трогаем.
    #[test]
    fn partial_rewrite() {
        let out = patch_instance_ports(CFG, 7901, API_PORT);
        assert!(out.contains("mixed-port: 7901"));
        assert!(out.contains("127.0.0.1:9097"));
    }

    /// port_for_channel_id: пустой/неподнятый канал — честный боевой фолбэк.
    #[test]
    fn port_for_unknown_channel_is_combat() {
        assert_eq!(port_for_channel_id(""), PROXY_PORT);
        assert_eq!(port_for_channel_id("__no_such_channel__"), PROXY_PORT);
        assert!(instance_port("__no_such_channel__").is_none());
    }

    /// live_state-порты доверяем только совпавшему (pid, creation_time):
    /// тот же id с другим PID (ручной рестарт) и нулевой ct не принимаются.
    #[test]
    fn live_row_requires_pid_and_creation_time_match() {
        let row = crate::proc_own::LiveInstance {
            id: "paid".into(),
            mode: "paid.yaml".into(),
            port: 6546,
            api_port: 7746,
            pid: 70588,
            creation_time: 133_000_000_000_000_000,
        };
        assert!(live_row_matches(&row, 70588, 133_000_000_000_000_000));
        assert!(!live_row_matches(&row, 1868, 133_000_000_000_000_000));
        assert!(!live_row_matches(&row, 70588, 133_000_000_000_000_001));
        assert!(!live_row_matches(&row, 70588, 0));
    }
}

#[cfg(test)]
mod multi_cell_tests {
    use super::{generate_paid_config_for, instance_dir, mode_for_instance, validate_reserve_config_at};
    use crate::channels;

    /// Контракт v2: мульти-ячейки → `inst:<id>`, одиночные → `__<kind>__`,
    /// и обратное отображение id_of_mode возвращает тот же id.
    #[test]
    fn mode_tokens_follow_v2_contract() {
        assert_eq!(mode_for_instance("paid", "paid"), "inst:paid");
        assert_eq!(mode_for_instance("paid-2", "paid"), "inst:paid-2");
        assert_eq!(mode_for_instance("wg-2", "wg"), "inst:wg-2");
        assert_eq!(mode_for_instance("pawg", "pawg"), "inst:pawg");
        assert_eq!(mode_for_instance("dpi", "dpi"), "__dpi__");
        assert_eq!(mode_for_instance("warp", "warp"), "__warp__");
        assert_eq!(mode_for_instance("awg", "awg"), "__awg__");
        assert_eq!(mode_for_instance("psiphon", "psiphon"), "__psiphon__");

        assert_eq!(channels::id_of_mode("inst:paid-2", ""), "paid-2");
        assert_eq!(channels::id_of_mode("inst:wg-2", ""), "wg-2");
        assert_eq!(channels::id_of_mode("__warp__", ""), "warp");
        assert_eq!(channels::id_of_mode("__dpi__", ""), "dpi");
        for (id, kind) in [
            ("paid-3", channels::PAID),
            ("wg-2", channels::WG),
            ("pawg-2", channels::PAWG),
        ] {
            let mode = mode_for_instance(id, kind);
            assert_eq!(channels::id_of_mode(&mode, ""), id, "mode {}", mode);
        }
    }

    /// У каждой ячейки свой каталог конфигов (не делят один proxy/paid.yaml).
    #[test]
    fn instance_dirs_are_per_cell() {
        let a = instance_dir("paid");
        let b = instance_dir("paid-2");
        assert_ne!(a, b);
        assert!(a.ends_with(std::path::Path::new("instances").join("paid")));
        assert!(b.ends_with(std::path::Path::new("instances").join("paid-2")));
    }

    /// Валидатор запасного конфига ячейки: проверяет mixed-port и wireguard
    /// outbound, отсутствие/чужой порт — честная ошибка (без запуска mihomo).
    #[test]
    fn validate_reserve_config_at_checks_fields() {
        let dir = std::env::temp_dir().join(format!(
            "dpi_gui_reserve_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("reserve.yaml");
        std::fs::write(
            &good,
            format!(
                "mixed-port: {}\nproxies:\n  - name: p\n    type: wireguard\n",
                super::PROXY_PORT
            ),
        )
        .unwrap();
        assert_eq!(validate_reserve_config_at(&good).unwrap(), good);

        let no_wg = dir.join("no_wg.yaml");
        std::fs::write(&no_wg, format!("mixed-port: {}\n", super::PROXY_PORT)).unwrap();
        assert!(validate_reserve_config_at(&no_wg).is_err());

        let bad_port = dir.join("bad_port.yaml");
        std::fs::write(&bad_port, "mixed-port: 1234\nproxies:\n  - type: wireguard\n").unwrap();
        assert!(validate_reserve_config_at(&bad_port).is_err());

        assert!(validate_reserve_config_at(&dir.join("missing.yaml")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Запись paid.yaml создаёт каталог инстанса, даже если его ещё нет
    /// (баг юзера 22.12.26: os error 3 на свежей ячейке).
    #[test]
    fn write_paid_config_file_creates_missing_instance_dir() {
        let root = std::env::temp_dir().join(format!(
            "dpi_gui_paid_write_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let out = root.join("instances").join("paid").join("paid.yaml");
        assert!(!root.exists());
        super::write_paid_config_file(&out, "mixed-port: 7897\n").expect("запись с созданием каталога");
        assert!(out.exists(), "файл должен быть создан");
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "mixed-port: 7897\n");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Патч платного профиля: path traversal/неизвестный профиль — ошибка
    /// до любых записей в instance-каталог.
    #[test]
    fn paid_config_rejects_bad_or_unknown_profile() {
        assert!(generate_paid_config_for("paid-2", "../evil.yaml").is_err());
        assert!(generate_paid_config_for("paid-2", "a/b.yaml").is_err());
        assert!(generate_paid_config_for("paid-2", "..").is_err());
        assert!(generate_paid_config_for("paid-2", "no_such_profile_xyz.yaml").is_err());
    }

    /// API-порт paid-ячейки: реестр ячейки (порт+1200) как фолбэк без ядра.
    #[test]
    fn paid_api_port_for_registry_fallback() {
        // id, которого нет в реестре: port_of → None → фолбэк канона (>= API_PORT).
        let p = super::paid_api_port_for("__no_such_paid_cell__");
        assert!(p >= 9000, "должен вернуться боевой/канонический API-порт: {}", p);
    }
}

#[cfg(test)]
mod fakeip_tests {
    use super::parse_fakeip_routes;

    /// Фрагмент живой route print -4 с минами инцидента 19.11.26: строки
    /// «198.18.0.26  255.255.255.255  10.98.0.1  10.98.0.2  26» (хвосты
    /// Koala/FlClash fake-ip через TAP-шлюз) + шум, который не должен парситься.
    #[test]
    fn fakeip_routes_parsed_from_table() {
        let sample = "===========================================================================\n\
Список интерфейсов\n\
 12...xx Realtek PCIe GbE Family Controller\n\
===========================================================================\n\
\nАктивные маршруты:\n\
Сетевой адрес           Маска сети          Адрес шлюза       Интерфейс  Метрика\n\
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.10     25\n\
     198.18.0.26  255.255.255.255         10.98.0.1        10.98.0.2     26\n\
     198.18.0.98  255.255.255.255      127.0.0.1         127.0.0.1     31\n\
        224.0.0.0        240.0.0.0   На канале\n";
        let r = parse_fakeip_routes(sample);
        assert_eq!(r.len(), 2, "мины 198.18.x должны найтись, шум остаться");
        assert_eq!(r[0], ("198.18.0.26".to_string(), "255.255.255.255".to_string()));
        assert_eq!(r[1], ("198.18.0.98".to_string(), "255.255.255.255".to_string()));
    }

    /// Чистая таблица без перехватчика: ноль мин (ложная тревога недопустима).
    #[test]
    fn clean_table_gives_no_mines() {
        let sample = "          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.10     25\n\
        127.0.0.0        255.0.0.0      127.0.0.1        127.0.0.1     31\n\
      198.20.0.1  255.255.255.255      192.168.1.1     192.168.1.10     26\n";
        assert!(parse_fakeip_routes(sample).is_empty(), "198.20.x вне /15 — не мина");
    }
}

#[cfg(test)]
mod patcher_tests {
    use super::patch_paid_yaml_tree;

    fn out_val(out: &str) -> serde_yaml::Value {
        serde_yaml::from_str(out).expect("выход обязан быть валидным yaml")
    }

    fn s(k: &str) -> serde_yaml::Value {
        serde_yaml::Value::String(String::from(k))
    }

    fn num(n: u64) -> serde_yaml::Value {
        serde_yaml::Value::Number(serde_yaml::Number::from(n))
    }

    /// Инцидент 19.11.26: enable: true ГЛУБОКО в tun-блоке (за списком
    /// exclude-package). Структурный патчер обязан выключить TUN, удалить
    /// dns.listen; dns.enable и auto-route не трогать.
    #[test]
    fn deep_tun_disabled_and_dns_listen_removed() {
        let src = "tun:\n  exclude-package:\n    - a.b\n    - c.d\n  enable: true\n  auto-route: true\ndns:\n  enable: true\n  listen: 0.0.0.0:53\n";
        let v = out_val(&patch_paid_yaml_tree(src).expect("патч ок"));
        assert_eq!(v["tun"]["enable"], serde_yaml::Value::Bool(false), "TUN обязан быть выключен");
        assert_eq!(v["tun"]["auto-route"], serde_yaml::Value::Bool(true), "auto-route не трогаем");
        assert_eq!(v["dns"]["enable"], serde_yaml::Value::Bool(true), "dns.enable не трогаем");
        assert!(
            v["dns"].get("listen").is_none(),
            "dns.listen обязан быть удалён: mihomo-DNS на :53 перехватывал бы системный резолв"
        );
    }

    /// enable в tun-блоке отсутствует → вставляется enable: false (инвариант
    /// proxy-only обязан быть ВИДИМ в конфиге).
    #[test]
    fn tun_without_enable_gets_explicit_false() {
        let src = "tun:\n  stack: gvisor\nlog-level: info\n";
        let v = out_val(&patch_paid_yaml_tree(src).expect("патч ок"));
        assert_eq!(v["tun"]["enable"], serde_yaml::Value::Bool(false));
        assert_eq!(v["tun"]["stack"], s("gvisor"));
    }

    /// Flow-style `tun: {enable: true, ...}` выключается так же, как блочный.
    #[test]
    fn flow_style_tun_disabled() {
        let src = "tun: {enable: true, stack: mixed}\n";
        let v = out_val(&patch_paid_yaml_tree(src).expect("патч ок"));
        assert_eq!(v["tun"]["enable"], serde_yaml::Value::Bool(false));
        assert_eq!(v["tun"]["stack"], s("mixed"));
    }

    /// fake-ip → redir-host (адреса 198.18.x в proxy-only бессмысленны);
    /// уже redir-host — не ошибка и не перезапись; отсутствует — тоже.
    #[test]
    fn fake_ip_flips_to_redir_host() {
        let src = "dns:\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n";
        let v = out_val(&patch_paid_yaml_tree(src).expect("патч ок"));
        assert_eq!(v["dns"]["enhanced-mode"], s("redir-host"));
        let v2 = out_val(&patch_paid_yaml_tree("dns:\n  enhanced-mode: redir-host\n").expect("патч ок"));
        assert_eq!(v2["dns"]["enhanced-mode"], s("redir-host"));
        let v3 = out_val(&patch_paid_yaml_tree("log-level: info\n").expect("патч ок без dns"));
        assert!(v3["dns"].is_null());
    }

    /// Порты канала: существующие перезаписываются, отсутствующие вставляются;
    /// соседние ключи не теряются.
    #[test]
    fn ports_overwritten_and_injected() {
        let src = "mixed-port: 7890\nlog-level: info\n";
        let v = out_val(&patch_paid_yaml_tree(src).expect("патч ок"));
        assert_eq!(v["mixed-port"], num(7897));
        assert_eq!(v["external-controller"], s("127.0.0.1:9097"));
        assert_eq!(v["log-level"], s("info"));
    }

    /// Якоря/алиасы разворачиваются парсером; неизвестные поля переживают
    /// патч (Value-based, не типизированная структура — платные подписки
    /// бывают любыми).
    #[test]
    fn anchors_and_unknown_fields_survive() {
        let src = "p: &p\n  name: n1\n  type: ss\nproxies:\n  - *p\n  - name: n2\n    type: trojan\nrules:\n  - MATCH,DIRECT\n";
        let v = out_val(&patch_paid_yaml_tree(src).expect("патч ок"));
        let proxies = v["proxies"].as_sequence().expect("proxies — список");
        assert_eq!(proxies.len(), 2, "алиас развёрнут, обе ноды на месте");
        assert_eq!(proxies[0]["name"], s("n1"));
        assert_eq!(proxies[1]["type"], s("trojan"));
        assert_eq!(v["rules"][0], s("MATCH,DIRECT"));
        assert!(v.get("p").is_some(), "корневой ключ-якорь сохранён");
    }

    /// Битый yaml и не-словарь — честная ошибка наверх, не молчаливый проход.
    #[test]
    fn broken_or_non_mapping_is_honest_error() {
        assert!(patch_paid_yaml_tree("{битый").is_err());
        assert!(patch_paid_yaml_tree("- просто список\n").is_err());
    }
}

#[cfg(test)]
mod subscription_fetch_tests {
    use super::{candidates_core, fetch_error_text, looks_like_uri_input, FetchTransport};

    /// Ошибка скачивания не должна содержать URL с токеном (инцидент 22.12.26:
    /// reqwest::Error печатал полный URL подписки в лог/отчёт).
    #[test]
    fn fetch_error_never_leaks_url_token() {
        let url = "http://127.0.0.1:1/secret-token?key=key01";
        let err = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_millis(800))
            .build()
            .expect("клиент")
            .get(url)
            .send()
            .expect_err("порт 1 обязан отказать");
        let text = fetch_error_text(url, "http://127.0.0.1:1/…", err);
        assert!(!text.contains("secret-token"), "утечка пути: {}", text);
        assert!(!text.contains("key01"), "утечка ключа: {}", text);
        // Цепочка причины обязана попасть в текст (reqwest Display даёт
        // только «error sending request» — без причины баг не отладить).
        assert!(text.len() > "не скачать подписку http://127.0.0.1:1/…: error sending request".len(),
            "нет причины ошибки: {}", text);
    }

    /// Поднять mihomo с готовым yaml на свободных тестовых портах (temp -d),
    /// убедиться, что порт открылся, и погасить. Ничего в AppData/каналах не трогает.
    fn boot_mihomo_smoke(yaml: &str, label: &str) -> Result<(), String> {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        let free_port = || -> u16 {
            std::net::TcpListener::bind("127.0.0.1:0")
                .ok()
                .and_then(|l| l.local_addr().ok())
                .map(|a| a.port())
                .unwrap_or(0)
        };
        let mut port = free_port();
        let mut api = free_port();
        while api == port || api == 0 {
            api = free_port();
        }
        let exe = crate::process::runtime_file(super::MIHOMO_EXE)?;
        let dir = std::env::temp_dir().join(format!(
            "proxyhydra_sub_boot_{}_{}",
            label,
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("temp dir: {}", e))?;
        let cfg = super::patch_instance_ports(&super::patch_paid_yaml_tree(yaml)?, port, api);
        let path = dir.join("instance.yaml");
        std::fs::write(&path, cfg).map_err(|e| format!("запись конфига: {}", e))?;
        let mut child = Command::new(&exe)
            .arg("-d")
            .arg(&dir)
            .arg("-f")
            .arg(&path)
            .current_dir(&dir)
            .creation_flags(0x08000000)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("не запустить mihomo: {}", e))?;
        let mut up = false;
        for _ in 0..24 {
            if super::port_alive(port) {
                up = true;
                break;
            }
            if let Ok(Some(_)) = child.try_wait() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        let result = if up {
            let _ = child.kill();
            let _ = child.wait();
            Ok(())
        } else {
            let _ = child.kill();
            let out = child.wait_with_output().ok();
            let detail = out
                .map(|o| {
                    format!(
                        "{}{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    )
                })
                .unwrap_or_default();
            Err(format!("mihomo не поднял порт {}: {}", port, detail.trim()))
        };
        let _ = std::fs::remove_dir_all(&dir);
        result
    }

    /// Ручной live-smoke импорта ссылок: `PROXYHYDRA_SUB_SMOKE_FILE` — файл со
    /// ссылками (по одной на строку). Секреты в репо не попадают; печатается
    /// только маскированный URL и итог. Запуск:
    /// `cargo test manual_live_subscription_smoke -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn manual_live_subscription_smoke() {
        let path = std::env::var("PROXYHYDRA_SUB_SMOKE_FILE")
            .expect("задай PROXYHYDRA_SUB_SMOKE_FILE");
        let text = std::fs::read_to_string(&path).expect("файл ссылок");
        let mut failed = 0usize;
        for (i, raw) in text.lines().map(str::trim).filter(|l| !l.is_empty()).enumerate() {
            let n = i + 1;
            let norm = crate::happ_crypt::normalize_subscription_input(raw);
            match norm {
                Err(e) => {
                    failed += 1;
                    println!("#{} normalize ERR: {}", n, e);
                }
                Ok(u) => {
                    if let Some(scheme) = looks_like_uri_input(&u) {
                        let r = (|| -> Result<String, String> {
                            let decoded = crate::subscription::decode_body(&u)?;
                            let build = crate::subscription::build_profile(&decoded)?;
                            super::mihomo_validate_profile(&build.yaml)?;
                            super::patch_paid_yaml_tree(&build.yaml)?;
                            if std::env::var("PROXYHYDRA_SUB_SMOKE_BOOT").as_deref() == Ok("1") {
                                boot_mihomo_smoke(&build.yaml, "uri")?;
                            }
                            Ok(format!(
                                "URI scheme={} nodes={} warnings={}",
                                scheme,
                                build.nodes,
                                build.warnings.len()
                            ))
                        })();
                        match &r {
                            Ok(s) => println!("#{} OK {}", n, s),
                            Err(e) => {
                                failed += 1;
                                println!("#{} ERR {}", n, e);
                            }
                        }
                    } else {
                        let masked = super::mask_subscription_url(&u);
                        let r = (|| -> Result<String, String> {
                            let (build, m) = super::build_subscription_profile(&u, None)?;
                            super::patch_paid_yaml_tree(&build.yaml)?;
                            if std::env::var("PROXYHYDRA_SUB_SMOKE_BOOT").as_deref() == Ok("1") {
                                boot_mihomo_smoke(&build.yaml, "sub")?;
                            }
                            Ok(format!("{} nodes={} warnings={}", m, build.nodes, build.warnings.len()))
                        })();
                        match &r {
                            Ok(s) => println!("#{} OK {}", n, s),
                            Err(e) => {
                                failed += 1;
                                println!("#{} ERR ({}): {}", n, masked, e);
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(failed, 0, "не все ссылки импортировались");
    }

    fn live(id: &str, kind: &str, paid: &str, port: u16) -> (String, String, String, u16) {
        (id.to_string(), kind.to_string(), paid.to_string(), port)
    }

    /// B1: одиночный proxy-URI распознаётся как вход без сети и разбирается
    /// в профиль локально (никакого fetch).
    #[test]
    fn validate_or_route_single_vless_uri_skips_network() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=ws&security=tls#node";
        assert_eq!(looks_like_uri_input(uri), Some("vless://"));
        let decoded = crate::subscription::decode_body(uri).expect("URI-тело");
        let build = crate::subscription::build_profile(&decoded).expect("профиль");
        assert_eq!(build.nodes, 1);
        // Список URI тоже распознаётся по первой непустой строке.
        let list = format!("\n{}\nss://YWVzOnBhc3M@example.org:8388#n2", uri);
        assert_eq!(looks_like_uri_input(&list), Some("vless://"));
        // https-ссылка — не URI-вход (нужна сеть).
        assert_eq!(looks_like_uri_input("https://sub.example.com/x"), None);
    }

    /// B2: локальный/приватный адрес и незашифрованный http — только Direct
    /// (URL с токеном не отправляем через сторонние каналы).
    #[test]
    fn candidates_skip_proxy_for_loopback_and_plain_http() {
        let live = vec![live("paid-1", "paid", "", 7897)];
        for raw in [
            "https://127.0.0.1/sub",
            "https://localhost/sub",
            "https://192.168.1.5/sub",
            "https://[::1]/sub",
            "http://sub.example.com/x",
        ] {
            let u = url::Url::parse(raw).unwrap();
            assert_eq!(
                candidates_core(&u, &live, Some(7903), None),
                vec![FetchTransport::Direct],
                "{}",
                raw
            );
        }
    }

    /// B2: ячейка paid, привязанная к обновляемому профилю, не используется
    /// как транспорт (само-петля), остальные живые каналы — используются.
    #[test]
    fn candidates_exclude_cells_bound_to_refreshed_profile() {
        let u = url::Url::parse("https://sub.example.com/x").unwrap();
        let live = vec![
            live("paid-1", "paid", "subscription.yaml", 7897),
            live("paid-2", "paid", "other.yaml", 7898),
        ];
        let c = candidates_core(&u, &live, None, Some("subscription.yaml"));
        assert!(c.contains(&FetchTransport::Channel {
            id: String::from("paid-2"),
            port: 7898,
            socks: false
        }));
        assert!(!c.iter().any(|t| matches!(t, FetchTransport::Channel { id, .. } if id == "paid-1")));
    }

    /// B2: Direct всегда первый, DPI — socks5h, число фолбэков ограничено.
    #[test]
    fn candidates_direct_first_dpi_socks_and_capped() {
        let u = url::Url::parse("https://sub.example.com/x").unwrap();
        let live = vec![
            live("paid-1", "paid", "", 7897),
            live("paid-2", "paid", "", 7898),
            live("wg-1", "wg", "", 7899),
            live("awg-1", "awg", "", 7900),
        ];
        let c = candidates_core(&u, &live, Some(7903), None);
        assert_eq!(c.first(), Some(&FetchTransport::Direct));
        assert!(c.len() <= super::FETCH_MAX_CHANNELS + 1, "len={}", c.len());
        // Порядок типов детерминирован: paid раньше wg.
        let pos = |pred: &dyn Fn(&FetchTransport) -> bool| c.iter().position(|t| pred(t));
        let paid = pos(&|t| matches!(t, FetchTransport::Channel { id, .. } if id.starts_with("paid")));
        let wg = pos(&|t| matches!(t, FetchTransport::Channel { id, .. } if id.starts_with("wg")));
        assert!(paid.is_some() && wg.is_some() && paid < wg);
        // DPI-транспорт (если попал в лимит) обязан быть socks5h.
        if let Some(FetchTransport::Channel { socks, .. }) =
            c.iter().find(|t| matches!(t, FetchTransport::Channel { id, .. } if id == "dpi"))
        {
            assert!(*socks);
        }
    }
}
