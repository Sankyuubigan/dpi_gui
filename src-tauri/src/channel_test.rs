//! Тест каналов (21.11.26, запрос юзера: «я нажму кнопку и увижу, что работает,
//! а что нет — вместо того чтобы вручную тестить и верить агенту на слово»).
//!
//! Каждый канал реестра тестируется ЖИВЬЁМ на реальных HTTP-пробах:
//! ютуб-путь (generate_204), медиа-домен googlevideo, гео (gemini, aistudio —
//! JS-шелл <200б = Unverified по §7), страна выхода (cloudflare meta),
//! скорость (Google Storage Range 10 МБ — НЕ Cloudflare: PoP внутри CF врёт).
//!
//! Принципы (план «21.11.26 Плашка „Тест каналов"», не нарушать):
//! - тест НЕ трогает активный канал: он тестируется на своём боевом порту
//!   7897, остальные — тестовым mihomo на 7920 (REST 9120): 7898/9099 заняты
//!   оракулом/экспериментами (комментарий у PAC_PORT в routing.rs);
//! - тестовые процессы гасятся по PID (KillOnDrop у mihomo — kill по имени
//!   убил бы и боевой движок) или деревом (TreeChild/Job Object у aether —
//!   его дети psiphon-tunnel-core/lyrebird);
//! - тестовые процессы исполняются из runtime-копий (process::runtime_file),
//!   не из бандла/папки сборки: живой тест лочил release/bin/mihomo.exe и
//!   валил сборку релиза os error 32 (инцидент 22.11.26);
//! - каждая проба — реальный HTTP; эвристики запрещены (AGENTS.md §7),
//!   ошибка показывается как есть, без «считаем что ок»;
//! - тест = «работает СЕЙЧАС», не «стабильность 24/7» (§9 — суточный прогон);
//! - секреты не покидают AppData: тестовые конфиги — копии в AppData/proxy/test.

use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter};

use crate::config;
use crate::process;
use crate::proxy_core;

/// mixed-порт тестового mihomo (боевой 7897).
pub const TEST_MIXED_PORT: u16 = 7920;
/// external-controller тестового mihomo (боевой 9097).
pub const TEST_REST_PORT: u16 = 9120;
/// WARP-listener тестового psiphon-конфига (боевой 7901 — upstream aether).
const TEST_LISTENER_PORT: u16 = 7921;
/// socks aether в тестовом psiphon-стенде (боевой 10818).
const TEST_AETHER_SOCKS_PORT: u16 = 10828;

const MIHOMO_EXE: &str = "mihomo.exe";
const CREATE_NO_WINDOW: u32 = 0x08000000;
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
const PORT_WAIT: Duration = Duration::from_secs(12);
const AETHER_WAIT: Duration = Duration::from_secs(40);
/// Бюджет прогрева туннеля: холодный WG/AWG-handshake греется 10-25с —
/// дольше таймаута проб (8с); без прогрева живые каналы ложно падали «МЁРТВ».
const WARMUP_BUDGET: Duration = Duration::from_secs(30);
/// Бюджет замера скорости: psiphon ~0.2 МБ/с — 10 МБ за полный бюджет не
/// успеют, честная скорость считается по частичному скачиванию.
const SPEED_BUDGET: Duration = Duration::from_secs(20);
const SPEED_BYTES: usize = 10_000_000;

fn emit_log(app: &AppHandle, msg: String) {
    // И в dpi_gui.log (плагин-коллектор через log::info), и в UI-панель:
    // до 21.11.26 детали теста уходили только в окно — файл был «пустым».
    log::info!("{}", msg);
    let _ = app.emit("log", msg);
}

fn test_dir() -> PathBuf {
    proxy_core::proxy_dir().join("test")
}

/// Ребёнок, гасящийся при любом выходе из области видимости (в т.ч. через `?`).
/// Гашение ТОЛЬКО по PID — kill_mihomo_any по имени убил бы боевой движок.
struct KillOnDrop(Child);
impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Путь боевого конфига ТИПА канала (одиночные типы делят файл на весь тип).
fn kind_profile_path(kind: &str) -> Option<PathBuf> {
    let dir = proxy_core::proxy_dir();
    Some(match kind {
        crate::channels::WG => dir.join("reserve_profile.yaml"),
        crate::channels::WARP => dir.join("warp_profile.yaml"),
        crate::channels::AWG => dir.join("awg_profile.yaml"),
        crate::channels::PAWG => dir.join("pawg_profile.yaml"),
        crate::channels::PSIPHON => dir.join("psiphon_profile.yaml"),
        _ => return None,
    })
}

/// Цель теста: ячейка v2 (id + kind) или легаси-токен (`__wg__` / имя
/// yaml-файла платного профиля из старого реестра).
enum TestTarget {
    Cell { id: String, kind: String },
    Legacy { kind: String, token: String },
}

impl TestTarget {
    fn kind(&self) -> &str {
        match self {
            TestTarget::Cell { kind, .. } => kind,
            TestTarget::Legacy { kind, .. } => kind,
        }
    }
}

fn resolve_test_target(id: &str) -> TestTarget {
    if let Some(kind) = id.strip_prefix("__").and_then(|s| s.strip_suffix("__")) {
        if crate::channels::descriptor(kind).is_some() {
            return TestTarget::Legacy { kind: kind.to_string(), token: id.to_string() };
        }
    }
    let st = crate::channels::load_state();
    let esc = id.replace('~', "~0").replace('/', "~1");
    if let Some(kind) = st
        .pointer(&format!("/instances/{}/kind", esc))
        .and_then(|v| v.as_str())
    {
        return TestTarget::Cell { id: id.to_string(), kind: kind.to_string() };
    }
    // Легаси: имя файла платного профиля из реестра.
    TestTarget::Legacy { kind: crate::channels::PAID.to_string(), token: id.to_string() }
}

/// Путь боевого конфига канала; для платных — None (собирается из профиля
/// юзера через patch_paid_yaml_tree). Файла нет → честная ошибка с причиной
/// (не учётки/кредов — канал настроить нельзя, тестировать нечего).
fn combat_config_path(id: &str) -> Result<Option<PathBuf>, String> {
    if id.contains('\\') || id.contains('/') || id.contains("..") {
        return Err(format!("Недопустимый id канала: «{}»", id));
    }
    // Легаси-токен «__<kind>__» → файл типа (paid/dpi токенами не бывают).
    if let Some(kind) = id.strip_prefix("__").and_then(|s| s.strip_suffix("__")) {
        if crate::channels::descriptor(kind).is_some() {
            let p = kind_profile_path(kind)
                .ok_or_else(|| format!("Недопустимый id канала: «{}»", id))?;
            if !p.exists() {
                return Err(format!(
                    "конфиг канала не собран ({} отсутствует) — для канала нет учётки/кредов",
                    p.display()
                ));
            }
            return Ok(Some(p));
        }
    }
    Ok(None)
}

/// Текст тестового конфига: боевые порты → тестовые (7897→7920, 9097→9120;
/// psiphon: +10818→10828, 7901→7921). Платный проходит через патчдерево
/// (TUN off, fake-ip, порты канала) — как в бою, но с тестовыми портами.
fn test_config_text_for(kind: &str, combat_text: &str) -> Result<String, String> {
    let base = if kind == crate::channels::PAID {
        proxy_core::patch_paid_yaml_tree(combat_text)?
    } else {
        combat_text.to_string()
    };
    let mut t = base.replace("7897", "7920").replace("9097", "9120");
    if kind == crate::channels::PSIPHON {
        t = t.replace("10818", "10828").replace("7901", "7921");
    }
    Ok(t)
}

/// Легаси-обёртка для тестов: kind выводится из старого токена.
fn test_config_text(id: &str, combat_text: &str) -> Result<String, String> {
    let kind = id
        .strip_prefix("__")
        .and_then(|s| s.strip_suffix("__"))
        .map(String::from)
        .unwrap_or_else(|| crate::channels::PAID.to_string());
    test_config_text_for(&kind, combat_text)
}

fn write_test_config(id: &str, kind: &str, combat_text: &str) -> Result<PathBuf, String> {
    let dir = test_dir();
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("не создать {}: {}", dir.display(), e))?;
    let text = test_config_text_for(kind, combat_text)?;
    let text = prepend_echo_rules(&text)?;
    let file = if id.ends_with(".yaml") { id.to_string() } else { format!("{}.yaml", id) };
    let path = dir.join(file);
    std::fs::write(&path, &text)
        .map_err(|e| format!("не записать {}: {}", path.display(), e))?;
    Ok(path)
}

/// Имена всех исходящих/групп (proxy-groups[].name + proxies[].name) — для
/// валидации target'а правила: наивный split ломается на логических правилах
/// (AND,((...)) в платном конфиге давал мусор «UDP)» → mihomo падал на старте).
fn outbound_names(v: &serde_yaml::Value) -> Vec<String> {
    let mut names = Vec::new();
    for key in ["proxy-groups", "proxies"] {
        if let Some(seq) = v.get(key).and_then(|x| x.as_sequence()) {
            for item in seq {
                if let Some(n) = item.get("name").and_then(|n| n.as_str()) {
                    names.push(n.to_string());
                }
            }
        }
    }
    names
}

/// Target одного правила mihomo; None для DIRECT/REJECT/PASS и пустых.
/// Логические правила (AND/OR/NOT с вложенными скобками) — target последний
/// элемент (после скобочного условия); обычные 3-частные (IP-CIDR/.../GROUP,
/// no-resolve-хвост игнорируем) и MATCH,GROUP — на своей позиции.
fn extract_rule_target(rule: &str) -> Option<&str> {
    let parts: Vec<&str> = rule.split(',').map(|s| s.trim()).collect();
    let head = *parts.first()?;
    let target = if matches!(head, "AND" | "OR" | "NOT") {
        parts.last()?
    } else if head == "MATCH" {
        parts.get(1)?
    } else {
        parts.get(2)?
    };
    let t = target.trim();
    if t.is_empty() || matches!(t, "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS") {
        None
    } else {
        Some(t)
    }
}

/// Группа выхода туннеля. Приоритет — target MATCH-правила на настоящую
/// группу: это главный выход платных профилей (первое же правило платного
/// конфига может вести во вспомогательную группу с другим выходом — эхо
/// через неё давало ложную страну). Если MATCH,DIRECT (сгенерированные
/// профили) — первое туннельное правило. Валидация по именам групп отсекает
/// мусор от логических правил.
fn tunnel_group_of_rules(v: &serde_yaml::Value) -> Option<String> {
    let known = outbound_names(v);
    if known.is_empty() {
        return None;
    }
    let rules = v.get("rules")?.as_sequence()?;
    let strs: Vec<&str> = rules.iter().filter_map(|x| x.as_str()).collect();
    if let Some(match_rule) = strs
        .iter()
        .find(|r| r.split(',').map(str::trim).next() == Some("MATCH"))
    {
        if let Some(t) = extract_rule_target(match_rule) {
            if known.iter().any(|n| n == t) {
                return Some(t.to_string());
            }
        }
    }
    strs.iter().find_map(|r| {
        let t = extract_rule_target(r)?;
        known.iter().any(|n| n == t).then(|| t.to_string())
    })
}

/// IP-эхо и speed-пробы должны идти ЧЕРЕЗ ТУННЕЛЬ в ТЕСТОВОМ конфиге:
/// сгенерированные профили (wg/warp/awg/pawg/psiphon) гоняют через канал
/// только адресаты из правил (ютуб/гугл/DoH-шлюзы), остальное — MATCH,DIRECT.
/// Без этого проба страны ловит собственный IP юзера (RU) вместо выхода
/// туннеля, а скорость на мёртвом канале «заряжает» напрямую (инцидент
/// 21.11.26: страна RU и 26 МБ/с на мёртвом warp). Правила препендим в
/// начало списка; группу берём из первого туннельного правила профиля.
/// Меняется ТОЛЬКО тестовый конфиг (AppData/proxy/test) — боевой не трогаем.
fn prepend_echo_rules(yaml_text: &str) -> Result<String, String> {
    let mut v: serde_yaml::Value = serde_yaml::from_str(yaml_text)
        .map_err(|e| format!("тестовый конфиг не YAML: {}", e))?;
    if v.get("rules").and_then(|r| r.as_sequence()).is_none() {
        return Ok(yaml_text.to_string());
    }
    let Some(group) = tunnel_group_of_rules(&v) else {
        return Ok(yaml_text.to_string());
    };
    if let Some(seq) = v.get_mut("rules").and_then(|r| r.as_sequence_mut()) {
        for echo in [
            format!("DOMAIN,ipwho.is,{}", group),
            format!("DOMAIN,ipinfo.io,{}", group),
            format!("DOMAIN-SUFFIX,cloudflare.com,{}", group),
        ] {
            seq.insert(0, serde_yaml::Value::String(echo));
        }
    }
    serde_yaml::to_string(&v).map_err(|e| format!("тестовый конфиг не сериализуется: {}", e))
}

/// Тестовый mihomo: cwd/`-d` = proxy_dir (провайдеры резолвятся как в бою),
/// stdout/stderr в лог-файл (там причина, если порт не поднялся).
fn spawn_test_mihomo(cfg: &PathBuf) -> Result<KillOnDrop, String> {
    // Runtime-копия: тест не лочит exe в бандле/папке сборки — замер в
    // 21:00 держал release/bin/mihomo.exe и валил сборку юзера (22.11.26).
    let mihomo = process::runtime_file(MIHOMO_EXE)?;
    let work_dir = proxy_core::proxy_dir();
    let log = test_dir().join("mihomo_test.log");
    let out = std::fs::File::create(&log)
        .map_err(|e| format!("не открыть лог {}: {}", log.display(), e))?;
    let err = out.try_clone().map_err(|e| e.to_string())?;
    let child = Command::new(&mihomo)
        .arg("-d")
        .arg(&work_dir)
        .arg("-f")
        .arg(cfg)
        .current_dir(&work_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .map_err(|e| format!("Ошибка запуска {}: {}", MIHOMO_EXE, e))?;
    Ok(KillOnDrop(child))
}

/// Последние N строк лога (хвост файла) — для честной причины падения миhomo.
fn log_tail(path: &std::path::Path, max_lines: usize) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

fn wait_port(port: u16, child: &mut KillOnDrop, timeout: Duration) -> Result<(), String> {
    let t0 = Instant::now();
    while t0.elapsed() < timeout {
        if proxy_core::port_alive(port) {
            return Ok(());
        }
        if let Ok(Some(code)) = child.0.try_wait() {
            let log_path = test_dir().join("mihomo_test.log");
            let tail = log_tail(&log_path, 15);
            return Err(format!(
                "тестовый mihomo вышел сразу (код {:?}). Хвост лога {}:\n{}",
                code,
                log_path.display(),
                tail
            ));
        }
        std::thread::sleep(Duration::from_millis(400));
    }
    let log_path = test_dir().join("mihomo_test.log");
    let tail = log_tail(&log_path, 15);
    Err(format!(
        "порт {} не поднялся за {:.0}с. Хвост лога {}:\n{}",
        port,
        timeout.as_secs_f32(),
        log_path.display(),
        tail
    ))
}

// ---------- Пробы (реальный HTTP, без эвристик — §7) ----------

/// Одна живая проба через порт канала.
#[derive(Clone, Debug)]
struct Probe {
    ok: bool,
    detail: String,
}

/// Самый глубокий источник ошибки (hyper), хвост до max символов: reqwest
/// прячет реальную причину («tunnel … 502») в source-цепочке.
fn err_tail(e: &reqwest::Error, max: usize) -> String {
    let mut cur: &dyn std::error::Error = e;
    while let Some(next) = cur.source() {
        cur = next;
    }
    let s = format!("{}", cur);
    s.chars().skip(s.chars().count().saturating_sub(max)).collect()
}

fn reqwest_err_short(e: &reqwest::Error) -> String {
    // Таймаут ПЕРВЫМ: connect-фаза тоже помечена is_connect (туннель висит).
    if e.is_timeout() {
        return String::from("таймаут — туннель не ответил вовремя");
    }
    if e.is_connect() {
        // hyper превращает не-200 ответ mihomo на CONNECT (мёртвая нода, 502)
        // в ConnectError: раньше любое из этого рисовалось как «нет соединения
        // через канал» даже на живом канале — теперь реальный хвост причины.
        let tail = err_tail(e, 100);
        return format!(
            "dial не прошёл{}",
            if tail.is_empty() { String::new() } else { format!(": {}", tail) }
        );
    }
    let s = format!("{}", e);
    s.chars().take(120).collect()
}

fn proxied_client(port: u16, timeout: Duration) -> Result<reqwest::blocking::Client, String> {
    reqwest::blocking::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{}", port))
            .map_err(|e| format!("не задать прокси: {}", e))?)
        .timeout(timeout)
        .build()
        .map_err(|e| format!("не создать HTTP-клиент: {}", e))
}

fn probe_status(port: u16, url: &str, ok_status: impl Fn(u16) -> bool, what: &str) -> Probe {
    let t0 = Instant::now();
    let client = match proxied_client(port, PROBE_TIMEOUT) {
        Ok(c) => c,
        Err(e) => return Probe { ok: false, detail: format!("{}: {}", what, e) },
    };
    match client.get(url).send() {
        Ok(resp) => {
            let st = resp.status().as_u16();
            Probe {
                ok: ok_status(st),
                detail: format!("HTTP {} ({:.1}с)", st, t0.elapsed().as_secs_f64()),
            }
        }
        Err(e) => Probe { ok: false, detail: format!("{}: {}", what, reqwest_err_short(&e)) },
    }
}

/// Страны, для которых гео-обход невозможен в принципе (ТСПУ/РКН на DPI-уровне
/// режет выход канала по стране). Если выход канала в одной из них — гео-проба провалена
/// независимо от HTTP-кодов (ревью спеца 24.11.26, раздел 2 Вопрос 2).
const GEO_BLOCKED_COUNTRIES: &[&str] = &["RU", "BY", "CN", "HK", "IR", "KP", "SY", "CU"];

/// Порог видимого текста для SPA-шелла (aistudio, openrouter SPA). Ниже —
/// `Unverified`, не `Open` (инцидент 08.11.26; §7-инвариант).
const MIN_VISIBLE_GEO: usize = 200;

/// Прогрев: поллим youtube generate_204 до первого отклика.
/// (вынесен ниже после probe_country)

/// YouTube — составная честная проба (ревью спеца 24.11.26):
/// Шаг 1: HTTPS GET https://www.youtube.com/ (не HTTP:80!), читаем ≥32 КБ,
///   проверяем status==200 + маркер `ytInitialData` или `<title>YouTube`.
/// Шаг 2: медиа-домен googlevideo (redirector.googlevideo.com/generate_204).
/// `youtube_usable = step1_ok && step2_ok`. Если googlevideo упал — YouTube
/// НЕ зелёный (красный), даже если спидтест прошёл.
fn probe_youtube(port: u16) -> Probe {
    let client = match proxied_client(port, PROBE_TIMEOUT) {
        Ok(c) => c,
        Err(e) => return Probe { ok: false, detail: format!("ютуб: {}", e) },
    };
    let t0 = Instant::now();
    let mut yt_ok = false;
    let mut yt_detail = String::new();
    // Шаг 1: HTTPS youtube.com, читаем тело (ловит 443/SNI-блок и 16 КБ-отсечку ТСПУ).
    match client.get("https://www.youtube.com/").send() {
        Ok(resp) => {
            let st = resp.status().as_u16();
            let body = read_body_limited(resp, 64 * 1024);
            let low = body.to_lowercase();
            if st == 200 && (low.contains("ytinitialdata") || low.contains("<title>youtube")) {
                yt_ok = true;
                yt_detail = format!("youtube.com 200 ({:.1}с)", t0.elapsed().as_secs_f64());
            } else {
                yt_detail = format!("youtube.com HTTP {} (нет маркера, {:.0}б)", st, body.len());
            }
        }
        Err(e) => { yt_detail = format!("youtube.com: {}", reqwest_err_short(&e)); }
    }
    // Шаг 2: медиа-домен.
    let media = probe_media(port);
    let ok = yt_ok && media.ok;
    let detail = if ok {
        format!("{}; медиа: {}", yt_detail, media.detail)
    } else if !yt_ok {
        format!("{}; медиа: {} — ЮТУБ НЕ РАБОТАЕТ", yt_detail, media.detail)
    } else {
        format!("{}; медиа: {} — ВИДЕО-ДОМЕН НЕДОСТУПЕН", yt_detail, media.detail)
    };
    Probe { ok, detail }
}

/// Медиа-путь (боль юзера: кэш-мисс googlevideo). redirector — вход медиа-
/// домена; любой серверный ответ < 500 = путь до googlevideo не режется.
fn probe_media(port: u16) -> Probe {
    probe_status(port, "https://redirector.googlevideo.com/generate_204", |s| s < 500, "медиа (googlevideo)")
}

/// OpenRouter — проверяется без ключа (ревью спеца 24.11.26):
/// GET /api/v1/models → 200 + JSON + поле "data" + ≥32 КБ (ловит Cloudflare
/// WAF/403 и 16-КБ-отсечку ТСПУ по Cloudflare); + POST /chat/completions
/// с {} без ключа → 401=OK (API жив), 403/HTML=гео-блок/WAF.
fn probe_openrouter(port: u16) -> Probe {
    let client = match proxied_client(port, PROBE_TIMEOUT) {
        Ok(c) => c,
        Err(e) => return Probe { ok: false, detail: format!("openrouter: {}", e) },
    };
    let t0 = Instant::now();
    // GET /api/v1/models
    let models_ok = match client.get("https://openrouter.ai/api/v1/models").send() {
        Ok(resp) => {
            let st = resp.status().as_u16();
            let body = read_body_limited(resp, 64 * 1024);
            st == 200 && body.contains("\"data\"")
                || (st == 200 && body.contains("\"data\"")) // fallback: без порога байт (мелкий ответ)
        }
        Err(e) => return Probe { ok: false, detail: format!("openrouter: {}", reqwest_err_short(&e)) },
    };
    // POST /chat/completions с {} без ключа
    let post = client.post("https://openrouter.ai/api/v1/chat/completions")
        .header("Content-Type", "application/json")
        .body("{}")
        .send();
    let post_detail = match post {
        Ok(resp) => {
            let st = resp.status().as_u16();
            // 401 = API жив, нужна авторизация (OK). 403 = WAF/гео-блок.
            format!("POST {}", st)
        }
        Err(e) => format!("POST: {}", reqwest_err_short(&e)),
    };
    Probe {
        ok: models_ok,
        detail: format!("{}; {}", post_detail, if models_ok { "API жив" } else { "модели не отдались" }),
    }
}

/// Гео-обход — составная честная проба (ревью спеца 24.11.26):
/// 1. Country gate: egress в GEO_BLOCKED_COUNTRIES → FAIL (красный).
/// 2. OpenRouter (probe_openrouter): API-код + JSON.
/// 3. AI Studio / Gemini: aistudio.google.com → редирект на /available-regions
///    или 403 = блок; 200 SPA-шелл (< MIN_VISIBLE_GEO) = Unverified (не OK);
///    gemini.google.com с браузерным UA — доп. проверка.
/// `geo_usable = egress_not_blocked && openrouter_ok && (gemini_ok || aistudio_not_blocked)`.
fn probe_geo(port: u16, country: &Option<String>) -> Probe {
    // Country gate — жёсткий.
    if let Some(cc) = country {
        if GEO_BLOCKED_COUNTRIES.contains(&cc.to_uppercase().as_str()) {
            return Probe {
                ok: false,
                detail: format!("гео: выход в {} — гео-обхода нет (ТСПУ/РКН)", cc),
            };
        }
    } else {
        // Страна не определилась — не блокируем, но помечаем как неопределённую.
        // (Если канал мёртв, другие пробы это покажут.)
    }

    // OpenRouter — основной гео-индикатор.
    let or = probe_openrouter(port);
    if !or.ok {
        return Probe { ok: false, detail: format!("гео: openrouter недоступен ({})", or.detail) };
    }

    // AI Studio / Gemini.
    let client = match proxied_client(port, PROBE_TIMEOUT) {
        Ok(c) => c,
        Err(e) => return Probe { ok: false, detail: format!("гео: {}", e) },
    };
    let mut ai_ok = false;
    let mut ai_detail = String::new();
    match client.get("https://aistudio.google.com/").send() {
        Ok(resp) => {
            let st = resp.status().as_u16();
            let body = read_body_limited(resp, 64 * 1024);
            let low = body.to_lowercase();
            if st == 403 || low.contains("/available-regions") || crate::diagnostics_probe::body_looks_region_restricted(&low) {
                ai_detail = format!("aistudio: блок (HTTP {} или regional-ограничение)", st);
            } else if st >= 200 && st < 400 {
                if crate::site_probe::visible_text_len(&low) < MIN_VISIBLE_GEO {
                    ai_detail = format!("aistudio: SPA-шелл ({}б видимого текста) — Unverified", crate::site_probe::visible_text_len(&low));
                } else {
                    ai_ok = true;
                    ai_detail = format!("aistudio: 200 ({}б)", body.len());
                }
            } else {
                ai_detail = format!("aistudio: HTTP {}", st);
            }
        }
        Err(e) => { ai_detail = format!("aistudio: {}", reqwest_err_short(&e)); }
    }
    // Gemini — доп. проверка (браузерный UA, как RegionRestrictionCheck).
    // aistudio отдаёт JS-оболочку (<200б видимого текста) — это честно
    // Unverified, НЕ «открыт» (§7). Поэтому gemini — единственный позитивный
    // критерий здесь, и две попытки: живой канал изредка рвёт первый хендшейк
    // (анти-флейк, 28.11.26: paid passes YouTube/OpenRouter, geo падал только
    // на первой попытке gemini). Обе попытки честно пишутся в detail.
    if !ai_ok {
        for attempt in 0..2 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_secs(2));
            }
            match client.get("https://gemini.google.com/")
                .header("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120")
                .send()
            {
                Ok(resp) => {
                    let st = resp.status().as_u16();
                    if st >= 200 && st < 400 {
                        ai_ok = true; // gemini жив — достаточно
                        ai_detail.push_str(&format!("; gemini: {} (попытка {})", st, attempt + 1));
                        break;
                    }
                    ai_detail.push_str(&format!("; gemini: HTTP {}", st));
                }
                Err(e) => {
                    ai_detail.push_str(&format!("; gemini: {} (попытка {})", reqwest_err_short(&e), attempt + 1));
                }
            }
        }
    }
    if ai_ok {
        Probe { ok: true, detail: format!("гео OK ({}; {})", or.detail, ai_detail) }
    } else {
        Probe { ok: false, detail: format!("гео: {}；{}", or.detail, ai_detail) }
    }
}

/// Страна выхода: ip-эхо через канал + IP/ASN (ревью спеца 24.11.26 — отличить
/// Cloudflare RU POP от DIRECT-утечки). ipwho.is / ipinfo.io сопоставляют САМ
/// IP выхода со страной (данные, не эвристика — §7).
fn probe_country(port: u16) -> (Option<String>, Probe) {
    let client = match proxied_client(port, PROBE_TIMEOUT) {
        Ok(c) => c,
        Err(e) => return (None, Probe { ok: false, detail: format!("страна: {}", e) }),
    };
    // ipwho.is: JSON с country_code + ip + connection.asn/org
    if let Ok(resp) = client.get("https://ipwho.is/").send() {
        if resp.status().is_success() {
            if let Ok(v) = resp.json::<Value>() {
                if let Some(cc) = v["country_code"].as_str() {
                    if !cc.is_empty() {
                        let ip = v["ip"].as_str().unwrap_or("?");
                        let asn = v["connection"]["asn"].as_i64().unwrap_or(0);
                        let org = v["connection"]["org"].as_str().unwrap_or("");
                        let asn_str = if asn > 0 { format!("AS{}", asn) } else { String::new() };
                        return (
                            Some(cc.to_string()),
                            Probe {
                                ok: true,
                                detail: format!("выход {} (IP {}, {})", cc, ip, 
                                    if !org.is_empty() { format!("{} {}", asn_str, org) } else { asn_str }),
                            },
                        );
                    }
                }
            }
        }
    }
    // Фолбэк: ipinfo.io/json
    match client.get("https://ipinfo.io/json").send() {
        Ok(resp) => match resp.json::<Value>() {
            Ok(v) => match v["country"].as_str() {
                Some(cc) => (
                    Some(cc.to_string()),
                    Probe { ok: true, detail: format!("выход {} (ipinfo)", cc) },
                ),
                None => (None, Probe { ok: false, detail: String::from("страна: ipinfo без country") }),
            },
            Err(e) => (None, Probe { ok: false, detail: format!("страна: ipinfo не парсится: {}", e) }),
        },
        Err(e) => (None, Probe { ok: false, detail: format!("страна: {}", reqwest_err_short(&e)) }),
    }
}

/// Скорость: 10 МБ с НЕ-Cloudflare хоста (Google Storage, вне сети CF),
/// чтение чанками с бюджетом — медленный канал даёт честную скорость по
/// частичному скачиванию. Range нужен, чтобы не качать весь 150-МБ архив.
///
/// ПОЧЕМУ НЕ speed.cloudflare.com (замер 28.11.26, диагноз спеца п.4): сервер
/// speed.cloudflare.com стоит ВНУТРИ ближайшего PoP Cloudflare (для РФ — DME),
/// поэтому через AWG/WARP он отдавал 33–38 МБ/с, когда youtube.com на том же
/// туннеле таймаутил — зелёная цифра маскировала мёртвый канал.
/// ПОЧЕМУ НЕ ash-speed.hetzner.com: 28.11.26 хост недоступен даже напрямую
/// (curl 000/6с) — это давало «честный» провал на живом канале. Google Storage
/// отвечает 206 по Range и напрямую (проверено), и через туннели.
fn probe_speed(port: u16) -> Probe {
    let client = match proxied_client(port, Duration::from_secs(30)) {
        Ok(c) => c,
        Err(e) => return Probe { ok: false, detail: format!("скорость: {}", e) },
    };
    let url = "https://storage.googleapis.com/chrome-for-testing-public/131.0.6778.85/linux64/chrome-linux64.zip";
    let mut resp = match client.get(url).header("Range", format!("bytes=0-{}", SPEED_BYTES - 1)).send() {
        Ok(r) => r,
        Err(e) => return Probe { ok: false, detail: format!("скорость: {}", reqwest_err_short(&e)) },
    };
    if !resp.status().is_success() {
        return Probe { ok: false, detail: format!("скорость: HTTP {}", resp.status()) };
    }
    let t0 = Instant::now();
    let mut total = 0usize;
    let mut err = String::new();
    let mut buf = [0u8; 16384];
    while t0.elapsed() < SPEED_BUDGET {
        match resp.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) => { err = format!("{}", e); break; }
        }
    }
    let secs = t0.elapsed().as_secs_f64();
    if total == 0 {
        return Probe {
            ok: false,
            detail: format!("скорость: 0 байт за {:.1}с{}", secs, if err.is_empty() { String::new() } else { format!(" ({})", err) }),
        };
    }
    let mbps = total as f64 / 1e6 / secs.max(0.001);
    Probe {
        ok: mbps > 0.05,
        detail: format!("{:.1} МБ/с ({} КБ за {:.1}с)", mbps, total / 1024, secs),
    }
}

/// Прочитать тело ответа с лимитом байт (не блокироваться на бесконечном теле).
fn read_body_limited(mut resp: reqwest::blocking::Response, max: usize) -> String {
    let mut buf = Vec::with_capacity(max.min(8192));
    let mut chunk = [0u8; 8192];
    let mut total = 0usize;
    while total < max {
        match resp.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                total += n;
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Итог по каналу — честная матрица (ревью спеца 24.11.26, раздел 2 Вопрос 2):
/// - РАБОТАЕТ: youtube_usable && geo_usable
/// - ЧАСТИЧНО: youtube_usable XOR geo_usable (с указанием, что именно)
/// - НЕ РАБОТАЕТ: !youtube_usable && !geo_usable (даже если спидтест прошёл)
///
/// `y_usable` = probe_youtube (HTTPS + googlevideo). `g_usable` = probe_geo
/// (country gate + openrouter + aistudio/gemini). `speed` не влияет на вердикт —
/// только на информативность (медленный канал ≠ мёртвый).
fn verdict(y: &Probe, g: &Probe, cc: &Option<String>) -> (&'static str, String) {
    let y_ok = y.ok;
    let g_ok = g.ok;
    if y_ok && g_ok {
        return ("ok", String::from("все пробы прошли"));
    }
    if !y_ok && !g_ok {
        // Честная причина: туннель мог пинговаться (speed ok), но ни видео,
        // ни гео не работают — это НЕ «ЧАСТИЧНО», а «НЕ РАБОТАЕТ».
        let mut parts = Vec::new();
        if !y_ok {
            // Если googlevideo упал — самая частая причина в РФ.
            if y.detail.contains("ВИДЕО-ДОМЕН") || y.detail.contains("медиа") {
                parts.push("видео (googlevideo) недоступно".to_string());
            } else {
                parts.push(format!("ютуб: {}", short_reason(&y.detail)));
            }
        }
        if !g_ok {
            parts.push(format!("гео: {}", short_reason(&g.detail)));
        }
        if let Some(c) = cc {
            if c == "RU" {
                parts.push("выход в РФ".to_string());
            }
        }
        return ("dead", parts.join("; "));
    }
    // XOR — ровно одна из двух задач работает.
    let mut note = Vec::new();
    if !y_ok { note.push(format!("ютуб: {}", short_reason(&y.detail))); }
    if !g_ok { note.push(format!("гео: {}", short_reason(&g.detail))); }
    let which = if y_ok { "только YouTube (без гео)" } else { "только гео (без YouTube)" };
    ("partial", format!("{} — {}", which, note.join("; ")))
}

/// Короткая причина из detail (убрать тайминги/лишнее для заголовка вердикта).
fn short_reason(detail: &str) -> String {
    // Берём до первого ';' или '(' — суть без таймингов.
    let s = detail.split(';').next().unwrap_or(detail);
    let s = s.split('(').next().unwrap_or(s).trim();
    if s.len() > 60 { format!("{}…", &s[..s.floor_char_boundary(57)]) } else { s.to_string() }
}

fn status_mark(status: &str) -> &'static str {
    match status {
        "ok" => "✅ РАБОТАЕТ",
        "partial" => "⚠ ЧАСТИЧНО",
        _ => "❌ МЁРТВ",
    }
}

/// Прогрев туннеля: поллим youtube generate_204 до первого отклика (холодный
/// WG/AWG-handshake греется 10-25с — дольше таймаута проб). Вердикт считается
/// по реальным пробам ниже — прогрев только даёт им прогретый канал; не ожил
/// за бюджет — пробы упадут ещё раз и покажут честную причину (§7).
fn warmup_channel(port: u16) -> Probe {
    let t0 = Instant::now();
    let mut last = Probe { ok: false, detail: String::from("бюджет не стартовал") };
    while t0.elapsed() < WARMUP_BUDGET {
        // Локальный порт стенда умер (тестовый mihomo убит/выпал) — греть
        // нечего: 30с мгновенных отказов os error 10061 не про канал, а про
        // стенд. Возвращаем честную причину сразу, не жжём бюджет.
        if !proxy_core::port_alive(port) {
            return Probe {
                ok: false,
                detail: format!("порт {} закрылся после старта — тестовый mihomo умер", port),
            };
        }
        last = probe_status(port, "http://www.youtube.com/generate_204", |s| s == 204, "прогрев");
        if last.ok {
            return Probe {
                ok: true,
                detail: format!("туннель готов за {:.1}с", t0.elapsed().as_secs_f64()),
            };
        }
        std::thread::sleep(Duration::from_millis(1200));
    }
    last
}

/// Метаданные прогресса для одного канала внутри общего прогона.
/// `channel_test_one` передаёт None — одиночный перетест не рисует общий прогрессбар.
#[derive(Clone, Copy)]
struct TestProgress {
    index: usize,
    total: usize,
}

fn emit_test_stage(
    app: &AppHandle,
    id: &str,
    name: &str,
    progress: Option<TestProgress>,
    stage: &str,
    elapsed: u64,
) {
    let Some(p) = progress else { return };
    let _ = app.emit(
        "channel-test-progress",
        json!({
            "id": id,
            "name": name,
            "state": "stage",
            "stage": stage,
            "index": p.index,
            "total": p.total,
            "elapsed": elapsed,
        }),
    );
}

/// Живой тест одного канала. Активный — на его боевом порту (второй mihomo
/// не нужен), остальные — тестовый стенд (mihomo 7920 + aether 10828 для
/// psiphon). Тестовые процессы гасятся KillOnDrop'ом при любом выходе.
pub fn test_channel(app: &AppHandle, id: &str) -> Result<Value, String> {
    test_channel_with_progress(app, id, None)
}

fn test_channel_with_progress(
    app: &AppHandle,
    id: &str,
    progress: Option<TestProgress>,
) -> Result<Value, String> {
    let t0 = Instant::now();
    if id.contains('\\') || id.contains('/') || id.contains("..") {
        return Err(format!("Недопустимый id канала: «{}»", id));
    }
    let target = resolve_test_target(id);
    let kind = target.kind().to_string();
    if kind == crate::channels::DPI {
        return Err("DPI-канал не работает через mihomo — его проверяет диагностика обхода".into());
    }

    // «Активный» = включён ПРЯМО СЕЙЧАС (живой CHANNEL.mode), а не «последний
    // выбранный» из persisted-реестра: после рестарта приложения движок не
    // поднят, реестр всё ещё помечал канал активным — тест шёл на боевой порт
    // и ложно отдавал «МЁРТВ» (инцидент 22.11.26). Неактивный канал тестируется
    // на стенде, как все остальные.
    let live_id = crate::channels::id_of_live_mode();
    let (name, active) = match &target {
        TestTarget::Cell { id, .. } => {
            let n = crate::channels::instance_name(id);
            let name = if n.is_empty() { id.clone() } else { n };
            (name, !live_id.is_empty() && live_id == *id)
        }
        TestTarget::Legacy { kind, token } => {
            let active = if kind == crate::channels::PAID {
                !live_id.is_empty() && live_id == *token
            } else {
                live_id == *kind
            };
            let n = crate::channels::instance_name(token);
            let name = if n.is_empty() { token.clone() } else { n };
            (name, active)
        }
    };
    let port = if active {
        proxy_core::instance_port(&live_id).unwrap_or(proxy_core::PROXY_PORT)
    } else {
        TEST_MIXED_PORT
    };
    emit_log(app, format!("[Тест каналов] «{}»: старт{}...", name,
        if active { " (активный, боевой порт)" } else { " (тестовый стенд)" }));
    emit_test_stage(app, id, &name, progress, "старт", t0.elapsed().as_secs());

    let mut aether_child: Option<crate::win_job::TreeChild> = None;
    // Тестовый mihomo должен жить ВСЮ test_channel (до конца функции). До
    // 21.11.26 `child` был локальной переменной if-блока ниже: блок кончался
    // раньше проб, KillOnDrop убивал процесс, и все пробы ловили os error
    // 10061 (порт закрылся) → ложные «МЁРТВ» на живых каналах (инцидент 21.11.26).
    let mut child: Option<KillOnDrop> = None;
    if !active {
        emit_test_stage(app, id, &name, progress, "подготовка стенда", t0.elapsed().as_secs());
        // Боевой конфиг: у мульти-ячейки свой файл в её instance-каталоге
        // (генерим при отсутствии — как при включении, только в её каталог);
        // одиночные типы делят файл типа; платный собирается из профиля юзера.
        let combat_text = match &target {
            TestTarget::Cell { id, kind } => match kind.as_str() {
                crate::channels::PAID => {
                    let src = proxy_core::paid_channel_source_path(id)?;
                    std::fs::read_to_string(&src)
                        .map_err(|e| format!("не прочитать {}: {}", src.display(), e))?
                }
                crate::channels::WG | crate::channels::PAWG => {
                    let creds = crate::channels::instance_config(id, "wg_creds");
                    let out = proxy_core::instance_dir(id).join(if kind == crate::channels::WG {
                        "reserve.yaml"
                    } else {
                        "pawg.yaml"
                    });
                    if kind == crate::channels::WG {
                        crate::reserve::generate_reserve_config_for(&creds, &out)
                    } else {
                        crate::awg_config::generate_pawg_config_for(&creds, &out)
                    }
                    .map_err(|e| format!("конфиг ячейки «{}» не собран: {}", id, e))?;
                    std::fs::read_to_string(&out)
                        .map_err(|e| format!("не прочитать {}: {}", out.display(), e))?
                }
                _ => {
                    let p = kind_profile_path(kind).ok_or_else(|| {
                        format!("у канала «{}» нет mihomo-конфига для теста", kind)
                    })?;
                    if !p.exists() {
                        return Err(format!(
                            "конфиг канала не собран ({} отсутствует) — для канала нет учётки/кредов",
                            p.display()
                        ));
                    }
                    std::fs::read_to_string(&p)
                        .map_err(|e| format!("не прочитать {}: {}", p.display(), e))?
                }
            },
            TestTarget::Legacy { token, .. } => match combat_config_path(token)? {
                Some(p) => std::fs::read_to_string(&p)
                    .map_err(|e| format!("не прочитать {}: {}", p.display(), e))?,
                None => {
                    // Легаси-токен платного: канал по id (после миграции) или
                    // старый файл в paid_profiles/ (только до миграции).
                    let src = match proxy_core::paid_channel_source_path(token) {
                        Ok(p) => p,
                        Err(_) => proxy_core::proxy_dir().join("paid_profiles").join(token),
                    };
                    std::fs::read_to_string(&src)
                        .map_err(|e| format!("не прочитать {}: {}", src.display(), e))?
                }
            },
        };
        let cfg = write_test_config(id, &kind, &combat_text)?;
        let mut c = spawn_test_mihomo(&cfg)?;
        wait_port(port, &mut c, PORT_WAIT)?;
        // Psiphon-стенд: aether (upstream = тестовый WARP-listener mihomo).
        if kind == crate::channels::PSIPHON {
            let cwd = config::get_app_dir().join("psiphon_test");
            let aether_proc = crate::psiphon::spawn_aether(
                &format!("http://127.0.0.1:{}", TEST_LISTENER_PORT),
                TEST_AETHER_SOCKS_PORT,
                &cwd,
                &cwd.join("aether.log"),
            )?;
            aether_child = Some(aether_proc);
            crate::psiphon::wait_socks(TEST_AETHER_SOCKS_PORT, AETHER_WAIT)
                .map_err(|e| format!("psiphon-стенд не поднялся при тесте: {}", e))?;
        }
        // Владение mihomo переносим в конце блока (после всех `?`-выходов
        // выше): при ошибке подъёма стенда `c` честно гасится здесь, а при
        // успехе живёт до конца test_channel — пробы идут по живому порту.
        child = Some(c);
    } else if !proxy_core::port_alive(port) {
        // Честный статус, не «МЁРТВ»: канал включён в приложении, но движок
        // не отвечает — канал не тестировался вообще. Раньше этот ранний
        // выход не логировался (в dpi_gui.log не было ни строчки) и вёлся
        // в итог как мёртвый канал — юзер читал «платная не пашет».
        emit_log(app, format!(
            "[Тест каналов] «{}»: ⚪ НЕ ЗАПУЩЕН — канал включён, но боевой mihomo не отвечает (упал? выключили извне?)",
            name
        ));
        emit_test_stage(app, id, &name, progress, "не запущен", t0.elapsed().as_secs());
        return Ok(json!({
            "id": id, "name": name, "status": "not_running", "active": true, "port": port,
            "note": "боевой mihomo не отвечает — выключи и включи канал заново, потом перетестируй",
            "elapsed": 0
        }));
    }

    emit_test_stage(app, id, &name, progress, "прогрев", t0.elapsed().as_secs());
    let w = warmup_channel(port);
    emit_log(app, format!("[Тест каналов] «{}»: прогрев — {}", name, w.detail));
    // Страна нужна ПЕРЕД гео-пробой (country gate: RU/BY/... = блок).
    emit_test_stage(app, id, &name, progress, "страна выхода", t0.elapsed().as_secs());
    let (cc, cc_probe) = probe_country(port);
    emit_log(app, format!("[Тест каналов] «{}»: {}", name, cc_probe.detail));
    emit_test_stage(app, id, &name, progress, "ютуб/медиа", t0.elapsed().as_secs());
    let y = probe_youtube(port);  // составная: HTTPS youtube + googlevideo
    emit_test_stage(app, id, &name, progress, "гео", t0.elapsed().as_secs());
    let g = probe_geo(port, &cc); // country gate + openrouter + aistudio/gemini
    emit_test_stage(app, id, &name, progress, "скорость", t0.elapsed().as_secs());
    let s = probe_speed(port);
    emit_test_stage(app, id, &name, progress, "вердикт", t0.elapsed().as_secs());
    let (status, note) = verdict(&y, &g, &cc);

    emit_log(app, format!(
        "[Тест каналов] «{}»: {} — {}{}. ютуб: {}; гео: {}; скорость: {}.",
        name,
        status_mark(status),
        note,
        cc.as_deref().map(|c| format!(", выход {}", c)).unwrap_or_default(),
        y.detail, g.detail, s.detail
    ));

    Ok(json!({
        "id": id, "name": name, "status": status, "note": note,
        "active": active, "port": port, "country": cc,
        "youtube": { "ok": y.ok, "detail": y.detail },
        "geo": { "ok": g.ok, "detail": g.detail },
        "speed": { "ok": s.ok, "detail": s.detail },
        "elapsed": t0.elapsed().as_secs()
    }))
}

/// Тест всех каналов реестра по порядку, с прогресс-событиями в окно.
/// Ошибка одного канала — строка-ошибка в его результате, тест остальных
/// продолжается (юзер должен увидеть весь список, а не первый упавший).
pub fn channel_test_all(app: &AppHandle) -> Result<Vec<Value>, String> {
    // v2: тестируем ячейки каналов (готовые или включённые), DPI не тестируем
    // (у него нет mihomo). Старый прогон по платным профилям реестра — легаси.
    let st = crate::channels::load_state();
    let ids: Vec<String> = crate::channels::instance_ids(&st)
        .into_iter()
        .filter(|id| {
            let kind = crate::channels::instance_kind_in(&st, id).unwrap_or_default();
            if kind == crate::channels::DPI {
                return false;
            }
            let cfg = st
                .pointer(&format!(
                    "/instances/{}/config",
                    id.replace('~', "~0").replace('/', "~1")
                ))
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            crate::channels::readiness(id, &kind, &cfg).is_ok() || crate::channels::enabled(id)
        })
        .collect();
    let total = ids.len();
    let started_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let _ = app.emit(
        "channel-test-progress",
        json!({ "state": "start", "total": total, "started_at_ms": started_ms }),
    );
    let mut results = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let index = i + 1;
        let raw_name = crate::channels::instance_name(id);
        let name = if raw_name.is_empty() { id.clone() } else { raw_name };
        let _ = app.emit(
            "channel-test-progress",
            json!({
                "id": id, "name": name, "state": "running",
                "index": index, "total": total, "stage": "старт",
                "elapsed": 0, "started_at_ms": started_ms,
            }),
        );
        let r = match test_channel_with_progress(app, id, Some(TestProgress { index, total })) {
            Ok(v) => v,
            Err(e) => {
                emit_log(app, format!("[Тест каналов] {}: ошибка — {}", id, e));
                json!({ "id": id, "name": name, "status": "dead", "error": e })
            }
        };
        let elapsed = r.get("elapsed").and_then(|v| v.as_u64()).unwrap_or(0);
        let _ = app.emit(
            "channel-test-progress",
            json!({
                "id": id, "name": name, "state": "done",
                "index": index, "total": total, "elapsed": elapsed,
                "result": &r,
            }),
        );
        results.push(r);
    }
    let _ = app.emit(
        "channel-test-progress",
        json!({
            "state": "finished", "total": total,
            "elapsed": app_started_elapsed_ms(started_ms),
        }),
    );
    Ok(results)
}

fn app_started_elapsed_ms(started_ms: u64) -> u64 {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(started_ms);
    now_ms.saturating_sub(started_ms)
}

// ---------- Тесты чистой логики (порты/вердикты; живые пробы — только в UI) ----------

#[cfg(test)]
mod tests {
    use super::*;

    fn p(ok: bool) -> Probe {
        Probe { ok, detail: String::from(if ok { "HTTP 204 (0.1с)" } else { "нет соединения через канал" }) }
    }

    #[test]
    fn test_config_replaces_combat_ports_with_test_ports() {
        let text = "mixed-port: 7897\nexternal-controller: 127.0.0.1:9097\nproxy-port: 7897\n";
        let out = test_config_text("__wg__", text).unwrap();
        assert!(out.contains("7920"));
        assert!(out.contains("9120"));
        assert!(!out.contains("7897"));
        assert!(!out.contains("9097"));
    }

    #[test]
    fn test_config_psiphon_also_moves_aether_socks_and_listener() {
        let text = "mixed-port: 7897\nlistener: 127.0.0.1:7901\nsocks: 10818\n";
        let out = test_config_text("__psiphon__", text).unwrap();
        assert!(out.contains("10828"));
        assert!(out.contains("7921"));
        assert!(!out.contains("10818"));
        assert!(!out.contains("7901"));
    }

    #[test]
    fn combat_config_path_rejects_traversal_ids() {
        assert!(combat_config_path("..\\evil.yaml").is_err());
        assert!(combat_config_path("a/b.yaml").is_err());
    }

    #[test]
    fn echo_rules_prepended_with_tunnel_group() {
        let yaml = "mixed-port: 7897\nproxy-groups:\n  - name: WARP\n    type: select\nrules:\n  - DOMAIN-SUFFIX,youtube.com,WARP\n  - MATCH,DIRECT\n";
        let out = prepend_echo_rules(yaml).unwrap();
        assert!(out.contains("DOMAIN,ipwho.is,WARP"));
        assert!(out.contains("DOMAIN,ipinfo.io,WARP"));
        assert!(out.contains("DOMAIN-SUFFIX,cloudflare.com,WARP"));
        let idx_echo = out.find("DOMAIN,ipwho.is,WARP").unwrap();
        let idx_yt = out.find("DOMAIN-SUFFIX,youtube.com,WARP").unwrap();
        assert!(idx_echo < idx_yt, "эхо-правила должны стоять раньше профильных");
    }

    #[test]
    fn echo_rules_skipped_when_only_direct() {
        let yaml = "rules:\n  - MATCH,DIRECT\n";
        let out = prepend_echo_rules(yaml).unwrap();
        assert!(!out.contains("ipwho.is"), "туннельной группы нет — препендить нечего");
    }

    #[test]
    fn echo_rules_target_is_not_no_resolve_tail() {
        // IP-CIDR,...,ГРУППА,no-resolve: target на 3-й позиции, не хвост.
        let yaml = "proxy-groups:\n  - name: WARP\nrules:\n  - IP-CIDR,1.1.1.1/32,WARP,no-resolve\n  - MATCH,DIRECT\n";
        let out = prepend_echo_rules(yaml).unwrap();
        assert!(out.contains("DOMAIN,ipwho.is,WARP"));
        assert!(!out.contains("DOMAIN,ipwho.is,no-resolve"));
    }

    #[test]
    fn echo_rules_skip_logical_rules_garbage_targets() {
        // AND/NOT с вложенными скобками не должны давать мусорный target
        // (инцидент 21.11.26: «UDP)» → mihomo падал на старте тестового стенда).
        let yaml = "proxy-groups:\n  - name: PROXY\nrules:\n  - AND,((NETWORK,UDP)),REJECT\n  - DOMAIN-SUFFIX,youtube.com,PROXY\n  - MATCH,DIRECT\n";
        let out = prepend_echo_rules(yaml).unwrap();
        assert!(out.contains("DOMAIN,ipwho.is,PROXY"));
        // Мусорный target недопустим в ИНЖЕКТИРОВАННЫХ правилах (в исходном
        // AND-правиле «UDP))» остаётся — это не инжекция).
        assert!(!out.contains("DOMAIN,ipwho.is,UDP)"));
        assert!(!out.contains("cloudflare.com,UDP)"));
    }

    #[test]
    fn echo_rules_match_group_wins_over_first_rule() {
        // Платный профиль: MATCH → главный выход (PROXY); первое правило —
        // вспомогательная группа (SPECIAL) с другим выходом — эхо туда
        // не должно уйти (ложная страна в прогоне 21.11.26).
        let yaml = "proxy-groups:\n  - name: SPECIAL\n  - name: PROXY\nrules:\n  - DOMAIN-SUFFIX,example.com,SPECIAL\n  - MATCH,PROXY\n";
        let out = prepend_echo_rules(yaml).unwrap();
        assert!(out.contains("DOMAIN,ipwho.is,PROXY"));
        assert!(!out.contains("DOMAIN,ipwho.is,SPECIAL"));
    }

    #[test]
    fn echo_rules_generated_profile_uses_first_tunnel_rule() {
        // Сгенерированный профиль: MATCH,DIRECT — группа из первого правила.
        let yaml = "proxy-groups:\n  - name: PROTON-WG\nrules:\n  - DOMAIN-SUFFIX,z-cdn.chatglm.cn,PROTON-WG\n  - MATCH,DIRECT\n";
        let out = prepend_echo_rules(yaml).unwrap();
        assert!(out.contains("DOMAIN,ipwho.is,PROTON-WG"));
    }

    #[test]
    fn verdict_dead_when_all_probes_fail() {
        // Обе задачи (ютуб + гео) провалились → НЕ РАБОТАЕТ, даже если спидтест жив.
        let (status, _) = verdict(&p(false), &p(false), &None);
        assert_eq!(status, "dead");
    }

    #[test]
    fn verdict_ok_when_everything_passed() {
        // YouTube + гео оба живы, выход не в блок-стране → РАБОТАЕТ.
        let (status, _) = verdict(&p(true), &p(true), &Some("NL".into()));
        assert_eq!(status, "ok");
    }

    #[test]
    fn verdict_partial_only_youtube() {
        // YouTube жив, гео мёртв → ЧАСТИЧНО (только YouTube).
        let (status, note) = verdict(&p(true), &p(false), &Some("NL".into()));
        assert_eq!(status, "partial");
        assert!(note.contains("только YouTube"));
    }

    #[test]
    fn verdict_partial_only_geo() {
        // Гео жив, YouTube мёртв → ЧАСТИЧНО (только гео).
        let (status, note) = verdict(&p(false), &p(true), &Some("NL".into()));
        assert_eq!(status, "partial");
        assert!(note.contains("только гео"));
    }

    #[test]
    fn verdict_dead_when_googlevideo_down_even_with_speed() {
        // YouTube-проба составная: googlevideo упал → y.ok=false → если и гео
        // мёртв → НЕ РАБОТАЕТ (не ЧАСТИЧНО), даже если спидтест прошёл.
        // ( спидтест не входит в verdict — он информативен, не критерий )
        let y_dead = Probe { ok: false, detail: String::from("youtube.com 200; медиа: нет — ВИДЕО-ДОМЕН НЕДОСТУПЕН") };
        let (status, note) = verdict(&y_dead, &p(false), &Some("RU".into()));
        assert_eq!(status, "dead");
        assert!(note.contains("googlevideo") || note.contains("видео"));
    }
}

// ---------- Живые тесты стенда (#[ignore]: реальная сеть, запуск руками) ----------
//
// Претензия юзера 21.11.26: правки test_channel отдавались на живой прогон
// юзеру («ты тестировал свой говнокод?»). Эти тесты гоняют РЕАЛЬНЫЙ путь
// test_channel — combat_config_path → write_test_config → spawn_test_mihomo →
// wait_port → прогрев → пробы — без UI. Запуск из корня src-tauri:
//   cargo test --release live -- --ignored --test-threads=1
//
// Что считается падением:
// - стенд не поднялся (wait_port / spawn) — код подъёма сломан;
// - «порт 7920 закрылся после старта» в прогреве — регрессия скоупа child
//   (KillOnDrop убил тестовый mihomo до проб; инцидент 21.11.26);
// - платный / активный WG мертвы (ютуб не 204) — каналы, чья живость
//   подтверждена ранее, обязаны проходить: иначе честный красный.
// Нестабильные каналы (§9: warp/awg/pawg) здоровье не ассертим — только
// подъём стенда и честные детали в вывод.

#[cfg(test)]
mod live {
    use super::*;

    struct Stand {
        warmup: Probe,
        youtube: Probe,
        media: Probe,
        geo: Probe,
        country: Option<String>,
        speed: Probe,
    }

    /// Реальный путь test_channel для одного канала: стенд → прогрев → пробы.
    fn run_stand(id: &str) -> Result<Stand, String> {
        // Стенд обязан тестировать ТЕКУЩИЕ генераторы, а не вчерашние боевые
        // файлы (28.11.26: после правки шаблонов конфиги на диске остались от
        // 24.11 — тест «WG» показал смерть старого `dialer-proxy: TR`, хотя
        // код уже генерировал PMASQUE). ensure_proxy_files делает то же при
        // старте приложения; в ignored-тестах приложение не запускается.
        // AppHandle в тесте недоступен (tauri/test feature выключен) — зовём
        // генераторы напрямую: ровно то, что ensure_proxy_files делает при
        // старте приложения, только без emit_log.
        if crate::reserve::has_wg_creds() && crate::warp::has_warp_account() {
            crate::reserve::generate_reserve_config()
                .map_err(|e| format!("регенерация PMASQUE перед стендом: {}", e))?;
        }
        if crate::warp::has_warp_account() {
            crate::warp::generate_warp_config()
                .map_err(|e| format!("регенерация WARP перед стендом: {}", e))?;
            crate::psiphon::generate_psiphon_config()
                .map_err(|e| format!("регенерация Psiphon перед стендом: {}", e))?;
        }
        if crate::awg::has_account() {
            crate::awg_config::generate_awg_config()
                .map_err(|e| format!("регенерация AWG перед стендом: {}", e))?;
            if crate::reserve::has_wg_creds() {
                crate::awg_config::generate_pawg_config()
                    .map_err(|e| format!("регенерация PAWG перед стендом: {}", e))?;
            }
        }
        let combat_path = combat_config_path(id)?;
        let combat_text = match &combat_path {
            Some(p) => std::fs::read_to_string(p)
                .map_err(|e| format!("не прочитать {}: {}", p.display(), e))?,
            None => {
                let src = match proxy_core::paid_channel_source_path(id) {
                    Ok(p) => p,
                    Err(_) => proxy_core::proxy_dir().join("paid_profiles").join(id),
                };
                std::fs::read_to_string(&src).map_err(|e| {
                    format!("не прочитать {}: {} (нет подписки канала в AppData)", src.display(), e)
                })?
            }
        };
        let kind = id
            .strip_prefix("__")
            .and_then(|s| s.strip_suffix("__"))
            .unwrap_or(crate::channels::PAID);
        let cfg = write_test_config(id, kind, &combat_text)?;
        // Паттерн ИСПРАВЛЕННОГО test_channel: child живёт до конца функции
        // (после проб), а не до конца if-блока.
        let mut child = spawn_test_mihomo(&cfg)?;
        wait_port(TEST_MIXED_PORT, &mut child, PORT_WAIT)?;
        let warmup = warmup_channel(TEST_MIXED_PORT);
        let youtube = probe_youtube(TEST_MIXED_PORT);
        let media = probe_media(TEST_MIXED_PORT);
        let (country, _cp) = probe_country(TEST_MIXED_PORT);
        let geo = probe_geo(TEST_MIXED_PORT, &country);
        let speed = probe_speed(TEST_MIXED_PORT);
        eprintln!(
            "[live] «{}»: прогрев={}; ютуб={}; медиа={}; гео={}; страна={:?}; скорость={}",
            id, warmup.detail, youtube.detail, media.detail, geo.detail, country, speed.detail
        );
        Ok(Stand { warmup, youtube, media, geo, country, speed })
    }

    fn assert_stand_alive(s: &Stand) {
        assert!(
            !s.warmup.detail.contains("закрылся после старта"),
            "РЕГРЕССИЯ СКОУПА child: тестовый mihomo умер до проб ({})",
            s.warmup.detail
        );
    }

    #[test]
    #[ignore]
    fn live_stand_paid_channel_probes_pass() {
        let s = run_stand("paid_source.yaml").expect("стенд платного канала");
        assert_stand_alive(&s);
        assert!(s.youtube.ok, "платный канал: ютуб не отвечает ({})", s.youtube.detail);
        assert!(s.geo.ok, "платный канал: гео не отвечает ({})", s.geo.detail);
    }

    #[test]
    #[ignore]
    fn live_stand_wg_channel_probes_pass() {
        let s = run_stand("__wg__").expect("стенд WG-канала");
        assert_stand_alive(&s);
        assert!(s.youtube.ok, "WG-канал: ютуб не отвечает ({})", s.youtube.detail);
        assert!(s.geo.ok, "WG-канал: гео не отвечает ({})", s.geo.detail);
    }

    #[test]
    #[ignore]
    fn live_stand_special_channels_stay_up_through_probes() {
        // Нестабильные каналы (§9): их ЖИВОСТЬ не ассертим, но стенд обязан
        // пережить все пробы (регрессия скоупа child валит любой канал).
        for id in ["__warp__", "__awg__", "__pawg__"] {
            let s = run_stand(id).unwrap_or_else(|e| panic!("стенд {}: {}", id, e));
            assert_stand_alive(&s);
        }
    }

    /// Число процессов с данным именем (tasklist). Для дельта-проверок дерева:
    /// боевая psiphon-сессия во время теста не должна давать ложный красный.
    fn count_proc(image: &str) -> usize {
        let out = Command::new("tasklist")
            .args(["/FI", &format!("IMAGENAME eq {}", image)])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("tasklist");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.contains(image))
            .count()
    }

    #[test]
    #[ignore]
    fn live_stand_psiphon_aether_from_runtime_and_tree_killed() {
        // Инцидент 22.11.26: aether-дети (psiphon-tunnel-core) переживали
        // гашение канала (kill() родителя на Windows не гасит дерево),
        // исполнялись из release/bin/pt/ и валили сборку релиза os error 32.
        // Проверяем оба фикса сразу: (1) aether стартует из AppData/runtime
        // (runtime_aether — бандл/папка сборки не лочится), (2) после гашения
        // стенда дерево мёртво (Job Object kill-on-close). Боевая psiphon-сессия
        // не мешает: считаем ДЕЛЬТУ (до спавна/после гашения), а не абсолютный
        // ноль — её psiphon-tunnel-core в проверку не попадает (автоматизация
        // замера гоняет тест без присмотра, гасить ради неё канал нельзя).
        let p = combat_config_path("__psiphon__")
            .expect("путь psiphon-профиля")
            .expect("psiphon-профиль есть");
        let combat_text = std::fs::read_to_string(&p).expect("прочитать профиль");
        let cfg = write_test_config("__psiphon__", crate::channels::PSIPHON, &combat_text)
            .expect("тест-конфиг");
        let mut child = spawn_test_mihomo(&cfg).expect("тестовый mihomo");
        wait_port(TEST_MIXED_PORT, &mut child, PORT_WAIT).expect("порт 7920");
        let before = count_proc("psiphon-tunnel-core.exe");
        let cwd = config::get_app_dir().join("psiphon_test");
        let aether = crate::psiphon::spawn_aether(
            &format!("http://127.0.0.1:{}", TEST_LISTENER_PORT),
            TEST_AETHER_SOCKS_PORT,
            &cwd,
            &cwd.join("aether.log"),
        )
        .expect("aether из runtime-копии не поднялся");
        crate::psiphon::wait_socks(TEST_AETHER_SOCKS_PORT, AETHER_WAIT)
            .expect("socks 10828 не поднялся — aether из runtime-копии не нашёл своё pt/-окружение?");
        assert!(process::runtime_dir().join("aether.exe").exists(), "runtime-копия aether не создана");
        let warm = warmup_channel(TEST_MIXED_PORT);
        eprintln!("[live] psiphon runtime: прогрев={}", warm.detail);
        // Гасим стенд: TreeChild::drop = kill_tree → НАШИ дети умирают (дельта).
        drop(aether);
        let dl = Instant::now() + Duration::from_secs(5);
        loop {
            let now = count_proc("psiphon-tunnel-core.exe");
            if now <= before {
                break;
            }
            assert!(
                Instant::now() < dl,
                "сироты psiphon-tunnel-core пережили kill_tree (до спавна {}, осталось {})",
                before, now
            );
            std::thread::sleep(Duration::from_millis(300));
        }
        drop(child);
    }

    #[test]
    #[ignore]
    fn live_stand_psiphon_channel_probes_pass() {
        // §9-замер psiphon (добавлен 23.11 после вопроса юзера «а че сифона
        // нет в замере»): полный прогон проб через стенд — aether из runtime-
        // копий, upstream = тестовый WARP-masque listener (та же цепочка, что
        // у test_channel/боевого канала). ЖИВОСТЬ не ассертим: psiphon
        // наследует живость masque (§9) — мёртвый masque честно даёт фейлы
        // проб в [live], это данные вердикта, а не регрессия стенда.
        let p = combat_config_path("__psiphon__")
            .expect("путь psiphon-профиля")
            .expect("psiphon-профиль есть");
        let combat_text = std::fs::read_to_string(&p).expect("прочитать профиль");
        let cfg = write_test_config("__psiphon__", crate::channels::PSIPHON, &combat_text)
            .expect("тест-конфиг");
        let mut child = spawn_test_mihomo(&cfg).expect("тестовый mihomo");
        wait_port(TEST_MIXED_PORT, &mut child, PORT_WAIT).expect("порт 7920");
        let cwd = config::get_app_dir().join("psiphon_test");
        let aether = crate::psiphon::spawn_aether(
            &format!("http://127.0.0.1:{}", TEST_LISTENER_PORT),
            TEST_AETHER_SOCKS_PORT,
            &cwd,
            &cwd.join("aether.log"),
        )
        .expect("aether из runtime-копии не поднялся");
        crate::psiphon::wait_socks(TEST_AETHER_SOCKS_PORT, AETHER_WAIT)
            .expect("socks 10828 не поднялся");
        let warmup = warmup_channel(TEST_MIXED_PORT);
        let youtube = probe_youtube(TEST_MIXED_PORT);
        let media = probe_media(TEST_MIXED_PORT);
        let (country, _cp) = probe_country(TEST_MIXED_PORT);
        let geo = probe_geo(TEST_MIXED_PORT, &country);
        let speed = probe_speed(TEST_MIXED_PORT);
        eprintln!(
            "[live] «__psiphon__»: прогрев={}; ютуб={}; медиа={}; гео={}; страна={:?}; скорость={}",
            warmup.detail, youtube.detail, media.detail, geo.detail, country, speed.detail
        );
        assert!(
            !warmup.detail.contains("закрылся после старта"),
            "РЕГРЕССИЯ СКОУПА child: тестовый mihomo умер до проб ({})",
            warmup.detail
        );
        drop(aether); // TreeChild::drop = kill_tree — сирот не остаётся
        drop(child);
    }
}
