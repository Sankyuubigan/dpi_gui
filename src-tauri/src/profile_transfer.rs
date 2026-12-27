//! Тикет 4b (1/2): перенос настроек Windows ↔ Android — сторона Windows.
//!
//! ## Схема бандла v1 (SSOT — этот файл; сторона Android читает её отсюда)
//!
//! ```json
//! {
//!   "schema": 1,
//!   "app": "proxyhydra",
//!   "created_at": 1798339473,
//!   "source_os": "windows",
//!   "channels": { "version": 2, "instances": { "<id>": { "kind", "name", "enabled", "config" } }, "order": [] },
//!   "paid_channels": [ { "id": "sub1", "yaml": "<текст>", "meta": { ... } } ],
//!   "wg_creds": { "<creds_id>": { ... } },
//!   "profiles": { "files": { "warp_profile.yaml": "<текст>" }, "paid_profiles": { ... } },
//!   "app_settings": { "game_filter": false }
//! }
//! ```
//!
//! Что НЕ уезжает в бандл (вырезается конструктивно, deny-by-default):
//! - каналы: `port`, `intercept`, `slot`, `pac_instance` (Windows-специфика);
//! - `config` инстанса: всё, кроме белого списка [`PORTABLE_INSTANCE_CONFIG`]
//!   (URL подписки, токены и прочие секреты не попадают в принципе);
//! - настройки приложения: пути (`cookie_dir`), локальный браузер, DPI-профили
//!   Windows-движка, HWID/device id, ключи подписи (`signing*`), а также любое
//!   значение, похожее на Windows-путь (`C:\…`, `\\server\…`);
//! - `app_routes.json` (маршруты по .exe), `server.json` (локальный токен
//!   управления демоном), логи, стабильность, списки хостов.
//!
//! Секреты (`paid_channels/*.yaml`, `paid_channels/*.json` с URL подписки,
//! `wg_creds.json`, профили WARP/AWG, ключ QR-сессии) НИКОГДА не пишутся в лог
//! и не возвращаются в UI-ответах. Единственное исключение — сам QR/URI в
//! [`profile_export_qr`], где ключ живёт по замыслу.
//!
//! ## Шифрование
//! - QR-путь: `start_lan_handoff_with_scheme` сам шифрует бандл одноразовым
//!   ключом, который лежит только в QR-ссылке (`localpair://pair?...`); рядом
//!   поднимается HTTP-выдача на TTL [`HANDOFF_TTL_SEC`]. Поэтому получателю
//!   (`fetch_lan_handoff_with_scheme`) не нужен пароль — `export_encrypted` /
//!   `import_encrypted` тут неприменимы (пароль неоткуда взять).
//! - Файл: `export_encrypted(bundle, password)` → `.profileh`-файл (лимит
//!   [`MAX_BUNDLE_BYTES`]); `import_encrypted` на приёме. Пароль задаёт
//!   пользователь; если он не задан — используется встроенная фраза
//!   [`FILE_PASSPHRASE_FALLBACK`] (защита от случайного просмотра, НЕ от
//!   целенаправленной атаки — это честно отражено в справке UI).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use profile_transfer_core::{self as ptc, DEFAULT_TTL_SEC, NEUTRAL_SCHEME};
use serde::Serialize;
use serde_json::{json, Map, Value};

/// Версия схемы бандла.
pub const SCHEMA_V1: u64 = 1;
/// Метка приложения-источника (чужой бандл отвергается).
pub const APP_TAG: &str = "proxyhydra";
/// Жёсткий лимит бандла (и файла) — 64 КБ.
pub const MAX_BUNDLE_BYTES: usize = 64 * 1024;
/// Время жизни LAN-выдачи (QR) в секундах.
pub const HANDOFF_TTL_SEC: u64 = DEFAULT_TTL_SEC;
/// Парольная фраза файлового обмена, когда пользователь не задал свою.
pub const FILE_PASSPHRASE_FALLBACK: &str = "proxyhydra-profile-file-v1";

/// Белый список ключей `config` инстанса: всё остальное (URL подписки, токены)
/// вырезается — deny-by-default.
const PORTABLE_INSTANCE_CONFIG: [&str; 7] = [
    "members",
    "wg_creds",
    "paid_profile",
    "warp_profile",
    "awg_profile",
    "pawg_profile",
    "psiphon_profile",
];
/// Файлы профилей каналов (YAML-аккаунты WARP/AWG/Psiphon).
const PROFILE_FILES: [&str; 4] = [
    "warp_profile.yaml",
    "awg_profile.yaml",
    "pawg_profile.yaml",
    "psiphon_profile.yaml",
];
/// Заведомо непереносимые настройки приложения.
const WINDOWS_ONLY_SETTINGS: [&str; 11] = [
    "cookie_dir",
    "cookie_browser",
    "selected_profile",
    "dpi_profile",
    "dpiProfile",
    "hwid",
    "machine_id",
    "device_id",
    "signing_key",
    "signing_cert_sha256",
    "autostart",
];
/// Подстроки имени настройки, которые означают локальную привязку.
const BLOCKED_SETTING_MARKS: [&str; 10] = [
    "path", "dir", "folder", "exe", "hwid", "machine", "device", "sign", "cookie", "profile",
];

// ===================== Источники/приёмники =====================

/// Каталоги, с которыми работает перенос (в тестах подменяются temp-путями).
#[derive(Debug, Clone)]
pub struct BundleRoots {
    /// `%LOCALAPPDATA%\proxy-channels` — каналы, подписки, креды, профили.
    pub data_dir: PathBuf,
    /// `%LOCALAPPDATA%\DPI_GUI` — `config.json` приложения.
    pub app_dir: PathBuf,
}

impl BundleRoots {
    /// Боевые каталоги приложения.
    pub fn system() -> Result<Self, String> {
        Ok(Self {
            data_dir: crate::channel_endpoints::daemon_data_dir()?,
            app_dir: crate::config::get_app_dir(),
        })
    }
}

/// Итог экспорта: сам бандл + имена вырезанных настроек (без значений!).
#[derive(Debug, Clone)]
pub struct BuiltBundle {
    pub bundle: Value,
    /// Имена настроек, которые не переносятся (для честного лога/отчёта).
    pub dropped_settings: Vec<String>,
}

/// Отчёт о мерже. Строки — только идентификаторы (id/имена), без содержимого.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MergeReport {
    pub added: Vec<String>,
    pub skipped_same: Vec<String>,
    pub skipped_conflict: Vec<String>,
    pub skipped_invalid: Vec<String>,
}

// ===================== Экспорт: сборка бандла =====================

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Имя файла без каталога — в тексты ошибок/логов полные пути пользователя не тащим.
fn fname(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "?".into())
}

/// Допустимый идентификатор/имя файла бандла (`..` и разделители запрещены).
fn is_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 96
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

fn read_json_opt(path: &Path) -> Result<Option<Value>, String> {
    match json_store::read_text(path) {
        Ok(None) => Ok(None),
        Ok(Some(text)) => {
            if text.trim().is_empty() {
                return Ok(None);
            }
            serde_json::from_str(&text)
                .map(Some)
                .map_err(|e| format!("{}: битый JSON ({e})", fname(path)))
        }
        Err(e) => Err(format!("{}: чтение не удалось ({e})", fname(path))),
    }
}

fn read_text_opt(path: &Path) -> Result<Option<String>, String> {
    match fs::read_to_string(path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: чтение не удалось ({e})", fname(path))),
    }
}

/// Похоже ли значение на Windows-путь (диск/UNC).
fn looks_like_windows_path(s: &str) -> bool {
    let b = s.as_bytes();
    if s.starts_with("\\\\") {
        return true;
    }
    for i in 1..b.len() {
        if b[i] == b':' && i + 1 < b.len() && (b[i + 1] == b'\\' || b[i + 1] == b'/') {
            if b[i - 1].is_ascii_alphabetic() {
                return true;
            }
        }
    }
    false
}

fn contains_windows_path(v: &Value) -> bool {
    match v {
        Value::String(s) => looks_like_windows_path(s),
        Value::Array(a) => a.iter().any(contains_windows_path),
        Value::Object(o) => o.values().any(contains_windows_path),
        _ => false,
    }
}

/// Переносима ли настройка приложения (имя + значение).
fn is_portable_setting(key: &str, value: &Value) -> bool {
    if WINDOWS_ONLY_SETTINGS
        .iter()
        .any(|k| k.eq_ignore_ascii_case(key))
    {
        return false;
    }
    let lower = key.to_ascii_lowercase();
    if BLOCKED_SETTING_MARKS.iter().any(|m| lower.contains(m)) {
        return false;
    }
    !contains_windows_path(value)
}

/// Один инстанс канала в переносимом виде (Windows-ключи и секреты вырезаны).
pub fn portable_instance(inst: &Value) -> Value {
    let mut out = Map::new();
    for key in ["kind", "name", "enabled"] {
        if let Some(v) = inst.get(key) {
            out.insert(key.to_string(), v.clone());
        }
    }
    let mut cfg = Map::new();
    if let Some(obj) = inst.get("config").and_then(|c| c.as_object()) {
        for key in PORTABLE_INSTANCE_CONFIG {
            if let Some(v) = obj.get(key) {
                cfg.insert(key.to_string(), v.clone());
            }
        }
    }
    out.insert("config".into(), Value::Object(cfg));
    Value::Object(out)
}

/// Реестр каналов без Windows-специфики.
fn portable_registry(reg: &Value) -> Value {
    let mut out = Map::new();
    out.insert(
        "version".into(),
        reg.get("version").cloned().unwrap_or(json!(2)),
    );
    let mut instances = Map::new();
    if let Some(obj) = reg.get("instances").and_then(|i| i.as_object()) {
        for (id, inst) in obj {
            if !is_safe_name(id) {
                continue;
            }
            instances.insert(id.clone(), portable_instance(inst));
        }
    }
    out.insert("instances".into(), Value::Object(instances));
    out.insert(
        "order".into(),
        reg.get("order").cloned().unwrap_or(json!([])),
    );
    Value::Object(out)
}

fn build_channels(data_dir: &Path) -> Result<Option<Value>, String> {
    let reg = read_json_opt(&data_dir.join("channels.json"))?;
    Ok(reg.as_ref().map(portable_registry))
}

fn build_paid_channels(data_dir: &Path) -> Result<Vec<Value>, String> {
    let dir = data_dir.join("paid_channels");
    let rd = match fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: чтение каталога не удалось ({e})", fname(&dir))),
    };
    let mut ids: Vec<String> = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| format!("{}: обход каталога ({e})", fname(&dir)))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            if is_safe_name(stem) {
                ids.push(stem.to_string());
            } else {
                log::warn!("paid_channels: пропущен файл с недопустимым именем");
            }
        }
    }
    ids.sort();
    let mut out = Vec::new();
    for id in ids {
        let yaml = match read_text_opt(&dir.join(format!("{id}.yaml")))? {
            Some(t) => t,
            None => continue,
        };
        let meta = read_json_opt(&dir.join(format!("{id}.json")))?;
        let mut item = Map::new();
        item.insert("id".into(), json!(id));
        item.insert("yaml".into(), json!(yaml));
        if let Some(m) = meta {
            item.insert("meta".into(), m);
        }
        out.push(Value::Object(item));
    }
    Ok(out)
}

fn build_profiles(data_dir: &Path) -> Result<Value, String> {
    let mut files = Map::new();
    for name in PROFILE_FILES {
        if let Some(text) = read_text_opt(&data_dir.join(name))? {
            files.insert(name.to_string(), json!(text));
        }
    }
    let mut out = Map::new();
    out.insert("files".into(), Value::Object(files));
    if let Some(pp) = read_json_opt(&data_dir.join("paid_profiles.json"))? {
        out.insert("paid_profiles".into(), pp);
    }
    Ok(Value::Object(out))
}

fn build_settings(app_dir: &Path) -> Result<(Value, Vec<String>), String> {
    let cfg = read_json_opt(&app_dir.join("config.json"))?;
    let mut out = Map::new();
    let mut dropped = Vec::new();
    if let Some(Value::Object(obj)) = cfg {
        for (key, value) in obj {
            if is_portable_setting(&key, &value) {
                out.insert(key, value);
            } else {
                dropped.push(key);
            }
        }
    }
    dropped.sort();
    Ok((Value::Object(out), dropped))
}

/// Собрать бандл из каталогов приложения.
pub fn build_bundle(roots: &BundleRoots) -> Result<BuiltBundle, String> {
    let channels = build_channels(&roots.data_dir)?;
    let paid_channels = build_paid_channels(&roots.data_dir)?;
    let wg_creds = read_json_opt(&roots.data_dir.join("wg_creds.json"))?.unwrap_or(json!({}));
    let profiles = build_profiles(&roots.data_dir)?;
    let (app_settings, dropped_settings) = build_settings(&roots.app_dir)?;

    let mut bundle = Map::new();
    bundle.insert("schema".into(), json!(SCHEMA_V1));
    bundle.insert("app".into(), json!(APP_TAG));
    bundle.insert("created_at".into(), json!(now_unix()));
    bundle.insert("source_os".into(), json!("windows"));
    if let Some(ch) = channels {
        bundle.insert("channels".into(), ch);
    }
    bundle.insert("paid_channels".into(), Value::Array(paid_channels));
    bundle.insert("wg_creds".into(), wg_creds);
    bundle.insert("profiles".into(), profiles);
    bundle.insert("app_settings".into(), app_settings);
    Ok(BuiltBundle {
        bundle: Value::Object(bundle),
        dropped_settings,
    })
}

/// Сериализовать бандл с проверкой лимита 64 КБ.
pub fn bundle_bytes(bundle: &Value) -> Result<Vec<u8>, String> {
    let bytes = serde_json::to_vec(bundle).map_err(|e| format!("бандл не сериализован: {e}"))?;
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "бандл {} КБ превышает лимит {} КБ — сократите число каналов/подписок",
            bytes.len() / 1024,
            MAX_BUNDLE_BYTES / 1024
        ));
    }
    Ok(bytes)
}

/// Разобрать и провалидировать бандл (лимит 64 КБ, схема, метка приложения).
pub fn parse_bundle(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(format!(
            "бандл {} КБ превышает лимит {} КБ",
            bytes.len() / 1024,
            MAX_BUNDLE_BYTES / 1024
        ));
    }
    let v: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("бандл не разобран как JSON: {e}"))?;
    let schema = v.get("schema").and_then(|s| s.as_u64()).unwrap_or(0);
    if schema != SCHEMA_V1 {
        return Err(format!("неизвестная схема бандла: {schema}"));
    }
    if v.get("app").and_then(|a| a.as_str()) != Some(APP_TAG) {
        return Err("бандл создан другим приложением".into());
    }
    Ok(v)
}

// ===================== Приём: мерж на диск =====================

fn bak_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".bak");
    PathBuf::from(s)
}

/// Записать файл, сделав `.bak` предыдущей версии (json-store: атомарная замена).
fn backup_then_write(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("{}: каталог не создан ({e})", fname(path)))?;
    }
    if path.exists() {
        let bak = bak_path(path);
        fs::copy(path, &bak)
            .map_err(|e| format!("{}: бэкап не создан ({e})", fname(&bak)))?;
    }
    json_store::write_atomic(path, content)
        .map_err(|e| format!("{}: запись не удалась ({e})", fname(path)))
}

/// Мерж JSON-объекта по ключам: новый ключ — добавить, тот же ключ с тем же
/// содержимым — пропустить, тот же ключ с другим содержимым — пропустить с
/// записью в отчёт (конфликт не перезаписывает пользовательские данные).
fn merge_object_by_key(
    dest: &mut Map<String, Value>,
    src: &Map<String, Value>,
    prefix: &str,
    report: &mut MergeReport,
) {
    for (key, value) in src {
        let tag = format!("{prefix}{key}");
        match dest.get(key) {
            Some(have) if have == value => report.skipped_same.push(tag),
            Some(_) => report.skipped_conflict.push(tag),
            None => {
                dest.insert(key.clone(), value.clone());
                report.added.push(tag);
            }
        }
    }
}

fn merge_channels(data_dir: &Path, incoming: &Value, report: &mut MergeReport) -> Result<(), String> {
    let path = data_dir.join("channels.json");
    let mut dest = match read_json_opt(&path)? {
        Some(Value::Object(o)) => o,
        Some(_) => return Err("channels.json: ожидался объект".into()),
        None => Map::new(),
    };
    if !dest.get("instances").is_some_and(|v| v.is_object()) {
        dest.insert("instances".into(), json!({}));
    }
    if !dest.get("version").is_some() {
        dest.insert("version".into(), json!(2));
    }
    if !dest.get("order").is_some_and(|v| v.is_array()) {
        dest.insert("order".into(), json!([]));
    }

    let incoming_inst = match incoming.get("instances").and_then(|i| i.as_object()) {
        Some(o) => o.clone(),
        None => return Ok(()),
    };

    let mut added_ids: Vec<String> = Vec::new();
    {
        let dest_inst = dest
            .get_mut("instances")
            .and_then(|v| v.as_object_mut())
            .ok_or("channels.json: instances не объект")?;
        for (id, inst) in &incoming_inst {
            if !is_safe_name(id) {
                report.skipped_invalid.push(format!("channels/{id}"));
                continue;
            }
            let portable = portable_instance(inst);
            match dest_inst.get(id) {
                Some(have) => {
                    if portable_instance(have) == portable {
                        report.skipped_same.push(format!("канал «{id}»"));
                    } else {
                        report.skipped_conflict.push(format!("канал «{id}»"));
                    }
                }
                None => {
                    dest_inst.insert(id.clone(), portable);
                    added_ids.push(id.clone());
                    report.added.push(format!("канал «{id}»"));
                }
            }
        }
    }

    if added_ids.is_empty() {
        return Ok(());
    }
    if let Some(order) = dest.get_mut("order").and_then(|o| o.as_array_mut()) {
        for id in &added_ids {
            if !order.iter().any(|v| v.as_str() == Some(id.as_str())) {
                order.push(json!(id));
            }
        }
    }
    let text = serde_json::to_string_pretty(&Value::Object(dest))
        .map_err(|e| format!("channels.json: сериализация ({e})"))?;
    backup_then_write(&path, &text)
}

fn merge_paid_channels(
    data_dir: &Path,
    incoming: &[Value],
    report: &mut MergeReport,
) -> Result<(), String> {
    let dir = data_dir.join("paid_channels");
    for item in incoming {
        let id = match item.get("id").and_then(|i| i.as_str()) {
            Some(id) if is_safe_name(id) => id.to_string(),
            other => {
                report
                    .skipped_invalid
                    .push(format!("paid_channels/{}", other.unwrap_or("?")));
                continue;
            }
        };
        if let Some(yaml) = item.get("yaml").and_then(|y| y.as_str()) {
            let path = dir.join(format!("{id}.yaml"));
            let tag = format!("подписка «{id}» (yaml)");
            match read_text_opt(&path)? {
                Some(have) if have == yaml => report.skipped_same.push(tag),
                Some(_) => report.skipped_conflict.push(tag),
                None => {
                    backup_then_write(&path, yaml)?;
                    report.added.push(tag);
                }
            }
        }
        if let Some(meta) = item.get("meta") {
            let path = dir.join(format!("{id}.json"));
            let tag = format!("подписка «{id}» (meta)");
            match read_json_opt(&path)? {
                Some(have) if &have == meta => report.skipped_same.push(tag),
                Some(_) => report.skipped_conflict.push(tag),
                None => {
                    let text = serde_json::to_string_pretty(meta)
                        .map_err(|e| format!("paid_channels/{id}.json: сериализация ({e})"))?;
                    backup_then_write(&path, &text)?;
                    report.added.push(tag);
                }
            }
        }
    }
    Ok(())
}

fn merge_kv_file(
    data_dir: &Path,
    file: &str,
    prefix: &str,
    incoming: &Value,
    report: &mut MergeReport,
) -> Result<(), String> {
    let src = match incoming.as_object() {
        Some(o) if !o.is_empty() => o,
        _ => return Ok(()),
    };
    let path = data_dir.join(file);
    let mut dest = match read_json_opt(&path)? {
        Some(Value::Object(o)) => o,
        Some(_) => return Err(format!("{file}: ожидался объект")),
        None => Map::new(),
    };
    let before = dest.len();
    merge_object_by_key(&mut dest, src, prefix, report);
    if dest.len() == before {
        return Ok(());
    }
    let text = serde_json::to_string_pretty(&Value::Object(dest))
        .map_err(|e| format!("{file}: сериализация ({e})"))?;
    backup_then_write(&path, &text)
}

fn merge_profile_files(
    data_dir: &Path,
    incoming: &Value,
    report: &mut MergeReport,
) -> Result<(), String> {
    let files = match incoming.get("files").and_then(|f| f.as_object()) {
        Some(o) => o,
        None => return Ok(()),
    };
    for (name, value) in files {
        if !PROFILE_FILES.contains(&name.as_str()) {
            report.skipped_invalid.push(format!("profiles/{name}"));
            continue;
        }
        let text = match value.as_str() {
            Some(t) => t,
            None => {
                report.skipped_invalid.push(format!("profiles/{name}"));
                continue;
            }
        };
        let path = data_dir.join(name);
        let tag = format!("профиль {name}");
        match read_text_opt(&path)? {
            Some(have) if have == text => report.skipped_same.push(tag),
            Some(_) => report.skipped_conflict.push(tag),
            None => {
                backup_then_write(&path, text)?;
                report.added.push(tag);
            }
        }
    }
    if let Some(pp) = incoming.get("paid_profiles") {
        let path = data_dir.join("paid_profiles.json");
        if let Some(src) = pp.as_object() {
            let mut dest = match read_json_opt(&path)? {
                Some(Value::Object(o)) => o,
                _ => Map::new(),
            };
            let before = dest.len();
            merge_object_by_key(&mut dest, src, "профиль оплаты ", report);
            if dest.len() != before {
                let text = serde_json::to_string_pretty(&Value::Object(dest))
                    .map_err(|e| format!("paid_profiles.json: сериализация ({e})"))?;
                backup_then_write(&path, &text)?;
            }
        }
    }
    Ok(())
}

fn merge_settings(app_dir: &Path, incoming: &Value, report: &mut MergeReport) -> Result<(), String> {
    let src = match incoming.as_object() {
        Some(o) if !o.is_empty() => o,
        _ => return Ok(()),
    };
    let path = app_dir.join("config.json");
    let mut dest = match read_json_opt(&path)? {
        Some(Value::Object(o)) => o,
        Some(_) => return Err("config.json: ожидался объект".into()),
        None => Map::new(),
    };
    let before = dest.len();
    merge_object_by_key(&mut dest, src, "настройка ", report);
    if dest.len() == before {
        return Ok(());
    }
    let text = serde_json::to_string_pretty(&Value::Object(dest))
        .map_err(|e| format!("config.json: сериализация ({e})"))?;
    backup_then_write(&path, &text)
}

/// Влить бандл в каталоги приёмника. Конфликт по имени с другим содержимым —
/// пропуск + запись в отчёт; перед любой перезаписью существующего файла
/// делается `.bak`.
pub fn merge_bundle(roots: &BundleRoots, bundle: &Value) -> Result<MergeReport, String> {
    let schema = bundle.get("schema").and_then(|s| s.as_u64()).unwrap_or(0);
    if schema != SCHEMA_V1 {
        return Err(format!("неизвестная схема бандла: {schema}"));
    }
    if bundle.get("app").and_then(|a| a.as_str()) != Some(APP_TAG) {
        return Err("бандл создан другим приложением".into());
    }
    fs::create_dir_all(&roots.data_dir)
        .map_err(|e| format!("каталог данных не создан ({e})"))?;
    fs::create_dir_all(&roots.app_dir).map_err(|e| format!("каталог настроек не создан ({e})"))?;

    let mut report = MergeReport::default();
    if let Some(ch) = bundle.get("channels") {
        merge_channels(&roots.data_dir, ch, &mut report)?;
    }
    if let Some(list) = bundle.get("paid_channels").and_then(|p| p.as_array()) {
        merge_paid_channels(&roots.data_dir, list, &mut report)?;
    }
    if let Some(creds) = bundle.get("wg_creds") {
        merge_kv_file(&roots.data_dir, "wg_creds.json", "wg-креды ", creds, &mut report)?;
    }
    if let Some(profiles) = bundle.get("profiles") {
        merge_profile_files(&roots.data_dir, profiles, &mut report)?;
    }
    if let Some(settings) = bundle.get("app_settings") {
        merge_settings(&roots.app_dir, settings, &mut report)?;
    }
    Ok(report)
}

// ===================== Файловый обмен (export_encrypted) =====================

fn file_password(password: Option<&str>) -> &str {
    match password {
        Some(p) if !p.trim().is_empty() => p,
        _ => FILE_PASSPHRASE_FALLBACK,
    }
}

/// Зашифровать бандл в байты файла (`export_encrypted`).
pub fn seal_bundle(bundle: &Value, password: Option<&str>) -> Result<Vec<u8>, String> {
    let plain = bundle_bytes(bundle)?;
    ptc::export_encrypted(&plain, file_password(password))
        .map_err(|e| format!("шифрование бандла не удалось: {e}"))
}

/// Расшифровать и разобрать файл бандла (`import_encrypted` + лимит 64 КБ).
pub fn open_bundle(bytes: &[u8], password: Option<&str>) -> Result<Value, String> {
    if bytes.len() > MAX_BUNDLE_BYTES + 4096 {
        return Err(format!(
            "файл {} КБ превышает лимит {} КБ",
            bytes.len() / 1024,
            MAX_BUNDLE_BYTES / 1024
        ));
    }
    let plain = ptc::import_encrypted(bytes, file_password(password))
        .map_err(|e| format!("файл не расшифрован (неверный пароль или повреждение): {e}"))?;
    parse_bundle(&plain)
}

// ===================== Tauri-команды =====================

/// Активная QR-выдача: живёт до отмены, новой выдачи или закрытия приложения.
static HANDOFF: Mutex<Option<ptc::PairingSession>> = Mutex::new(None);

fn lock_handoff() -> std::sync::MutexGuard<'static, Option<ptc::PairingSession>> {
    match HANDOFF.lock() {
        Ok(g) => g,
        Err(poisoned) => {
            log::error!("profile_transfer: мьютекс QR-выдачи был отравлен — состояние сброшено");
            poisoned.into_inner()
        }
    }
}

fn log_dropped(built: &BuiltBundle) {
    if !built.dropped_settings.is_empty() {
        log::info!(
            "profile_transfer: непереносимых настроек вырезано: {} (имена: {})",
            built.dropped_settings.len(),
            built.dropped_settings.join(", ")
        );
    }
}

/// `profile_export_qr` — собрать бандл, поднять LAN-выдачу и вернуть QR.
/// Возвращает `{qr_svg, uri, expires_at, port}`. Единственное место, где
/// наружу уходит URI с одноразовым ключом (по замыслу QR-переноса).
#[tauri::command]
pub fn profile_export_qr() -> Result<Value, String> {
    let roots = BundleRoots::system()?;
    let built = build_bundle(&roots)?;
    log_dropped(&built);
    let bytes = bundle_bytes(&built.bundle)?;

    let session = ptc::start_lan_handoff_with_scheme(bytes, HANDOFF_TTL_SEC, NEUTRAL_SCHEME)
        .map_err(|e| format!("LAN-выдача не поднялась: {e}"))?;
    let qr = match ptc::qr_svg(&session.qr_uri) {
        Ok(svg) => svg,
        Err(e) => {
            session.cancel();
            return Err(format!("QR не отрисован: {e}"));
        }
    };
    let port = session.bound_addr.port();
    let uri = session.qr_uri.clone();
    let expires_at = now_unix() + HANDOFF_TTL_SEC;

    {
        let mut slot = lock_handoff();
        if let Some(old) = slot.take() {
            old.cancel();
        }
        *slot = Some(session);
    }
    log::info!(
        "profile_export_qr: LAN-выдача поднята на порту {}, TTL {} c (ключ остаётся в QR)",
        port,
        HANDOFF_TTL_SEC
    );
    Ok(json!({
        "qr_svg": qr,
        "uri": uri,
        "expires_at": expires_at,
        "port": port,
    }))
}

/// `profile_export_cancel` — погасить LAN-выдачу и обнулить состояние.
#[tauri::command]
pub fn profile_export_cancel() -> Result<Value, String> {
    let cancelled = {
        let mut slot = lock_handoff();
        match slot.take() {
            Some(session) => {
                session.cancel();
                true
            }
            None => false,
        }
    };
    log::info!("profile_export_cancel: выдача {}", if cancelled { "погашена" } else { "не была активна" });
    Ok(json!({ "cancelled": cancelled }))
}

/// `profile_import_by_uri` — забрать бандл по QR-ссылке и влить в каталоги.
#[tauri::command]
pub fn profile_import_by_uri(uri: String) -> Result<Value, String> {
    let bytes = ptc::fetch_lan_handoff_with_scheme(&uri, NEUTRAL_SCHEME)
        .map_err(|e| format!("загрузка по QR не удалась: {e}"))?;
    let bundle = parse_bundle(&bytes)?;
    let roots = BundleRoots::system()?;
    let report = merge_bundle(&roots, &bundle)?;
    log::info!(
        "profile_import_by_uri: добавлено {}, совпало {}, конфликтов {}, отклонено {}",
        report.added.len(),
        report.skipped_same.len(),
        report.skipped_conflict.len(),
        report.skipped_invalid.len()
    );
    serde_json::to_value(&report).map_err(|e| format!("отчёт не сериализован: {e}"))
}

/// `profile_export_file` — то же через зашифрованный файл (лимит 64 КБ).
#[tauri::command]
pub fn profile_export_file(path: String, password: Option<String>) -> Result<Value, String> {
    let roots = BundleRoots::system()?;
    let built = build_bundle(&roots)?;
    log_dropped(&built);
    let sealed = seal_bundle(&built.bundle, password.as_deref())?;
    let target = PathBuf::from(&path);
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("каталог файла не создан ({e})"))?;
        }
    }
    fs::write(&target, &sealed).map_err(|e| format!("файл не записан ({e})"))?;
    log::info!("profile_export_file: бандл записан зашифрованным, {} байт", sealed.len());
    Ok(json!({ "path": path, "bytes": sealed.len() }))
}

/// `profile_import_file` — расшифровать файл и влить бандл в каталоги.
#[tauri::command]
pub fn profile_import_file(path: String, password: Option<String>) -> Result<Value, String> {
    let bytes = fs::read(&path).map_err(|e| format!("файл не прочитан ({e})"))?;
    let bundle = open_bundle(&bytes, password.as_deref())?;
    let roots = BundleRoots::system()?;
    let report = merge_bundle(&roots, &bundle)?;
    log::info!(
        "profile_import_file: добавлено {}, совпало {}, конфликтов {}, отклонено {}",
        report.added.len(),
        report.skipped_same.len(),
        report.skipped_conflict.len(),
        report.skipped_invalid.len()
    );
    serde_json::to_value(&report).map_err(|e| format!("отчёт не сериализован: {e}"))
}

/// Забыть про QR-выдачу при закрытии окна (сервер гасится в Drop сессии).
pub fn shutdown() {
    let mut slot = lock_handoff();
    if let Some(session) = slot.take() {
        session.cancel();
    }
}

#[cfg(test)]
#[path = "profile_transfer_tests.rs"]
mod tests;
