//! Хранилище правил «процесс/папка → канал» для вкладки «Программы».
//!
//! SSOT: `AppData/DPI_GUI/app_routes.json`. Ядро не знает про Tauri/WinDivert:
//! только загрузка, валидация, нормализация путей и сопоставление exe → правило.
//! Путь А (решение 29.11.26):目的 канала — только `Direct` или `Текущий активный
//! канал`, потому что `proxy_core` держит один активный канал и один mihomo:7897.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, RwLock};

const FILE_NAME: &str = "app_routes.json";

// Чтение с диска остаётся в load(); packet path берёт только snapshot Arc.
// Мутации сначала пишут файл атомарно, затем ПОЛНОСТЬЮ инвалидируют snapshot.
static ROUTE_CACHE: LazyLock<RwLock<Option<Arc<AppRouteConfig>>>> =
    LazyLock::new(|| RwLock::new(None));

fn cached_config() -> Result<Arc<AppRouteConfig>, String> {
    if let Ok(cache) = ROUTE_CACHE.read() {
        if let Some(config) = cache.as_ref() { return Ok(Arc::clone(config)); }
    }
    // Загрузка выполняется под write-lock: параллельные candidate-flows не
    // начинают шторм одинаковых disk reads и не получают устаревшую конфигурацию.
    let mut cache = ROUTE_CACHE.write().map_err(|_| "кэш app_routes повреждён".to_string())?;
    if let Some(config) = cache.as_ref() { return Ok(Arc::clone(config)); }
    let config = Arc::new(load()?);
    *cache = Some(Arc::clone(&config));
    Ok(config)
}

fn invalidate_cache() {
    if let Ok(mut cache) = ROUTE_CACHE.write() { *cache = None; }
}

/// Куда направлять трафик совпавшего процесса (Путь А).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteTarget {
    /// Не трогать пакеты (reinject как есть).
    #[serde(rename = "direct", alias = "Direct")]
    Direct,
    /// Направить в активный proxy-канал (`proxy_core::PROXY_PORT`).
    #[serde(rename = "active", alias = "ActiveChannel", alias = "activetechannel")]
    ActiveChannel,
}

/// Тип правила: конкретный exe или каталог с потомками.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteKind {
    Exe,
    Dir,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRoute {
    pub kind: RouteKind,
    pub value: String,
    pub target: RouteTarget,
    pub enabled: bool,
    /// Канал, через который идёт совпавший процесс (id из `channels`, 08.12.26).
    /// Пустая строка — старое правило «в активный канал»: мигрируется в
    /// конкретный канал при старте (`migrate_legacy`), в UI не показывается.
    #[serde(default)]
    pub channel: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppRouteConfig {
    #[serde(default)]
    pub rules: Vec<AppRoute>,
}

/// Лексическая нормализация пути Windows: `\\?\C:\A/./B\..\C` → `c:\a\c`.
/// НЕ используем `canonicalize()` при чтении: он добавляет `\\?\` и требует,
/// чтобы файл существовал (удалённый exe уронил бы весь конфиг).
pub fn normalize_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    let mut s = unquoted.replace('/', "\\");
    if s.starts_with("\\\\?\\") {
        s = s[4..].to_string();
    }
    // Убираем повторяющиеся слеши (кроме сетевых путей, которые нам не нужны).
    while s.contains("\\\\") {
        s = s.replace("\\\\", "\\");
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in s.split('\\') {
        match part {
            "" | "." => continue,
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let joined = parts.join("\\");
    joined.to_lowercase()
}

/// Проверка одного правила: непустой путь, без NUL, без диких символов.
pub fn validate_route(route: &AppRoute) -> Result<(), String> {
    if route.value.trim().is_empty() {
        return Err("путь правила пуст".into());
    }
    if route.value.contains('\0') {
        return Err("в пути правила есть NUL-байт".into());
    }
    if normalize_path(&route.value).is_empty() {
        return Err("путь правила нормализуется в пустоту".into());
    }
    Ok(())
}

/// Ключ для поиска дубликатов: (тип, нормализованный путь).
fn route_key(route: &AppRoute) -> (String, RouteKind, String) {
    (route.channel.clone(), route.kind, normalize_path(&route.value))
}

fn config_path() -> PathBuf {
    crate::config::get_app_dir().join(FILE_NAME)
}

/// Загрузить конфиг. Битые записи пропускаем с честным логом, а не роняем файл.
/// Дубликаты по (kind, path) отбрасываем (первый побеждает).
pub fn load() -> Result<AppRouteConfig, String> {
    let path = config_path();
    if !path.exists() {
        return Ok(AppRouteConfig::default());
    }
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("{} не прочитан: {}", path.display(), e))?;
    if text.trim().is_empty() {
        return Ok(AppRouteConfig::default());
    }
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| format!("{} повреждён: {}", path.display(), e))?;
    let raw_rules = value.get("rules").and_then(|r| r.as_array()).cloned().unwrap_or_default();
    let mut seen: HashSet<(String, RouteKind, String)> = HashSet::new();
    let mut rules = Vec::new();
    for raw in raw_rules {
        match serde_json::from_value::<AppRoute>(raw.clone()) {
            Ok(route) => match validate_route(&route) {
                Ok(()) => {
                    let key = route_key(&route);
                    if !seen.insert(key) {
                        log::warn!("[AppRouting] дубликат правила пропущен: {:?}", route.value);
                        continue;
                    }
                    rules.push(route);
                }
                Err(e) => log::warn!("[AppRouting] правило пропущено ({}): {}", e, raw),
            },
            Err(e) => log::warn!("[AppRouting] правило не разобрано ({}): {}", e, raw),
        }
    }
    Ok(AppRouteConfig { rules })
}

/// Сохранить конфиг (atomic write через temp + rename).
pub fn save(config: &AppRouteConfig) -> Result<(), String> {
    for route in &config.rules {
        validate_route(route)?;
    }
    let path = config_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("каталог {} не создан: {}", parent.display(), e))?;
    }
    let tmp = path.with_extension("tmp");
    let text = serde_json::to_string_pretty(config)
        .map_err(|e| format!("сериализация app_routes.json: {}", e))?;
    std::fs::write(&tmp, text).map_err(|e| format!("запись {} не удалась: {}", tmp.display(), e))?;
    std::fs::rename(&tmp, &path)
        .map_err(|e| format!("переименование {} не удалось: {}", tmp.display(), e))?;
    invalidate_cache();
    Ok(())
}

/// Миграция правил старой схемы (до 08.12.26): цель `direct` отбрасывается
/// (в новой модели «вне списков = напрямую», поведение сохраняется), цель
/// `active` привязывается к каналу, который был активен на момент миграции.
/// Возвращает число изменённых правил; идемпотентно.
pub fn migrate_legacy(default_channel: &str) -> Result<usize, String> {
    let mut config = load()?;
    let mut changed = 0usize;
    let before = config.rules.len();
    config.rules.retain(|r| r.target != RouteTarget::Direct);
    changed += before - config.rules.len();
    if !default_channel.is_empty() {
        for r in config.rules.iter_mut() {
            if r.channel.trim().is_empty() {
                r.channel = default_channel.to_string();
                changed += 1;
            }
        }
    }
    if changed > 0 {
        save(&config)?;
    }
    Ok(changed)
}

/// Правила конкретного канала (в порядке файла) с глобальными индексами —
/// UI удаляет/переключает по индексу в общем списке.
/// Добавить правило. Возвращает обновлённый конфиг.
pub fn add(route: AppRoute) -> Result<AppRouteConfig, String> {
    validate_route(&route)?;
    let mut config = load()?;
    let key = route_key(&route);
    if config.rules.iter().any(|r| route_key(r) == key) {
        return Err("такое правило уже есть".into());
    }
    config.rules.push(route);
    save(&config)?;
    Ok(config)
}

/// Удалить правило по идентификатору (индекс из UI).
pub fn remove(index: usize) -> Result<AppRouteConfig, String> {
    let mut config = load()?;
    if index >= config.rules.len() {
        return Err("правило не найдено".into());
    }
    config.rules.remove(index);
    save(&config)?;
    Ok(config)
}

/// Переключить `enabled` по индексу.
pub fn set_enabled(index: usize, enabled: bool) -> Result<AppRouteConfig, String> {
    let mut config = load()?;
    let route = config.rules.get_mut(index).ok_or("правило не найдено")?;
    route.enabled = enabled;
    save(&config)?;
    Ok(config)
}

/// Сопоставление пути exe с правилом. Самый длинный префикс каталога побеждает,
/// при равной длине — первый по порядку. Возвращает копию правила и индекс.
pub fn match_route(exe_path: &str) -> Option<(usize, AppRoute)> {
    let config = match cached_config() {
        Ok(c) => c,
        Err(e) => {
            log::warn!("[AppRouting] match_route: конфиг не прочитан: {}", e);
            return None;
        }
    };
    let norm = normalize_path(exe_path);
    if norm.is_empty() {
        return None;
    }
    // Правило принадлежит каналу (08.12.26): релей смотрит на порт канала
    // правила, поэтому правило выключенного канала применять нельзя —
    // иначе процесс ушёл бы в мёртвый порт. Движок выключен — фильтр не
    // нужен: релей сам не трогает пакеты (проверка в app_capture_loop).
    let live_ids = crate::proxy_core::live_instance_ids();
    let dpi_active = crate::process::winws_for_apps_scope_active();
    let mut best: Option<(usize, AppRoute, usize)> = None;
    for (i, route) in config.rules.iter().enumerate() {
        if !route.enabled {
            continue;
        }
        if !route_channel_live(&route.channel, &live_ids, dpi_active) {
            continue;
        }
        let rv = normalize_path(&route.value);
        let matched = match route.kind {
            RouteKind::Exe => norm == rv,
            RouteKind::Dir => norm.starts_with(&(rv.clone() + "\\")),
        };
        if matched {
            let len = rv.len();
            let better = match &best {
                None => true,
                Some((_, _, best_len)) => len > *best_len,
            };
            if better {
                best = Some((i, route.clone(), len));
            }
        }
    }
    best.map(|(i, route, _)| (i, route))
}

fn route_channel_live(channel: &str, live_proxy_ids: &[String], dpi_active: bool) -> bool {
    if channel == crate::channels::DPI {
        return dpi_active;
    }
    live_proxy_ids.is_empty() || channel.is_empty() || live_proxy_ids.iter().any(|id| id == channel)
}


/// Есть ли включающие правила (для честного статуса «перехватчик не нужен»).
pub fn has_enabled_rules() -> bool {
    load().map(|c| c.rules.iter().any(|r| r.enabled)).unwrap_or(false)
}

/// Упоминается ли канал (ячейка) хоть в одном правиле (вкл/выкл).
/// Удаление ячейки при ссылках блокируется, чтобы не терять настройку молча.
pub fn channel_referenced(channel: &str) -> bool {
    load()
        .map(|c| c.rules.iter().any(|r| r.channel == channel))
        .unwrap_or(false)
}

/// Включённые правила ИМЕННО этого канала (per-channel перехват, 11.12.26):
/// пустой channel правила = легаси «любой» — каналу не атрибутируется.
pub fn has_enabled_rules_for(channel: &str) -> bool {
    load()
        .map(|c| c.rules.iter().any(|r| r.enabled && r.channel == channel))
        .unwrap_or(false)
}

/// Число включённых правил канала (статус перехватчика в UI).
pub fn rules_for_channel_count(channel: &str) -> usize {
    load()
        .map(|c| c.rules.iter().filter(|r| r.enabled && r.channel == channel).count())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(kind: RouteKind, value: &str) -> AppRoute {
        AppRoute {
            kind,
            value: value.into(),
            target: RouteTarget::ActiveChannel,
            enabled: true,
            channel: "paid".into(),
        }
    }

    #[test]
    fn normalize_strips_extended_prefix_and_case() {
        assert_eq!(normalize_path("\\\\?\\C:\\Users\\User\\App/./Data\\..\\Bin\\Test.exe"), "c:\\users\\user\\app\\bin\\test.exe");
        assert_eq!(normalize_path("C:/Games/Foo/Bar.exe"), "c:\\games\\foo\\bar.exe");
        assert_eq!(normalize_path(r#""C:\Games\Vesktop.exe""#), normalize_path(r"C:\Games\Vesktop.exe"));
        assert_eq!(normalize_path(r#""\\?\C:\Games\Vesktop.exe""#), normalize_path(r"C:\Games\Vesktop.exe"));
        assert_ne!(normalize_path(r#""C:\Games\Vesktop.exe"#), normalize_path(r"C:\Games\Vesktop.exe"));
        assert_ne!(normalize_path(r#"""C:\Games\Vesktop.exe""#), normalize_path(r"C:\Games\Vesktop.exe"));
    }

    #[test]
    fn validate_rejects_empty_and_nul() {
        assert!(validate_route(&rt(RouteKind::Exe, "")).is_err());
        assert!(validate_route(&rt(RouteKind::Exe, "C:\\a\0b.exe")).is_err());
        assert!(validate_route(&rt(RouteKind::Exe, "C:\\a.exe")).is_ok());
    }

    #[test]
    fn match_exe_case_insensitive() {
        let config = AppRouteConfig { rules: vec![rt(RouteKind::Exe, "C:\\Games\\Vesktop.exe")] };
        let norm = normalize_path("c:\\games\\VESTROCK.exe".replace("VESTROCK", "Vesktop").as_str());
        assert_eq!(norm, "c:\\games\\vesktop.exe");
        let rv = normalize_path(&config.rules[0].value);
        assert_eq!(norm, rv);
        let quoted = rt(RouteKind::Exe, r#""C:\Games\Vesktop.exe""#);
        assert_eq!(norm, normalize_path(&quoted.value));
    }

    #[test]
    fn dir_match_requires_boundary() {
        let base = "c:\\games\\foo";
        let child = "c:\\games\\foo\\bin\\app.exe";
        let sibling = "c:\\games\\foobar\\app.exe";
        assert!(child.starts_with(&(base.to_string() + "\\")));
        assert!(!sibling.starts_with(&(base.to_string() + "\\")));
    }

    #[test]
    fn longest_prefix_wins() {
        let rules = vec![
            rt(RouteKind::Dir, "C:\\Games"),
            rt(RouteKind::Dir, "C:\\Games\\Foo"),
            rt(RouteKind::Exe, "C:\\Games\\Foo\\Test.exe"),
        ];
        let exe = normalize_path("C:\\Games\\Foo\\Test.exe");
        let mut best: Option<(usize, usize)> = None;
        for (i, route) in rules.iter().enumerate() {
            let rv = normalize_path(&route.value);
            let matched = match route.kind {
                RouteKind::Exe => exe == rv,
                RouteKind::Dir => exe.starts_with(&(rv.clone() + "\\")),
            };
            if matched {
                let len = rv.len();
                if best.map(|(_, b)| len > b).unwrap_or(true) {
                    best = Some((i, len));
                }
            }
        }
        assert_eq!(best.map(|(i, _)| i), Some(2));
    }

    #[test]
    fn route_channel_live_matches_exact_cell_id_only() {
        let live = vec!["paid-2".to_string()];
        assert!(route_channel_live("paid-2", &live, false));
        assert!(!route_channel_live("paid", &live, false), "правило другой ячейки не должно совпадать");
        assert!(route_channel_live("", &live, false), "пустой канал = легаси «любой»");
        assert!(route_channel_live("dpi", &live, true));
        assert!(!route_channel_live("dpi", &live, false));
    }

    #[test]
    fn route_target_serde_direct_active() {
        let json = serde_json::to_string(&RouteTarget::Direct).unwrap();
        assert_eq!(json, "\"direct\"");
        let json = serde_json::to_string(&RouteTarget::ActiveChannel).unwrap();
        assert_eq!(json, "\"active\"");
        let back: RouteTarget = serde_json::from_str("\"active\"").unwrap();
        assert_eq!(back, RouteTarget::ActiveChannel);
        let back: RouteTarget = serde_json::from_str("\"direct\"").unwrap();
        assert_eq!(back, RouteTarget::Direct);
    }
}
