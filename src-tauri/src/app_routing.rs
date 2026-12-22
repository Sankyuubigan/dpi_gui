//! Хранилище правил «процесс/папка → канал» для вкладки «Программы».
//!
//! SSOT: `AppData/DPI_GUI/app_routes.json`. Ядро не знает про Tauri/WinDivert:
//! только загрузка, валидация, нормализация путей и сопоставление exe → правило.
//! Путь А (решение 29.11.26):目的 канала — только `Direct` или `Текущий активный
//! канал`, потому что `proxy_core` держит один активный канал и один mihomo:7897.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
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

/// Сериализация мутаций (P1, 02-ответ спеца): `add`/`remove_rule`/`move_rule`
/// делают load→modify→save, и два параллельных вызова (UI + миграция при
/// старте) затирали правки друг друга. `save` лок НЕ берёт — он вызывается
/// внутри уже захваченной транзакции (Mutex не рекурсивен).
static APP_ROUTES_TX: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn tx_lock() -> std::sync::MutexGuard<'static, ()> {
    APP_ROUTES_TX.lock().unwrap_or_else(|e| e.into_inner())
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

/// Ключ точного дубля (одно и то же правило дважды в одном канале).
fn exact_key(route: &AppRoute) -> (String, RouteKind, String) {
    (route.channel.clone(), route.kind, normalize_path(&route.value))
}

/// Ключ уникальности правила (SSOT J2): тип + нормализованный путь, БЕЗ канала.
/// Один exe/папка принадлежит ровно одному каналу — иначе трафик молча уходил
/// в первый по списку канал, а UI показывал правило в обоих (проблема J).
fn rule_identity(kind: RouteKind, value: &str) -> (RouteKind, String) {
    (kind, normalize_path(value))
}

/// Конфликт старых файлов: одно правило в нескольких каналах (до SSOT J2).
#[derive(Debug, Clone, Serialize)]
pub struct RouteConflictInfo {
    pub kind: RouteKind,
    pub value: String,
    pub channels: Vec<String>,
}

/// Ошибка добавления правила. Конфликт отдаётся структурой, чтобы UI мог
/// предложить «Перенести в канал X?» вместо голой строки.
#[derive(Debug, Clone)]
pub enum AddError {
    Conflict {
        message: String,
        existing_channel: String,
        existing_channel_title: String,
        existing_index: usize,
    },
    Invalid(String),
}

impl Serialize for AddError {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        match self {
            AddError::Conflict {
                message,
                existing_channel,
                existing_channel_title,
                existing_index,
            } => {
                map.serialize_entry("code", "route_conflict")?;
                map.serialize_entry("message", message)?;
                map.serialize_entry("existing_channel", existing_channel)?;
                map.serialize_entry("existing_channel_title", existing_channel_title)?;
                map.serialize_entry("existing_index", existing_index)?;
            }
            AddError::Invalid(message) => {
                map.serialize_entry("code", "route_invalid")?;
                map.serialize_entry("message", message)?;
            }
        }
        map.end()
    }
}

fn config_path() -> PathBuf {
    crate::config::get_app_dir().join(FILE_NAME)
}

/// Загрузить конфиг. Битые записи пропускаем с честным логом, а не роняем файл.
/// Точные дубли (то же правило дважды в одном канале) отбрасываем.
/// Дубли между РАЗНЫМИ каналами НЕ удаляем молча (старые файлы до SSOT J2):
/// оставляем, пишем WARN и отдаём в UI через `conflicts()`.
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
                    let key = exact_key(&route);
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
    let config = AppRouteConfig { rules };
    for c in conflicts(&config) {
        log::warn!(
            "[AppRouting] конфликт: {:?} «{}» в каналах {:?} — победит первое активное правило",
            c.kind, c.value, c.channels
        );
    }
    Ok(config)
}

/// Правила, которые до SSOT J2 оказались в нескольких каналах.
pub fn conflicts(config: &AppRouteConfig) -> Vec<RouteConflictInfo> {
    let mut by_identity: Vec<((RouteKind, String), Vec<String>)> = Vec::new();
    for route in &config.rules {
        let id = rule_identity(route.kind, &route.value);
        match by_identity.iter_mut().find(|(k, _)| *k == id) {
            Some((_, channels)) => {
                if !channels.contains(&route.channel) {
                    channels.push(route.channel.clone());
                }
            }
            None => by_identity.push((id, vec![route.channel.clone()])),
        }
    }
    by_identity
        .into_iter()
        .filter(|(_, channels)| channels.len() > 1)
        .map(|((kind, value), channels)| RouteConflictInfo { kind, value, channels })
        .collect()
}

/// Сохранить конфиг (атомарная замена через `atomic_file::replace`).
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
    crate::atomic_file::replace(&tmp, &path)?;
    invalidate_cache();
    Ok(())
}

/// Миграция правил старой схемы (до 08.12.26): цель `direct` отбрасывается
/// (в новой модели «вне списков = напрямую», поведение сохраняется), цель
/// `active` привязывается к каналу, который был активен на момент миграции.
/// Возвращает число изменённых правил; идемпотентно.
pub fn migrate_legacy(default_channel: &str) -> Result<usize, String> {
    let _tx = tx_lock();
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

/// Добавить правило. SSOT J2: `(kind, normalize_path(value))` уникален глобально.
/// Дубль в том же канале — `Invalid`; в другом канале — `Conflict` (UI предложит перенос).
pub fn add(route: AppRoute) -> Result<AppRouteConfig, AddError> {
    let _tx = tx_lock();
    let mut config = load().map_err(AddError::Invalid)?;
    add_rule_in(
        &mut config,
        route,
        |id| crate::channels::instance_kind(id).is_some(),
        crate::channels::instance_name,
    )?;
    save(&config).map_err(AddError::Invalid)?;
    Ok(config)
}

/// Чистая часть `add` (без диска): валидация, проверка канала и SSOT J2.
fn add_rule_in(
    config: &mut AppRouteConfig,
    route: AppRoute,
    channel_exists: impl Fn(&str) -> bool,
    channel_title: impl Fn(&str) -> String,
) -> Result<(), AddError> {
    validate_route(&route).map_err(AddError::Invalid)?;
    let channel = route.channel.trim();
    if channel.is_empty() {
        return Err(AddError::Invalid(
            "правило должно быть привязано к каналу".into(),
        ));
    }
    if !channel_exists(channel) {
        return Err(AddError::Invalid(format!(
            "канал «{}» не существует — обнови список каналов",
            channel
        )));
    }
    let identity = rule_identity(route.kind, &route.value);
    if let Some((index, existing)) = config
        .rules
        .iter()
        .enumerate()
        .find(|(_, r)| rule_identity(r.kind, &r.value) == identity)
    {
        if existing.channel == channel {
            return Err(AddError::Invalid("такое правило уже есть".into()));
        }
        let title = channel_title(&existing.channel);
        return Err(AddError::Conflict {
            message: format!(
                "«{}» уже в перехвате канала «{}». Перенести в «{}»?",
                route.value.trim(),
                title,
                channel_title(channel)
            ),
            existing_channel: existing.channel.clone(),
            existing_channel_title: title,
            existing_index: index,
        });
    }
    config.rules.push(route);
    Ok(())
}

/// Найти правило по стабильному ключу (канал + тип + нормализованный путь).
/// Индекс из UI ненадёжен: поллинг раз в 3с видит уже сдвинутый массив.
fn find_rule(config: &AppRouteConfig, channel: &str, kind: RouteKind, value: &str) -> Option<usize> {
    let identity = rule_identity(kind, value);
    config
        .rules
        .iter()
        .position(|r| r.channel == channel && rule_identity(r.kind, &r.value) == identity)
}

/// Удалить правило по стабильному ключу.
pub fn remove_rule(channel: &str, kind: RouteKind, value: &str) -> Result<AppRouteConfig, String> {
    let _tx = tx_lock();
    let mut config = load()?;
    let index = find_rule(&config, channel, kind, value).ok_or("правило не найдено")?;
    config.rules.remove(index);
    save(&config)?;
    Ok(config)
}

/// Переключить `enabled` по стабильному ключу.
pub fn set_enabled_rule(
    channel: &str,
    kind: RouteKind,
    value: &str,
    enabled: bool,
) -> Result<AppRouteConfig, String> {
    let _tx = tx_lock();
    let mut config = load()?;
    let index = find_rule(&config, channel, kind, value).ok_or("правило не найдено")?;
    config.rules[index].enabled = enabled;
    save(&config)?;
    Ok(config)
}

/// Перенести правило в другой канал одной атомарной записью (SSOT J2).
pub fn move_rule(
    channel: &str,
    kind: RouteKind,
    value: &str,
    to_channel: &str,
) -> Result<AppRouteConfig, String> {
    let _tx = tx_lock();
    let mut config = load()?;
    move_rule_in(&mut config, channel, kind, value, to_channel, |id| {
        crate::channels::instance_kind(id).is_some()
    })?;
    save(&config)?;
    Ok(config)
}

/// Чистая часть `move_rule` (без диска).
fn move_rule_in(
    config: &mut AppRouteConfig,
    channel: &str,
    kind: RouteKind,
    value: &str,
    to_channel: &str,
    channel_exists: impl Fn(&str) -> bool,
) -> Result<(), String> {
    let to_channel = to_channel.trim();
    if to_channel.is_empty() {
        return Err("целевой канал не указан".into());
    }
    if !channel_exists(to_channel) {
        return Err(format!("канал «{}» не существует", to_channel));
    }
    let index = find_rule(config, channel, kind, value).ok_or("правило не найдено")?;
    if config.rules[index].channel == to_channel {
        return Ok(());
    }
    config.rules[index].channel = to_channel.to_string();
    Ok(())
}

/// Разрешить старый конфликт: оставить правило только в `keep_channel`,
/// удалив те же `(kind, path)` из остальных каналов одной атомарной записью.
pub fn resolve_conflict(
    kind: RouteKind,
    value: &str,
    keep_channel: &str,
) -> Result<AppRouteConfig, String> {
    let _tx = tx_lock();
    let mut config = load()?;
    let removed = resolve_conflict_in(&mut config, kind, value, keep_channel);
    if removed > 0 {
        save(&config)?;
    }
    Ok(config)
}

/// Чистая часть `resolve_conflict`: возвращает число удалённых дублей.
fn resolve_conflict_in(
    config: &mut AppRouteConfig,
    kind: RouteKind,
    value: &str,
    keep_channel: &str,
) -> usize {
    let identity = rule_identity(kind, value);
    let before = config.rules.len();
    config
        .rules
        .retain(|r| rule_identity(r.kind, &r.value) != identity || r.channel == keep_channel);
    before - config.rules.len()
}

/// Сопоставление пути exe с правилом (packet path). Живость канала берётся
/// из фактического перехвата: правило канала без запущенного релея не матчится,
/// иначе процесс ушёл бы в мёртвый порт (проблема J/E).
pub fn match_route(exe_path: &str) -> Option<(usize, AppRoute)> {
    let config = match cached_config() {
        Ok(c) => c,
        Err(e) => {
            log::warn!("[AppRouting] match_route: конфиг не прочитан: {}", e);
            return None;
        }
    };
    let active_ids: Vec<String> = crate::app_capture::active_states()
        .into_iter()
        .filter(|(_, st)| st.running.load(Ordering::Relaxed))
        .map(|(id, _)| id)
        .collect();
    match_route_in(&config, exe_path, &active_ids)
}

/// Чистая функция сопоставления (тестируется без глобального состояния).
/// Самый длинный префикс каталога побеждает, при равной длине — первый по порядку.
pub fn match_route_in(
    config: &AppRouteConfig,
    exe_path: &str,
    active_capture_ids: &[String],
) -> Option<(usize, AppRoute)> {
    let norm = normalize_path(exe_path);
    if norm.is_empty() {
        return None;
    }
    let mut best: Option<(usize, AppRoute, usize)> = None;
    for (i, route) in config.rules.iter().enumerate() {
        if !route.enabled {
            continue;
        }
        if !route_channel_live(&route.channel, active_capture_ids) {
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

/// Канал правила пригоден к матчингу ТОЛЬКО при живом перехвате этого канала.
/// Пустой channel (легаси) не перехватывает ничего — только миграция в UI.
fn route_channel_live(channel: &str, active_capture_ids: &[String]) -> bool {
    !channel.is_empty() && active_capture_ids.iter().any(|id| id == channel)
}

/// Упоминается ли канал (ячейка) хоть в одном правиле (вкл/выкл).
/// Удаление ячейки при ссылках блокируется, чтобы не терять настройку молча.
pub fn channel_referenced(channel: &str) -> bool {
    cached_config()
        .map(|c| c.rules.iter().any(|r| r.channel == channel))
        .unwrap_or(false)
}

/// Включённые правила ИМЕННО этого канала (per-channel перехват, 11.12.26):
/// пустой channel правила = легаси «любой» — каналу не атрибутируется.
pub fn has_enabled_rules_for(channel: &str) -> bool {
    cached_config()
        .map(|c| c.rules.iter().any(|r| r.enabled && r.channel == channel))
        .unwrap_or(false)
}

/// Число включённых правил канала (статус перехватчика в UI).
pub fn rules_for_channel_count(channel: &str) -> usize {
    cached_config()
        .map(|c| c.rules.iter().filter(|r| r.enabled && r.channel == channel).count())
        .unwrap_or(0)
}

/// Общее число правил (status_json). Через кэш: status опрашивается часто,
/// а `load()` читал и парсил файл с диска на каждый опрос (P1, 02-ответ спеца).
pub fn rules_total_count() -> usize {
    cached_config().map(|c| c.rules.len()).unwrap_or(0)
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
    fn route_channel_live_does_not_match_proxy_when_only_dpi_is_running() {
        let active = vec!["dpi".to_string()];
        assert!(route_channel_live("dpi", &active));
        assert!(
            !route_channel_live("awg", &active),
            "правило мёртвого awg не должно матчиться при живом только DPI"
        );
        assert!(!route_channel_live("paid", &active));
        assert!(!route_channel_live("", &active), "легаси-правило без канала не перехватывает");
        assert!(!route_channel_live("dpi", &[]), "без живого перехвата правило не матчится");
    }

    #[test]
    fn match_route_skips_running_channel_with_intercept_off() {
        let mut paid = rt(RouteKind::Exe, "C:\\Games\\Vesktop.exe");
        paid.channel = "paid".into();
        let mut dpi = rt(RouteKind::Exe, "C:\\Games\\Vesktop.exe");
        dpi.channel = "dpi".into();
        let config = AppRouteConfig { rules: vec![paid, dpi] };
        // paid запущен, но перехват выключен → его нет в active_capture_ids.
        let active = vec!["dpi".to_string()];
        let (_, route) = match_route_in(&config, "C:\\Games\\Vesktop.exe", &active).expect("dpi");
        assert_eq!(route.channel, "dpi");
        // Перехват paid включён, dpi выключен → побеждает paid.
        let active = vec!["paid".to_string()];
        let (_, route) = match_route_in(&config, "C:\\Games\\Vesktop.exe", &active).expect("paid");
        assert_eq!(route.channel, "paid");
        // Ни один перехват не жив → правило не применяется.
        assert!(match_route_in(&config, "C:\\Games\\Vesktop.exe", &[]).is_none());
    }

    #[test]
    fn add_rejects_duplicate_exe_across_channels_and_move_transfers_atomically() {
        let mut config = AppRouteConfig {
            rules: vec![rt(RouteKind::Exe, "C:\\Games\\Vesktop.exe")], // channel = paid
        };
        let mut dup = rt(RouteKind::Exe, "c:/games/VESKTOP.exe"); // тот же путь, другой канал
        dup.channel = "awg".into();
        match add_rule_in(&mut config, dup, |_| true, |id| id.to_string()) {
            Err(AddError::Conflict { existing_channel, existing_index, .. }) => {
                assert_eq!(existing_channel, "paid");
                assert_eq!(existing_index, 0);
            }
            other => panic!("ожидался конфликт, получено {:?}", other),
        }
        assert_eq!(config.rules.len(), 1, "конфликт не добавляет правило");
        // Тот же канал → Invalid.
        assert!(matches!(
            add_rule_in(
                &mut config,
                rt(RouteKind::Exe, "C:\\Games\\Vesktop.exe"),
                |_| true,
                |id| id.to_string()
            ),
            Err(AddError::Invalid(_))
        ));
        // Перенос одной операцией: одна запись, канал сменился.
        move_rule_in(
            &mut config,
            "paid",
            RouteKind::Exe,
            "C:\\Games\\Vesktop.exe",
            "awg",
            |_| true,
        )
        .expect("перенос");
        assert_eq!(config.rules.len(), 1);
        assert_eq!(config.rules[0].channel, "awg");
        // После переноса exe всё ещё занят (теперь в awg): дубль в paid — конфликт.
        match add_rule_in(
            &mut config,
            rt(RouteKind::Exe, "C:\\Games\\Vesktop.exe"),
            |_| true,
            |id| id.to_string(),
        ) {
            Err(AddError::Conflict { existing_channel, .. }) => assert_eq!(existing_channel, "awg"),
            other => panic!("ожидался конфликт с awg, получено {:?}", other),
        }
        // Удаление по стабильному ключу освобождает exe.
        let index = find_rule(&config, "awg", RouteKind::Exe, "C:\\Games\\Vesktop.exe")
            .expect("правило в awg");
        config.rules.remove(index);
        add_rule_in(
            &mut config,
            rt(RouteKind::Exe, "C:\\Games\\Vesktop.exe"),
            |_| true,
            |id| id.to_string(),
        )
        .expect("после удаления свободно");
        assert_eq!(config.rules.len(), 1);
        assert_eq!(config.rules[0].channel, "paid");
    }

    #[test]
    fn add_rejects_unknown_or_empty_channel() {
        let mut config = AppRouteConfig::default();
        let mut r = rt(RouteKind::Exe, "C:\\a.exe");
        r.channel = "".into();
        assert!(matches!(
            add_rule_in(&mut config, r, |_| true, |id| id.to_string()),
            Err(AddError::Invalid(_))
        ));
        let mut r = rt(RouteKind::Exe, "C:\\a.exe");
        r.channel = "nope".into();
        assert!(matches!(
            add_rule_in(&mut config, r, |_| false, |id| id.to_string()),
            Err(AddError::Invalid(_))
        ));
    }

    #[test]
    fn nested_dir_and_exe_longest_prefix_still_wins() {
        let mut dir = rt(RouteKind::Dir, "C:\\Games");
        dir.channel = "paid".into();
        let mut exe = rt(RouteKind::Exe, "C:\\Games\\Foo\\Test.exe");
        exe.channel = "awg".into();
        let config = AppRouteConfig { rules: vec![dir, exe] };
        let active = vec!["paid".to_string(), "awg".to_string()];
        let (_, route) = match_route_in(&config, "C:\\Games\\Foo\\Test.exe", &active).expect("exe");
        assert_eq!(route.channel, "awg", "самый длинный путь побеждает папку");
        // Перехват awg выключен → работает папка paid.
        let active = vec!["paid".to_string()];
        let (_, route) = match_route_in(&config, "C:\\Games\\Foo\\Test.exe", &active).expect("dir");
        assert_eq!(route.channel, "paid");
    }

    #[test]
    fn find_rule_uses_stable_key_not_index() {
        let config = AppRouteConfig {
            rules: vec![
                rt(RouteKind::Exe, "C:\\a.exe"),
                rt(RouteKind::Exe, "C:\\b.exe"),
            ],
        };
        assert_eq!(find_rule(&config, "paid", RouteKind::Exe, "c:/A.EXE"), Some(0));
        assert_eq!(find_rule(&config, "paid", RouteKind::Exe, "C:\\b.exe"), Some(1));
        assert_eq!(find_rule(&config, "awg", RouteKind::Exe, "C:\\a.exe"), None);
    }

    #[test]
    fn conflicts_reports_legacy_duplicates_across_channels() {
        let mut a = rt(RouteKind::Exe, "C:\\Games\\Vesktop.exe");
        a.channel = "paid".into();
        let mut b = rt(RouteKind::Exe, "c:/games/vesktop.exe");
        b.channel = "awg".into();
        let config = AppRouteConfig { rules: vec![a, b] };
        let c = conflicts(&config);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].channels, vec!["paid".to_string(), "awg".to_string()]);
    }

    #[test]
    fn resolve_conflict_keeps_only_chosen_channel() {
        let mut a = rt(RouteKind::Exe, "C:\\Games\\Vesktop.exe");
        a.channel = "paid".into();
        let mut b = rt(RouteKind::Exe, "c:/games/vesktop.exe");
        b.channel = "awg".into();
        let mut other = rt(RouteKind::Exe, "C:\\Games\\Other.exe");
        other.channel = "awg".into();
        let mut config = AppRouteConfig { rules: vec![a, b, other] };
        let removed = resolve_conflict_in(&mut config, RouteKind::Exe, "C:\\Games\\Vesktop.exe", "awg");
        assert_eq!(removed, 1);
        assert_eq!(config.rules.len(), 2);
        assert!(config.rules.iter().all(|r| r.channel == "awg"));
        assert!(conflicts(&config).is_empty());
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
