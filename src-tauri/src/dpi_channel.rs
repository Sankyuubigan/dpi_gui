//! Канал «DPI»: в scoped-режиме winws видит лишь direct TCP/UDP-сокеты
//! выбранных программ; без intercept остаётся прежний режим без доменов.
//! Зависимость от mihomo отсутствует.
//!
//! Честность (§9 AGENTS.md): IP не меняется, геоблоки не обходятся,
//! 24/7-стабильность не подтверждена. PAC — всё DIRECT, порт 7897 выключен.

pub const DPI_CHANNEL_ID: &str = "__dpi__";
pub const DPI_CHANNEL_NAME: &str = "DPI-обход (профиль winws)";

/// Честная метка §9 AGENTS.md: что DPI-канал делает и чего не делает.
pub const DPI_STATUS_NOTE: &str =
    "Обход DPI на уровне пакетов: IP не меняется, геоблоки не обходит, 24/7-стабильность не подтверждена.";

/// Имя выбранного DPI-профиля из конфига (SSOT — config.json).
/// Пусто → честная ошибка: «выбери профиль DPI».
pub fn selected_profile() -> Result<String, String> {
    let cfg = crate::config::read_config().map_err(|e| format!("config.json не прочитан: {}", e))?;
    let name = cfg.get("dpiProfile").and_then(|v| v.as_str()).unwrap_or("").trim();
    if name.is_empty() {
        return Err("Выбери DPI-профиль в настройках, затем включай канал DPI".into());
    }
    Ok(name.to_string())
}

/// Запуск DPI из карточки: при выбранном intercept — только программы;
/// иначе прежний канал без доменов. Proxy-релеи восстанавливаются после
/// обязательного безопасного закрытия старых WinDivert-хендлов.
/// Scoped-пул/правила проверяются во внешних гейтах до остановки старого канала.
pub fn start(app: &tauri::AppHandle) -> Result<(), String> {
    if crate::channels::intercept_enabled(crate::channels::DPI) {
        start_capture(app)?;
    } else {
        let profile = selected_profile()?;
        let started = crate::process::start_winws_all_traffic(app, &profile);
        crate::app_capture::start_persisted_except(crate::channels::DPI);
        started?;
    }
    Ok(())
}

pub fn start_capture(app: &tauri::AppHandle) -> Result<bool, String> {
    let profile = selected_profile()?;
    let result = crate::process::start_winws_for_apps(app, &profile)
        .and_then(|_| crate::app_capture::start_channel(crate::channels::DPI));
    crate::app_capture::start_persisted_except(crate::channels::DPI);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpi_id_and_name_stable() {
        assert_eq!(DPI_CHANNEL_ID, "__dpi__");
        assert!(DPI_CHANNEL_NAME.contains("DPI"));
    }
}
