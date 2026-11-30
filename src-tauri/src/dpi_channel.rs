//! Канал «DPI»: выбранный DPI-профиль winws применяется ко всему трафику,
//! без доменных списков. Отдельный от proxy-каналов (mihomo не запускается).
//!
//! Честность (§9 AGENTS.md): IP не меняется, геоблоки не обходятся,
//! 24/7-стабильность не подтверждена. PAC — всё DIRECT, порт 7897 выключен.

pub const DPI_CHANNEL_ID: &str = "__dpi__";
pub const DPI_CHANNEL_NAME: &str = "DPI (всё подряд, без доменов)";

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpi_id_and_name_stable() {
        assert_eq!(DPI_CHANNEL_ID, "__dpi__");
        assert!(DPI_CHANNEL_NAME.contains("DPI"));
    }
}
