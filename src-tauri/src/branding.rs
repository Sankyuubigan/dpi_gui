//! ССОТ отображаемого имени приложения.
//!
//! Имя «ProxyHydra» — единственный источник для Rust-строк (логи, UI-тексты,
//! имена объектов, PDA-комментарии). Технические идентификаторы НЕ здесь и
//! НЕ переименовываются: exe `dpi_gui.exe`, папка `%LOCALAPPDATA%\DPI_GUI`,
//! identifier, репозиторий — см. PRP 20.12.26 (решение владельца: только
//! отображаемое имя, чтобы не ломать автообновление и данные).
//!
//! TS-зеркало — `src/brand.ts`. Декларативные файлы (`tauri.conf.json` title,
//! `log_file_name`, `<title>` в index.html) проверяет тест `branding_guard`,
//! чтобы имя не расползлось по копиям.

/// Отображаемое имя программы (окно, About, логи, тексты).
pub const APP_NAME: &str = "ProxyHydra";

/// Имя лог-файла в папке данных. Старый `dpi_gui.log` на диске не трогаем.
pub const LOG_FILE: &str = "proxyhydra.log";

/// Метка, которой приложение помечает СВОИ строки в hosts.
pub const HOSTS_MARKER: &str = "# ProxyHydra";

/// Старая метка (до переименования): записи с ней остаются «нашими» и
/// чистятся/распознаются наравне с новой. Убирать нельзя — иначе записи
/// пользователя станут «ручными» и перестанут удаляться (кейс 05.11.26).
pub const LEGACY_HOSTS_MARKER: &str = "# DPI_GUI";

#[cfg(test)]
mod branding_guard {
    use super::*;

    fn repo_file(rel: &str) -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(rel);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("не прочитать {}: {}", path.display(), e))
    }

    /// Заголовок окна и имя лог-файла в tauri.conf.json совпадают с ССОТ.
    #[test]
    fn tauri_conf_matches_branding() {
        let text = repo_file("src-tauri/tauri.conf.json");
        let cfg: serde_json::Value = serde_json::from_str(&text).expect("tauri.conf.json — JSON");
        assert_eq!(cfg["app"]["windows"][0]["title"], APP_NAME);
        assert_eq!(cfg["plugins"]["logs"]["log_file_name"], LOG_FILE);
    }

    /// `<title>` статической HTML-оболочки совпадает с ССОТ.
    #[test]
    fn index_html_title_matches_branding() {
        let text = repo_file("index.html");
        assert!(
            text.contains(&format!("<title>{}</title>", APP_NAME)),
            "index.html должен содержать <title>{}</title>",
            APP_NAME
        );
    }
}