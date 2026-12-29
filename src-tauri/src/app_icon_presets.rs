//! Каталог пресетов иконки приложения ProxyHydra для `plugin-app-icon`.
//!
//! SSOT списка — `src-tauri/app-icons/presets.json` (id, label, is_default,
//! android_alias). Исходники — `app-icons/sources/<id>.png` (1024×1024) + производные
//! `app-icons/<id>.ico` и `app-icons/previews/<id>.png` (генерирует
//! `scripts/app-icons-gen.py`). Файлы вшиваются в бинарник `include_bytes!`:
//! на Windows из `.ico` ставятся иконки окна/панели задач (`WM_SETICON`);
//! превью уходит в UI data-URL'ом; для ярлыков `.lnk` .ico едет в ресурсах
//! установщика (`bundle.resources` → `resource_dir()/app-icons/<id>.ico`).
//!
//! Плагин neutрален: вся продуктовая специфика (имена, id, alias'ы) — тут.

use serde::Deserialize;

const PRESETS_JSON: &str = include_str!("../app-icons/presets.json");

#[derive(Deserialize)]
struct PresetsFile {
    presets: Vec<PresetEntry>,
}

#[derive(Deserialize)]
struct PresetEntry {
    id: String,
    label: String,
    #[serde(default)]
    is_default: bool,
    #[serde(default)]
    android_alias: Option<String>,
}

/// Вшитые ассеты пресета: (`.ico` для WM_SETICON, preview 128px PNG для UI).
/// Список id синхронен с `presets.json` (тест `catalog_is_consistent_with_files`).
fn assets(id: &str) -> Option<(&'static [u8], &'static [u8])> {
    match id {
        "default" => Some((
            include_bytes!("../app-icons/default.ico"),
            include_bytes!("../app-icons/previews/default.png"),
        )),
        "neon" => Some((
            include_bytes!("../app-icons/neon.ico"),
            include_bytes!("../app-icons/previews/neon.png"),
        )),
        "dark" => Some((
            include_bytes!("../app-icons/dark.ico"),
            include_bytes!("../app-icons/previews/dark.png"),
        )),
        "mono" => Some((
            include_bytes!("../app-icons/mono.ico"),
            include_bytes!("../app-icons/previews/mono.png"),
        )),
        "classic" => Some((
            include_bytes!("../app-icons/classic.ico"),
            include_bytes!("../app-icons/previews/classic.png"),
        )),
        "kraken" => Some((
            include_bytes!("../app-icons/kraken.ico"),
            include_bytes!("../app-icons/previews/kraken.png"),
        )),
        _ => None,
    }
}

/// Минимальный base64 (RFC 4648, с padding) — без внешнего крейта.
fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn data_url(png: &[u8]) -> String {
    format!("data:image/png;base64,{}", base64_encode(png))
}

/// Конфигурация плагина из `presets.json` + вшитых ассетов.
pub fn config() -> plugin_app_icon::AppIconConfig {
    let file: PresetsFile = match serde_json::from_str(PRESETS_JSON) {
        Ok(f) => f,
        Err(e) => {
            log::error!("[APP_ICON] presets.json не разобран — выбор иконки выключен: {e}");
            return plugin_app_icon::AppIconConfig::default();
        }
    };
    let mut presets = Vec::new();
    for entry in file.presets {
        let Some((ico, preview)) = assets(&entry.id) else {
            log::error!(
                "[APP_ICON] пресет «{}» из presets.json без вшитых ассетов — пропущен",
                entry.id
            );
            continue;
        };
        let mut p = plugin_app_icon::AppIconPreset::new(entry.id.clone(), entry.label)
            .ico_bytes(ico)
            .preview(data_url(preview))
            .shortcut_ico_rel(format!("app-icons/{}.ico", entry.id));
        if entry.is_default {
            p = p.default_preset();
        }
        if let Some(alias) = entry.android_alias {
            p = p.android_alias(alias);
        }
        presets.push(p);
    }
    plugin_app_icon::AppIconConfig {
        presets,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn catalog_is_consistent_with_files() {
        let cfg = config();
        assert_eq!(cfg.presets.len(), 6, "в presets.json ожидается 6 пресетов");
        let defaults: Vec<_> = cfg.presets.iter().filter(|p| p.is_default).collect();
        assert_eq!(defaults.len(), 1);
        assert_eq!(defaults[0].id, "default");
        for p in &cfg.presets {
            assert!(p.preview_src.starts_with("data:image/png;base64,"));
            assert_eq!(
                p.shortcut_ico_rel.as_deref(),
                Some(format!("app-icons/{}.ico", p.id).as_str())
            );
            let alias = p.android_alias.as_deref().expect("android_alias задан");
            assert!(alias.starts_with(".AppIcon"), "alias {alias}");
            // ico-заголовок: reserved=0, type=1
            assert_eq!(&p.ico_bytes[..4], &[0, 0, 1, 0], "ico пресета {}", p.id);
        }
    }
}
