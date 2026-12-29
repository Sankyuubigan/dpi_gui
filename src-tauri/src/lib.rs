//! ProxyHydra / Hydra mobile entrypoint (Tauri v2 mobile).
//!
//! Desktop/Windows-бинарь `dpi_gui.exe` по-прежнему стартует из `src/main.rs`
//! (вся Windows-логика WinDivert/mihomo/winws остаётся там без изменений).
//! Этот lib-крейт существует ради мобильной цели Tauri: Android-сборка
//! линкует `.so` из `crate-type = ["staticlib", "cdylib", "rlib"]`, а
//! `tauri::mobile_entry_point` находит `run()` только в библиотеке.
//!
//! Android-идентификаторы нейтральны (`org.hydrachannels.app`, label «Hydra»)
//! и заданы в `tauri.android.conf.json`; desktop `identifier = com.dpigui.app`
//! и `productName = DPI_GUI` в `tauri.conf.json` не тронуты.
//!
//! На Android подключается общий плагин каналов `plugin-proxy-channels`
//! (его `build.rs` добавляет Android-модуль `android/` в Gradle-проект через
//! `cargo:android_library_path`). Фасад на мобильном запускает in-process
//! proxy-only ядро (mihomo через JNI, без VpnService) и отдаёт статус канала.

// Каталог пресетов иконки приложения (SSOT — app-icons/presets.json): тот же
// файл модуля компилируется и в desktop-бинарь main.rs.
mod app_icon_presets;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(plugin_proxy_channels::init())
        // Выбор иконки лаунчера Android (activity-alias пресетов через JNI
        // org.appicon.AppIconHelper; на Windows этот же код — в main.rs).
        .plugin(plugin_app_icon::init(app_icon_presets::config()))
        .run(tauri::generate_context!())
        .expect("error while running Hydra mobile application");
}
