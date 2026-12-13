// Системный PAC браузеров: loopback HTTP + AutoConfigURL в HKCU.
// Скрипт собирается на каждый запрос из выбранного живого канала (pac_policy),
// без доменных групп. Это не VPN и не замена правил перехвата программ.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use tauri::AppHandle;
use winreg::enums::{HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE};
use winreg::RegKey;
use windows_sys::Win32::Networking::WinInet::InternetSetOptionW;

pub const PAC_PORT: u16 = 7896;
pub const PAC_URL: &str = "http://127.0.0.1:7896/proxy.pac";

const AUTOCONFIG_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
// InternetSetOptionW без именованных констант: 39 = INTERNET_OPTION_SETTINGS_CHANGED,
// 37 = INTERNET_OPTION_REFRESH — разбудить браузеры после правки реестра.
const OPT_SETTINGS_CHANGED: u32 = 39;
const OPT_REFRESH: u32 = 37;

/// Стартует слушатель PAC в фоновом треде. Порт занят (второй экземпляр
/// приложения) → честный warn, включение PAC позже вернёт ошибку браузера 404.
pub fn start(app: AppHandle) {
    std::thread::spawn(move || {
        let listener = match std::net::TcpListener::bind(("127.0.0.1", PAC_PORT)) {
            Ok(l) => l,
            Err(e) => {
                log::warn!(
                    "[PAC] 127.0.0.1:{} не открыт: {} — PAC-подхват браузеров недоступен",
                    PAC_PORT,
                    e
                );
                return;
            }
        };
        log::info!("[PAC] слушает {}", PAC_URL);
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let app2 = app.clone();
            std::thread::spawn(move || handle_conn(&mut stream, &app2));
        }
    });
}

fn handle_conn(stream: &mut TcpStream, _app: &AppHandle) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    // PAC-запросы крошечные; читаем до конца заголовков или лимита.
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
                    break;
                }
            }
        }
    }
    let req = String::from_utf8_lossy(&buf);
    // Единственный ресурс — наш proxy.pac; всё остальное честно 404.
    if req.starts_with("GET /proxy.pac") {
        let body = pac_body();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
    } else {
        let _ = stream.write_all(
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    }
}

/// PAC читает только выбор канала и внутреннее состояние его живого инстанса.
/// Получение скрипта не меняет системные настройки и не запускает канал.
fn pac_body() -> String {
    let state = crate::channels::load_state();
    let own_pac_url = pac_configured().as_deref() == Some(PAC_URL);
    let active = crate::channels::id_of_live_mode();
    let port = crate::pac_policy::selected_port(
        &state,
        &active,
        own_pac_url,
        crate::proxy_core::instance_port,
    );
    crate::pac_policy::script(port)
}

// ---------- Системный PAC (AutoConfigURL) ----------

/// Настроен ли системный PAC и на какой URL. None = не настроен/реестр не читается.
pub fn pac_configured() -> Option<String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.open_subkey_with_flags(AUTOCONFIG_KEY, KEY_QUERY_VALUE).ok()?;
    key.get_value::<String, _>("AutoConfigURL").ok()
}

fn set_autoconfig_url(url: Option<&str>) -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu
        .open_subkey_with_flags(AUTOCONFIG_KEY, KEY_SET_VALUE | KEY_QUERY_VALUE)
        .map_err(|e| format!("реестр Internet Settings не открыт (права HKCU): {}", e))?;
    match url {
        Some(u) => key
            .set_value("AutoConfigURL", &u)
            .map_err(|e| format!("AutoConfigURL не записан: {}", e))?,
        None => match key.delete_value("AutoConfigURL") {
            Ok(_) => {}
            // Значения уже нет — цель достигнута, не ошибка.
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("AutoConfigURL не удалить: {}", e)),
        },
    }
    refresh_wininet()
}

/// Разбудить WinINet после правки реестра: без refresh браузеры увидят
/// изменение только после полного перезапуска.
fn refresh_wininet() -> Result<(), String> {
    // SAFETY: InternetSetOptionW с NULL-hwnd и пустым буфером — документированный
    // способ оповестить систему о смене настроек подключения.
    unsafe {
        if InternetSetOptionW(std::ptr::null_mut(), OPT_SETTINGS_CHANGED, std::ptr::null_mut(), 0) == 0
            || InternetSetOptionW(std::ptr::null_mut(), OPT_REFRESH, std::ptr::null_mut(), 0) == 0
        {
            return Err(format!(
                "InternetSetOptionW (refresh) не сработал: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// Включение/выключение системного PAC. Честность: если юзер настроил свой
/// PAC — наш не перезаписываем и не удаляем.
pub fn pac_set(enabled: bool) -> Result<String, String> {
    if enabled {
        if let Some(url) = pac_configured() {
            if url != PAC_URL {
                return Err(format!(
                    "Система уже использует чужой PAC ({}). Наш не перезаписываю — сними его и повтори.",
                    url
                ));
            }
        }
        set_autoconfig_url(Some(PAC_URL))?;
        Ok(format!(
            "PAC включён: {} — браузеры подхватят выбранный живой канал автоматически; если он недоступен, скрипт даёт DIRECT. Открытому браузеру может понадобиться перезапуск.",
            PAC_URL
        ))
    } else {
        if let Some(url) = pac_configured() {
            if url != PAC_URL {
                return Err(format!("Активен чужой PAC ({}), наш не трогаю.", url));
            }
        }
        set_autoconfig_url(None)?;
        Ok("PAC выключен — браузеры вернулись к обычным настройкам.".into())
    }
}
