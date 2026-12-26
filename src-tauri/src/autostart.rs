//! Автозапуск ProxyHydra при входе в систему (Windows).
//!
//! Почему Запланированная задача, а не `HKCU\...\Run`:
//! - exe собран с манифестом `requireAdministrator` (WinDivert требует админа).
//!   Ключ Run при входе в систему поднимает UAC-диалог на каждый логин;
//! - задача планировщика с `Run Level: HIGHEST` стартует exe **молча**, без UAC —
//!   стандартный паттерн для elevated-приложений.
//!
//! Почему задача создаётся из XML-шаблона (`schtasks /Create /XML`), а не
//! набором флагов `/TR /SC ONLOGON /RL HIGHEST`:
//! - дефолты `schtasks /Create` запрещают старт от батареи и **останавливают**
//!   задачу при переходе на батарею (`DisallowStartIfOnBatteries=true`,
//!   `StopIfGoingOnBatteries=true`) — на ноутбуке автозапуск молча не сработает;
//! - дефолтный `ExecutionTimeLimit` — 72 часа: круглосуточный ProxyHydra был бы
//!   убит планировщиком на третьи сутки. В шаблоне `PT0S` (без лимита);
//! - XML однозначен (никаких квирков `/TR` с кавычками для путей с пробелами).
//! `schtasks /Create /XML` требует файл в UTF-16 LE с BOM — пишем его во временный
//! файл на время вызова и удаляем сразу после.
//!
//! SSOT состояния — сама задача (не `config.json`): чекбокс читает факт её
//! существования и включённость (`Settings/Enabled` + `LogonTrigger/Enabled`).
//! Задача, отключённая вручную в планировщике, честно показывается выключенной.
//!
//! Имя задачи — от брендинга. Путь exe берётся из `current_exe()` на момент
//! включения; perMachine-установка в `Program Files\DPI_GUI` — постоянный путь,
//! поэтому задача переживает автообновление.

use crate::branding;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// Имя задачи в Планировщике заданий Windows.
pub const TASK_NAME: &str = "ProxyHydra Autostart";

// Один источник истины: имя задачи обязано начинаться с брендинга приложения
// (installer.nsh и UI показывают его пользователю). Смена `branding::APP_NAME`
// без синхронного переименования задачи ломает сборку здесь же.
// `str::starts_with` не const — сравниваем байты в const fn.
const fn starts_with_const(s: &str, prefix: &str) -> bool {
    let s = s.as_bytes();
    let p = prefix.as_bytes();
    if p.len() > s.len() {
        return false;
    }
    let mut i = 0;
    while i < p.len() {
        if s[i] != p[i] {
            return false;
        }
        i += 1;
    }
    true
}

const _: () = assert!(starts_with_const(TASK_NAME, branding::APP_NAME));

/// XML-описание задачи (UTF-16, формат Task Scheduler 1.2).
/// `UserId` не задаём: задача регистрируется для текущего пользователя
/// (`InteractiveToken`, `HighestAvailable` — проверено живым созданием).
pub fn task_xml(exe: &Path) -> String {
    let cmd = xml_escape(&format!("\"{}\"", exe.display()));
    let desc = xml_escape(&format!(
        "{} — автозапуск при входе в систему",
        branding::APP_NAME
    ));
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{desc}</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
    </Exec>
  </Actions>
</Task>
"#
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Кодирование XML в UTF-16 LE с BOM — формат, который ждёт `schtasks /XML`.
pub fn encode_xml_utf16(xml: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + xml.len() * 2);
    out.extend_from_slice(&[0xFF, 0xFE]);
    for u in xml.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Аргументы `schtasks.exe` для проверки существования задачи.
pub fn query_args(task_name: &str) -> Vec<String> {
    vec!["/Query".into(), "/TN".into(), task_name.into()]
}

/// Аргументы `schtasks.exe` для чтения XML существующей задачи.
pub fn query_xml_args(task_name: &str) -> Vec<String> {
    vec![
        "/Query".into(),
        "/TN".into(),
        task_name.into(),
        "/XML".into(),
    ]
}

/// Аргументы `schtasks.exe` для создания задачи из XML-файла.
pub fn create_xml_args(task_name: &str, xml_path: &Path) -> Vec<String> {
    vec![
        "/Create".into(),
        "/TN".into(),
        task_name.into(),
        "/XML".into(),
        xml_path.display().to_string(),
        "/F".into(),
    ]
}

/// Аргументы `schtasks.exe` для удаления задачи.
pub fn delete_args(task_name: &str) -> Vec<String> {
    vec![
        "/Delete".into(),
        "/TN".into(),
        task_name.into(),
        "/F".into(),
    ]
}

/// Включён ли блок (`<Settings>` / `<LogonTrigger>`): ищем `<Enabled>false</Enabled>`
/// строго внутри блока. `None` — блока/флага нет (поведение планировщика по
/// умолчанию = включено); пример: экспорт компактной задачи схлопывает
/// `<LogonTrigger />` — это не отключённый триггер.
///
/// Открывающий тег матчится строго: `<tag>`, `<tag `, `<tag\n`, `<tag\r` или
/// `<tag\t` — но не префикс другого тега (`<SettingsExtra>` не матчится как `<Settings>`).
/// Самозакрывающийся `<Tag />` — блока нет → `None`.
pub fn block_enabled(xml: &str, tag: &str) -> Option<bool> {
    let start = [
        xml.find(&format!("<{tag}>")),
        xml.find(&format!("<{tag} ")),
        xml.find(&format!("<{tag}\n")),
        xml.find(&format!("<{tag}\r")),
        xml.find(&format!("<{tag}\t")),
    ]
    .into_iter()
    .flatten()
    .min()?;
    let gt = start + xml[start..].find('>')?;
    // Самозакрывающийся `<Tag />`: перед '>' стоит '/' — тела блока нет.
    if xml.as_bytes().get(gt.saturating_sub(1)) == Some(&b'/') {
        return None;
    }
    let close = format!("</{tag}>");
    let body_start = gt + 1;
    let body_end = xml[body_start..].find(&close)? + body_start;
    enabled_flag(&xml[body_start..body_end])
}

/// Значение `<Enabled>` внутри тела блока: `trim()` + без учёта регистра.
/// `None` — флага нет или значение неузнаваемо (дефолт планировщика = включено).
fn enabled_flag(body: &str) -> Option<bool> {
    const OPEN: &str = "<enabled>";
    const CLOSE: &str = "</enabled>";
    // to_ascii_lowercase не меняет длину/смещения байтов — индексы совпадают.
    let lower = body.to_ascii_lowercase();
    let vstart = lower.find(OPEN)? + OPEN.len();
    let vend = lower[vstart..].find(CLOSE)? + vstart;
    match body[vstart..vend].trim().to_ascii_lowercase().as_str() {
        "false" => Some(false),
        "true" => Some(true),
        _ => None,
    }
}

/// Задача существует и не отключена ни целиком (`Settings`), ни триггером входа
/// (`LogonTrigger`). Только такое состояние честно показывать как «автозапуск
/// включён»: отключённая вручную задача при входе не запустится.
pub fn xml_task_enabled(xml: &str) -> bool {
    block_enabled(xml, "Settings").unwrap_or(true) && block_enabled(xml, "LogonTrigger").unwrap_or(true)
}

// kernel32 (линкуются неявно, без доп. фич windows-sys — как в win_divert.rs;
// фича Win32_Globalization в Cargo.toml не включена).
#[cfg(windows)]
unsafe extern "C" {
    fn GetOEMCP() -> u32;
    fn MultiByteToWideChar(
        codepage: u32,
        dwflags: u32,
        lpmultibytestr: *const u8,
        cbmultibyte: i32,
        lpwidecharstr: *mut u16,
        cchwidechar: i32,
    ) -> i32;
}

const MB_ERR_INVALID_CHARS: u32 = 0x0000_0008;

/// Декодирование вывода консольных утилит: `schtasks` пишет в пайп в OEM-кодировке
/// (CP866 на русской Windows), `from_utf8_lossy` превращал русские сообщения в
/// «». Декодируем через `MultiByteToWideChar(GetOEMCP(), ...)`; при отказе API —
/// честный lossy-фолбэк.
#[cfg(windows)]
fn decode_oem(bytes: &[u8]) -> String {
    unsafe {
        let cp = GetOEMCP();
        let len = MultiByteToWideChar(
            cp,
            MB_ERR_INVALID_CHARS,
            bytes.as_ptr(),
            bytes.len() as i32,
            std::ptr::null_mut(),
            0,
        );
        if len <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; len as usize];
        let written = MultiByteToWideChar(
            cp,
            MB_ERR_INVALID_CHARS,
            bytes.as_ptr(),
            bytes.len() as i32,
            wide.as_mut_ptr(),
            len,
        );
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        String::from_utf16(&wide[..written as usize])
            .unwrap_or_else(|_| String::from_utf8_lossy(bytes).into_owned())
    }
}

#[cfg(windows)]
fn run_schtasks(args: &[String]) -> Result<(bool, String), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let out = Command::new("schtasks.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("schtasks.exe не запустился: {e}"))?;
    let mut text = decode_oem(&out.stdout);
    let stderr = decode_oem(&out.stderr);
    if !stderr.trim().is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(stderr.trim());
    }
    Ok((out.status.success(), text.trim().to_string()))
}

/// Существует ли задача в планировщике.
#[cfg(windows)]
pub fn task_exists() -> Result<bool, String> {
    let (ok, _) = run_schtasks(&query_args(TASK_NAME))?;
    Ok(ok)
}

#[cfg(not(windows))]
pub fn task_exists() -> Result<bool, String> {
    Err("автозапуск поддерживается только на Windows".to_string())
}

/// Включён ли автозапуск: задача существует и не отключена.
#[cfg(windows)]
pub fn is_enabled() -> Result<bool, String> {
    if !task_exists()? {
        return Ok(false);
    }
    let (ok, xml) = run_schtasks(&query_xml_args(TASK_NAME))?;
    if !ok {
        // Задача есть, но XML не прочитался — честно считаем выключенной,
        // чтобы UI не показывал зелёный чекбокс на неподтверждённой задаче.
        return Ok(false);
    }
    Ok(xml_task_enabled(&xml))
}

#[cfg(not(windows))]
pub fn is_enabled() -> Result<bool, String> {
    Err("автозапуск поддерживается только на Windows".to_string())
}

#[cfg(windows)]
fn write_xml_temp(xml: &str) -> Result<PathBuf, String> {
    let path = std::env::temp_dir().join(format!(
        "proxyhydra-autostart-{}.xml",
        std::process::id()
    ));
    std::fs::write(&path, encode_xml_utf16(xml))
        .map_err(|e| format!("не удалось записать временный XML задачи: {e}"))?;
    Ok(path)
}

/// Создать (`true`) или удалить (`false`) задачу автозапуска.
/// Честные ошибки: без прав администратора schtasks /RL HIGHEST откажет —
/// текст отказа возвращается как есть. Возвращает фактическое состояние после
/// операции (перечитывает задачу из планировщика).
#[cfg(windows)]
pub fn set_enabled(enabled: bool) -> Result<bool, String> {
    if enabled {
        let exe = std::env::current_exe()
            .map_err(|e| format!("не удалось определить путь exe: {e}"))?;
        let xml_path = write_xml_temp(&task_xml(&exe))?;
        let res = run_schtasks(&create_xml_args(TASK_NAME, &xml_path));
        let _ = std::fs::remove_file(&xml_path);
        let (ok, text) = res?;
        if !ok {
            return Err(format!("schtasks /Create /XML отказал: {text}"));
        }
    } else if task_exists()? {
        let (ok, text) = run_schtasks(&delete_args(TASK_NAME))?;
        if !ok {
            return Err(format!("schtasks /Delete отказал: {text}"));
        }
    }
    is_enabled()
}

#[cfg(not(windows))]
pub fn set_enabled(_enabled: bool) -> Result<bool, String> {
    Err("автозапуск поддерживается только на Windows".to_string())
}

/// Ответ команды `autostart_get`: состояние + имя задачи (для прозрачности).
pub fn status_json() -> Result<Value, String> {
    Ok(json!({
        "supported": cfg!(windows),
        "enabled": if cfg!(windows) { is_enabled()? } else { false },
        "task_name": TASK_NAME,
        "app_name": branding::APP_NAME,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn task_xml_has_highest_onlogon_and_no_72h_or_battery_limits() {
        let xml = task_xml(Path::new(r"C:\Program Files\DPI_GUI\dpi_gui.exe"));
        assert!(xml.contains("<LogonTrigger>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains(
            "<Command>\"C:\\Program Files\\DPI_GUI\\dpi_gui.exe\"</Command>"
        ));
        // XML должен быть валидным по базовым инвариантам (один корень, закрыт).
        assert!(xml.trim_end().ends_with("</Task>"));
    }

    #[test]
    fn task_xml_escapes_special_chars_in_path() {
        let xml = task_xml(Path::new(r"C:\a&b\<x>\dpi_gui.exe"));
        assert!(xml.contains("C:\\a&amp;b\\&lt;x&gt;\\dpi_gui.exe"));
        assert!(!xml.contains("<x>"));
    }

    #[test]
    fn utf16_encoding_has_bom_and_roundtrips() {
        let xml = "<?xml version=\"1.0\"?>Привет";
        let bytes = encode_xml_utf16(xml);
        assert_eq!(&bytes[..2], &[0xFF, 0xFE]);
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        assert_eq!(String::from_utf16(&units).unwrap(), xml);
    }

    #[test]
    fn query_create_delete_args_target_the_same_task() {
        assert_eq!(
            query_args(TASK_NAME),
            vec!["/Query", "/TN", TASK_NAME]
        );
        assert_eq!(
            query_xml_args(TASK_NAME),
            vec!["/Query", "/TN", TASK_NAME, "/XML"]
        );
        assert_eq!(
            delete_args(TASK_NAME),
            vec!["/Delete", "/TN", TASK_NAME, "/F"]
        );
        let p = PathBuf::from(r"C:\Temp\a.xml");
        let c = create_xml_args(TASK_NAME, &p);
        assert_eq!(
            c,
            vec![
                "/Create",
                "/TN",
                TASK_NAME,
                "/XML",
                r"C:\Temp\a.xml",
                "/F"
            ]
        );
    }

    #[test]
    fn xml_task_enabled_reads_settings_and_trigger() {
        let on = r#"<Task><Settings><Enabled>true</Enabled></Settings><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers></Task>"#;
        assert!(xml_task_enabled(on));
        let off_settings = r#"<Task><Settings><Enabled>false</Enabled></Settings></Task>"#;
        assert!(!xml_task_enabled(off_settings));
        let off_trigger = r#"<Task><Settings /><Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger></Triggers></Task>"#;
        assert!(!xml_task_enabled(off_trigger));
        // Экспорт компактной задачи: нет флага Enabled → планировщик считает включённой.
        let compact = r#"<Task><Settings><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings><Triggers><LogonTrigger /></Triggers></Task>"#;
        assert!(xml_task_enabled(compact));
        assert_eq!(block_enabled(compact, "Settings"), None);
        assert_eq!(block_enabled(compact, "LogonTrigger"), None);
    }

    #[test]
    fn self_closed_logon_trigger_before_other_block_is_none() {
        // `<LogonTrigger />` перед другим блоком: самозакрывающийся триггер — не
        // отключённый, и чужой `<Enabled>false</Enabled>` из него вытекать не должен.
        let xml = r#"<Task><Triggers><LogonTrigger /></Triggers><Settings><Enabled>false</Enabled></Settings></Task>"#;
        assert_eq!(block_enabled(xml, "LogonTrigger"), None);
        assert_eq!(block_enabled(xml, "Settings"), Some(false));
        assert!(!xml_task_enabled(xml));
    }

    #[test]
    fn settings_extra_is_not_settings() {
        // `<SettingsExtra>` не должен матчиться как `<Settings>`: раньше префиксный
        // поиск уводил границу блока в чужой `<Enabled>false</Enabled>`.
        let xml = r#"<Task><SettingsExtra><Enabled>false</Enabled></SettingsExtra><Settings><Enabled>true</Enabled></Settings></Task>"#;
        assert_eq!(block_enabled(xml, "Settings"), Some(true));
        assert!(xml_task_enabled(xml));
        // Настоящего `<Settings>` нет вовсе — None (дефолт планировщика = включено).
        let only_extra = r#"<Task><SettingsExtra><Enabled>false</Enabled></SettingsExtra></Task>"#;
        assert_eq!(block_enabled(only_extra, "Settings"), None);
    }

    #[test]
    fn enabled_flag_is_trimmed_and_case_insensitive() {
        let spaced = r#"<Task><Settings><Enabled>  FALSE  </Enabled></Settings></Task>"#;
        assert_eq!(block_enabled(spaced, "Settings"), Some(false));
        let lower = r#"<Task><Settings><enabled>false</enabled></Settings></Task>"#;
        assert_eq!(block_enabled(lower, "Settings"), Some(false));
        let junk = r#"<Task><Settings><Enabled>maybe</Enabled></Settings></Task>"#;
        assert_eq!(block_enabled(junk, "Settings"), None);
    }

    #[test]
    fn task_name_is_branded_and_stable() {
        assert_eq!(TASK_NAME, "ProxyHydra Autostart");
        assert!(TASK_NAME.starts_with(branding::APP_NAME));
    }

    /// Живой контракт schtasks через ту же реализацию, что и кнопка UI.
    /// Запускать вручную: `cargo test -p dpi_gui autostart -- --ignored`.
    /// Безопасен: отказывается работать, если задача уже существует (не затирает
    /// пользовательскую настройку), и всегда удаляет созданную им задачу.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn live_schtasks_roundtrip() {
        assert!(
            !task_exists().unwrap(),
            "задача {TASK_NAME} уже существует — живой тест не должен её затирать"
        );
        assert!(!is_enabled().unwrap());
        assert_eq!(set_enabled(true).unwrap(), true);
        assert!(task_exists().unwrap());
        assert!(is_enabled().unwrap());
        // Отключённая вручную задача не должна считаться включённой.
        let _ = run_schtasks(&[
            "/Change".into(),
            "/TN".into(),
            TASK_NAME.into(),
            "/DISABLE".into(),
        ])
        .unwrap();
        assert_eq!(is_enabled().unwrap(), false);
        // Выключение через наш API удаляет задачу (даже если она отключена).
        assert_eq!(set_enabled(false).unwrap(), false);
        assert!(!task_exists().unwrap());
    }
}
