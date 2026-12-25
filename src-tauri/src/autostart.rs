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
pub fn block_enabled(xml: &str, tag: &str) -> Option<bool> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let start = xml.find(&open)?;
    let body_start = xml[start..].find('>')? + start + 1;
    let body_end = xml[body_start..].find(&close)? + body_start;
    let body = &xml[body_start..body_end];
    if body.contains("<Enabled>false</Enabled>") {
        Some(false)
    } else if body.contains("<Enabled>true</Enabled>") {
        Some(true)
    } else {
        None
    }
}

/// Задача существует и не отключена ни целиком (`Settings`), ни триггером входа
/// (`LogonTrigger`). Только такое состояние честно показывать как «автозапуск
/// включён»: отключённая вручную задача при входе не запустится.
pub fn xml_task_enabled(xml: &str) -> bool {
    block_enabled(xml, "Settings").unwrap_or(true) && block_enabled(xml, "LogonTrigger").unwrap_or(true)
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
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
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
