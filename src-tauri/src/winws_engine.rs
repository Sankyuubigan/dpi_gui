//! ССОТ движков обхода DPI: `zapret1` (winws.exe) и `zapret2` (winws2.exe).
//!
//! Один источник правды для имён exe, подпапок бандла/runtime и строгого
//! парсинга поля `"engine"` профиля. Отсутствие поля в профиле = `zapret1`
//! (старые 1.x-записи и пользовательские profiles.json не трогаются); явное
//! `"zapret1"` допускается; любое неизвестное значение — честная ошибка без
//! фолбэка (иначе профиль 2.0.0 молча уехал бы в старый winws.exe).
//!
//! Бандл zapret2 изолирован в `bin/zapret2/` (свои exe, cygwin1.dll,
//! WinDivert, lua/ и bin/ с блобами) и исполняется из `runtime/zapret2/`.
//! Смешивать файлы движков в корне `bin/` нельзя — конфликт DLL/фейков.

use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WinwsEngine {
    #[default]
    Zapret1,
    Zapret2,
}

impl WinwsEngine {
    pub const ALL: [WinwsEngine; 2] = [WinwsEngine::Zapret1, WinwsEngine::Zapret2];

    pub fn as_str(self) -> &'static str {
        match self {
            WinwsEngine::Zapret1 => "zapret1",
            WinwsEngine::Zapret2 => "zapret2",
        }
    }

    /// Строгий парсинг имени движка (значение поля `"engine"` профиля).
    pub fn from_name(s: &str) -> Result<Self, String> {
        match s.trim() {
            "zapret1" => Ok(WinwsEngine::Zapret1),
            "zapret2" => Ok(WinwsEngine::Zapret2),
            "" => Err("пустое имя движка обхода (ожидается zapret1 или zapret2)".to_string()),
            other => Err(format!(
                "неизвестный движок обхода «{}» (ожидается zapret1 или zapret2)",
                other
            )),
        }
    }

    /// Движок профиля: нет поля / null / пустая строка = zapret1; строка —
    /// строгий from_name; не-строка — ошибка.
    pub fn from_profile(p: &serde_json::Value) -> Result<Self, String> {
        match p.get("engine") {
            None | Some(serde_json::Value::Null) => Ok(WinwsEngine::Zapret1),
            Some(serde_json::Value::String(s)) if s.trim().is_empty() => Ok(WinwsEngine::Zapret1),
            Some(serde_json::Value::String(s)) => Self::from_name(s),
            Some(other) => Err(format!(
                "поле engine должно быть строкой (zapret1/zapret2), получено {}",
                other
            )),
        }
    }

    pub fn exe_name(self) -> &'static str {
        match self {
            WinwsEngine::Zapret1 => "winws.exe",
            WinwsEngine::Zapret2 => "winws2.exe",
        }
    }

    /// Подпапка бандла `bin/` с комплектом движка (пусто — корень bin/).
    pub fn bundle_subdir(self) -> &'static str {
        match self {
            WinwsEngine::Zapret1 => "",
            WinwsEngine::Zapret2 => "zapret2",
        }
    }

    /// Подпапка runtime (AppData/Local/DPI_GUI/runtime) для исполняемых копий.
    pub fn runtime_subdir(self) -> &'static str {
        match self {
            WinwsEngine::Zapret1 => "",
            WinwsEngine::Zapret2 => "zapret2",
        }
    }

    pub fn runtime_dir(self) -> PathBuf {
        let base = crate::process::runtime_dir();
        match self.runtime_subdir() {
            "" => base,
            sub => base.join(sub),
        }
    }

    pub fn runtime_exe(self) -> PathBuf {
        self.runtime_dir().join(self.exe_name())
    }

    /// Точное сравнение имени процесса (без учёта регистра) с exe любого движка.
    pub fn matches_process_name(name: &str) -> bool {
        Self::engine_of_process_name(name).is_some()
    }

    pub fn engine_of_process_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|e| name.eq_ignore_ascii_case(e.exe_name()))
    }

    /// Синхронизирует исполняемую runtime-копию комплекта движка из бандла
    /// (копирование по размеру/mtime, как `process::runtime_file`) и
    /// возвращает путь к exe. Zapret1 — плоский набор в `runtime/`, Zapret2 —
    /// `runtime/zapret2/` с exe, DLL, `lua/` и `bin/` (27 блобов; `blobs.lua`
    /// падает целиком при отсутствии любого — поэтому копируется весь набор).
    pub fn ensure_runtime(self) -> Result<PathBuf, String> {
        let prefix = match self.bundle_subdir() {
            "" => String::new(),
            sub => format!("{}/", sub),
        };
        for rel in [self.exe_name(), "cygwin1.dll", "WinDivert64.sys", "WinDivert.dll"] {
            crate::process::runtime_file(&format!("{}{}", prefix, rel))?;
        }
        if self == WinwsEngine::Zapret2 {
            for sub in ["lua", "bin"] {
                let bundle_dir = crate::process::get_bin_dir()?.join(self.bundle_subdir()).join(sub);
                let entries = std::fs::read_dir(&bundle_dir).map_err(|e| {
                    format!("папка {} движка zapret2 недоступна: {} — бандл неполный", bundle_dir.display(), e)
                })?;
                let mut copied = 0usize;
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !path.is_file() {
                        continue;
                    }
                    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    crate::process::runtime_file(&format!("{}{}/{}", prefix, sub, name))?;
                    copied += 1;
                }
                if copied == 0 {
                    return Err(format!(
                        "в {} нет файлов — бандл zapret2 неполный",
                        bundle_dir.display()
                    ));
                }
            }
        }
        Ok(self.runtime_exe())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_names_roundtrip_and_serde() {
        assert_eq!(WinwsEngine::default(), WinwsEngine::Zapret1);
        for engine in WinwsEngine::ALL {
            assert_eq!(WinwsEngine::from_name(engine.as_str()), Ok(engine));
            assert_eq!(serde_json::to_value(engine).unwrap(), engine.as_str());
            assert!(WinwsEngine::matches_process_name(engine.exe_name()));
            assert!(WinwsEngine::matches_process_name(&engine.exe_name().to_uppercase()));
            assert_eq!(WinwsEngine::engine_of_process_name(engine.exe_name()), Some(engine));
        }
        assert_eq!(WinwsEngine::Zapret1.exe_name(), "winws.exe");
        assert_eq!(WinwsEngine::Zapret2.exe_name(), "winws2.exe");
        assert_eq!(WinwsEngine::Zapret1.bundle_subdir(), "");
        assert_eq!(WinwsEngine::Zapret2.bundle_subdir(), "zapret2");
        assert_eq!(WinwsEngine::Zapret1.runtime_subdir(), "");
        assert_eq!(WinwsEngine::Zapret2.runtime_subdir(), "zapret2");
    }

    #[test]
    fn from_name_rejects_unknown_without_fallback() {
        let err = WinwsEngine::from_name("winws3").expect_err("неизвестный движок — ошибка");
        assert!(err.contains("winws3"), "ошибка называет значение: {}", err);
        assert!(WinwsEngine::from_name("").is_err(), "пустое имя — ошибка");
        assert!(WinwsEngine::from_name("Zapret2").is_err(), "регистр важен (значение из JSON)");
    }

    #[test]
    fn from_profile_defaults_to_zapret1_and_is_strict() {
        let missing = serde_json::json!({ "name": "1.9.1 - General", "args": "" });
        assert_eq!(WinwsEngine::from_profile(&missing).unwrap(), WinwsEngine::Zapret1);
        let null = serde_json::json!({ "name": "x", "args": "", "engine": null });
        assert_eq!(WinwsEngine::from_profile(&null).unwrap(), WinwsEngine::Zapret1);
        let explicit = serde_json::json!({ "name": "x", "args": "", "engine": "zapret2" });
        assert_eq!(WinwsEngine::from_profile(&explicit).unwrap(), WinwsEngine::Zapret2);
        let explicit1 = serde_json::json!({ "name": "x", "args": "", "engine": "zapret1" });
        assert_eq!(WinwsEngine::from_profile(&explicit1).unwrap(), WinwsEngine::Zapret1);
        let unknown = serde_json::json!({ "name": "x", "args": "", "engine": "zapret9" });
        assert!(WinwsEngine::from_profile(&unknown).is_err(), "неизвестный engine — честная ошибка");
        let wrong_type = serde_json::json!({ "name": "x", "args": "", "engine": 2 });
        assert!(WinwsEngine::from_profile(&wrong_type).is_err(), "не-строка engine — ошибка");
    }

    #[test]
    fn process_name_matching_is_exact() {
        assert!(!WinwsEngine::matches_process_name("winws"));
        assert!(!WinwsEngine::matches_process_name("my_winws.exe"));
        assert!(!WinwsEngine::matches_process_name("winws2.exe.bak"));
        assert_eq!(WinwsEngine::engine_of_process_name("winws2.exe"), Some(WinwsEngine::Zapret2));
        assert_eq!(WinwsEngine::engine_of_process_name("WINWS.EXE"), Some(WinwsEngine::Zapret1));
    }

    #[test]
    fn zapret2_bundle_has_full_blob_and_lua_set() {
        // ССОТ зависимостей движка (вместо поля "requires"): папка bin/zapret2
        // обязана нести полный комплект — exe, DLL, 6 lua и 27 блобов из
        // blobs.lua (отсутствие любого блоба валит blobs.lua целиком).
        let dir = crate::process::get_bin_dir().expect("bin/ в dev-раскладке").join("zapret2");
        for rel in ["winws2.exe", "cygwin1.dll", "WinDivert.dll", "WinDivert64.sys", "lua/blobs.lua"] {
            let path = dir.join(rel);
            assert!(path.is_file(), "бандл zapret2 неполный: нет {}", path.display());
        }
        let lua_count = std::fs::read_dir(dir.join("lua")).expect("lua/").flatten().filter(|e| e.path().is_file()).count();
        assert_eq!(lua_count, 6, "в bin/zapret2/lua должно быть 6 lua-файлов");
        let bin_count = std::fs::read_dir(dir.join("bin")).expect("bin/").flatten().filter(|e| e.path().is_file()).count();
        assert_eq!(bin_count, 27, "в bin/zapret2/bin должно быть 27 блобов");
    }
}
