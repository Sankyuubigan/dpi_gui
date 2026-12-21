use std::fs;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use serde_json::json;

pub fn get_app_dir() -> PathBuf {
    // Тест/дев-оверрайд: вместо реального AppData — своя папка (sandbox для
    // юнит-тестов ensure_directories_and_files; в проде переменная не задана).
    if let Ok(custom) = std::env::var("DPI_GUI_APP_DIR") {
        if !custom.is_empty() {
            return PathBuf::from(custom);
        }
    }
    let mut path = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    path.push("DPI_GUI");
    path
}

/// Папка дефолтных списков в AppData: все четыре дефолта перезаписываются
/// сюда из встроенных исходников при каждом запуске (контракт владельца).
pub fn defaults_dir() -> PathBuf {
    get_app_dir().join("lists").join("defaults")
}

/// Путь к дефолтному файлу DoH-сервисов подмены DNS (lists/defaults/).
/// Файл перезаписывается при каждом запуске из src-tauri/defaults/, правки
/// вручную живут только до перезапуска.
pub fn doh_services_path() -> PathBuf {
    defaults_dir().join("doh-services.txt")
}

/// Результат чтения doh-services.txt. `hosts` — нормализованные хосты
/// (только имена, без схемы и пути), `warnings` — читаемые причины
/// проигнорированных строк (core rules §2.2: молчаливых ошибок нет).
#[derive(Debug, PartialEq)]
pub struct DohServicesRead {
    pub file_found: bool,
    pub hosts: Vec<String>,
    pub warnings: Vec<String>,
}

/// Парсинг текста doh-services.txt: по одному DoH-серверу на строку.
/// Допускается полный URL (`https://host/dns-query`) или только хост.
/// Пустые строки и `#` — комментарии. Валидный хост: ≥ 1 точка, символы
/// только `[a-z0-9.-]`. Дубли убираются с сохранением порядка.
/// Чистая функция — покрыта юнит-тестами.
pub fn parse_doh_services(text: &str) -> (Vec<String>, Vec<String>) {
    let mut hosts: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut host = line.to_lowercase();
        if host.starts_with("http://") {
            warnings.push(format!(
                "строка {}: «{}» — DoH-серверы работают только по https://, строка проигнорирована",
                line_no, raw.trim()
            ));
            continue;
        }
        if let Some(rest) = host.strip_prefix("https://") {
            host = rest.to_string();
        }
        // Хост = всё до первого слеша (путь, если указан, отбрасываем —
        // запрос всё равно выполняем по собственному пути /dns-query).
        if let Some(pos) = host.find('/') {
            host.truncate(pos);
        }
        let host = host.trim_end_matches('.').to_string();
        if host.is_empty() {
            warnings.push(format!("строка {}: «{}» — пустое имя хоста, строка проигнорирована", line_no, raw.trim()));
            continue;
        }
        let valid = host.contains('.')
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
        if !valid {
            warnings.push(format!(
                "строка {}: «{}» — не похоже на имя DoH-сервера (нужен хост вида dns.example.com), строка проигнорирована",
                line_no, raw.trim()
            ));
            continue;
        }
        if seen.insert(host.clone()) {
            hosts.push(host);
        }
    }

    (hosts, warnings)
}

/// Читает doh-services.txt. Файл не найден/нечитаем → hosts пуст, file_found=false
/// и warning с реальной причиной; решение о fallback принимает вызывающий код.
pub fn read_doh_services() -> DohServicesRead {
    let path = doh_services_path();
    match fs::read_to_string(&path) {
        Ok(text) => {
            let (hosts, warnings) = parse_doh_services(&text);
            DohServicesRead {
                file_found: true,
                hosts,
                warnings,
            }
        }
        Err(e) => DohServicesRead {
            file_found: false,
            hosts: Vec::new(),
            warnings: vec![format!(
                "не удалось прочитать список DoH-серверов {}: {}",
                path.display(),
                e
            )],
        },
    }
}

pub fn ensure_directories_and_files() -> Result<(), std::io::Error> {
    let app_dir = get_app_dir();
    let lists_dir = app_dir.join("lists");

    if !app_dir.exists() {
        fs::create_dir_all(&app_dir)?;
    }
    if !lists_dir.exists() {
        fs::create_dir_all(&lists_dir)?;
    }

    let config_path = app_dir.join("config.json");
    if !config_path.exists() {
        let default_config = json!({
            "selected_profile": "",
            "game_filter": false,
            // DPI-канал «всё подряд»: выбранный профиль winws (SSOT — этот файл).
            "dpiProfile": ""
        });
        fs::write(&config_path, serde_json::to_string_pretty(&default_config).unwrap())?;
    }

    // Генерация базовых списков. IPSet-логика в zapret1 не используется, но
    // профилям zapret2 (2.0.0) нужны файлы: --template=i --ipset-exclude и
    // секции IP Quic/IP TLS с --ipset= (21.12.26). Пустой файл winws2 грузит
    // как «0 ip/subnets», отсутствие — ошибка запуска.
    let files_to_create = vec![
        ("list-general.txt", "# General domains to bypass\n"),
        ("list-google.txt", "# Google domains to bypass\n"),
        ("list-exclude.txt", "# Domains to EXCLUDE from bypass\n"),
        ("ipset-all.txt", "# IPSet для профилей zapret2 (2.0.0). Пусто = не используется.\n"),
        ("ipset-exclude.txt", "# IPSet-исключения для профилей zapret2 (2.0.0).\n"),
    ];

    for (filename, content) in files_to_create {
        let file_path = lists_dir.join(filename);
        if !file_path.exists() {
            fs::write(&file_path, content)?;
        }
    }

    // ДЕФОЛТНЫЕ СПИСКИ — единая папка lists/defaults/, жёсткая перезапись
    // из встроенных исходников при КАЖДОМ запуске (контракт владельца):
    // правки дефолтов сначала меняются в repo (src-tauri/defaults/) и едут
    // релизами ко всем юзерам; правки в AppData живут до перезапуска.
    let defaults_dir = defaults_dir();
    if !defaults_dir.exists() {
        fs::create_dir_all(&defaults_dir)?;
    }
    let default_files: &[(&str, &str)] = &[
        ("list-general.txt", include_str!("../defaults/list-general.txt")),
        ("list-google.txt", include_str!("../defaults/list-google.txt")),
        ("default-exclude.txt", include_str!("../defaults/default-exclude.txt")),
        ("doh-services.txt", include_str!("../defaults/doh-services.txt")),
    ];
    for (filename, content) in default_files {
        fs::write(defaults_dir.join(filename), content)?;
    }

    // channel-exclude.txt генерируется из адресов нод живых каналов.
    // Создаём пустым, не перезаписываем при запуске: winws требует hostlist.
    let chan_excl = defaults_dir.join("channel-exclude.txt");
    if !chan_excl.exists() {
        fs::write(&chan_excl, "# Генерируется channel_endpoints.rs — НЕ РЕДАКТИРОВАТЬ.\n")?;
    }

    // Миграция со старых мест дефолтов (версии до папки defaults/):
    // удаляем best-effort, ошибки удаления не фатальны.
    let _ = fs::remove_file(lists_dir.join("default-exclude.txt"));
    let _ = fs::remove_file(lists_dir.join("doh-services.txt"));
    let _ = fs::remove_dir_all(lists_dir.join("default-bypass"));

    // Проверка и инициализация профилей вынесена в read_profiles() для надежности
    let _ = read_profiles(); 

    Ok(())
}

pub fn read_config() -> Result<serde_json::Value, std::io::Error> {
    let path = get_app_dir().join("config.json");
    let data = fs::read_to_string(path)?;
    Ok(serde_json::from_str(&data).unwrap_or(json!({})))
}

pub fn write_config(config: &serde_json::Value) -> Result<(), std::io::Error> {
    let path = get_app_dir().join("config.json");
    fs::write(path, serde_json::to_string_pretty(config).unwrap())
}

/// Источник кукисов для автозабора при старте (PRP 09.11.26): id браузера
/// (cookie_browser) и/или путь папки User Data (cookie_dir). НЕ секреты —
/// сами кукисы на диск не пишутся никогда, только память процесса.
pub fn update_cookie_source(
    browser: Option<String>,
    dir: Option<String>,
) -> Result<(), String> {
    let mut config = read_config().unwrap_or(json!({}));
    config["cookie_browser"] = json!(browser);
    config["cookie_dir"] = json!(dir);
    write_config(&config).map_err(|e| e.to_string())
}

/// Прочитать сохранённый источник автозабора: (браузер, папка).
/// (None, None) — источник не сохранён (первый запуск после обновления).
pub fn cookie_source() -> (Option<String>, Option<String>) {
    let config = read_config().unwrap_or(json!({}));
    (
        config.get("cookie_browser").and_then(|v| v.as_str()).map(str::to_string),
        config.get("cookie_dir").and_then(|v| v.as_str()).map(str::to_string),
    )
}

pub fn read_profiles() -> Result<Vec<serde_json::Value>, std::io::Error> {
    let path = get_app_dir().join("profiles.json");

    // Встроенные дефолты (SSOT миграции профилей).
    let default_profiles_str = include_str!("../profiles_default.json");
    let default_profiles: Vec<serde_json::Value> = serde_json::from_str(default_profiles_str)
        .expect("Invalid default profiles JSON schema!");

    // Пытаемся прочесть текущий файл
    if let Ok(data) = fs::read_to_string(&path) {
        if let Ok(parsed) = serde_json::from_str::<Vec<serde_json::Value>>(&data) {
            if parsed.is_empty() {
                // Защита от бага: файл пустой массив - восстанавливаем дефолты
                let _ = fs::write(&path, serde_json::to_string_pretty(&default_profiles).unwrap());
                return Ok(default_profiles);
            }

            // Merge-миграция (появилась вместе с профилями 1.10.4): у существующей
            // установки старый read_profiles() возвращал файл как есть, и новые
            // дефолтные профили НИКОГДА не появлялись. Теперь: каждый дефолт,
            // имя которого отсутствует в пользовательском файле, дописывается
            // В КОНЕЦ; существующие профили (включая автопрофиль диагностики)
            // не трогаются без явной метки.
            //
            // Метка `preset` (21.12.26): продуктовые пресеты (2.0.0) несут
            // версию preset; если в пользовательском файле у одноимённой
            // записи метка другая — запись заменяется дефолтной (иначе
            // исправленные args испорченной конвертации никогда не доедут:
            // совпадение по имени прежний merge пропускал). Пользовательские
            // профили без `preset` не перезаписываются никогда.
            let mut merged = parsed;
            let mut changed = false;
            for d in &default_profiles {
                let Some(name) = d["name"].as_str() else { continue };
                let preset = d.get("preset").and_then(|v| v.as_str());
                match merged
                    .iter_mut()
                    .find(|p| p["name"].as_str() == Some(name))
                {
                    None => {
                        merged.push(d.clone());
                        changed = true;
                    }
                    Some(existing) => {
                        if let Some(preset) = preset {
                            if existing.get("preset").and_then(|v| v.as_str()) != Some(preset) {
                                *existing = d.clone();
                                changed = true;
                            }
                        }
                    }
                }
            }
            if changed {
                let _ = fs::write(&path, serde_json::to_string_pretty(&merged).unwrap());
            }
            return Ok(merged);
        }
    }

    // Если файла нет или он поврежден (пустой/невалидный), восстанавливаем из дефолтных
    let _ = fs::write(&path, serde_json::to_string_pretty(&default_profiles).unwrap());

    Ok(default_profiles)
}

/// Добавляет (или заменяет, если имя совпадает) профиль в profiles.json.
/// Используется диагностикой для сохранения авто-сгенерированного профиля.
pub fn append_profile(profile: serde_json::Value) -> Result<(), String> {
    let mut profiles = read_profiles().map_err(|e| e.to_string())?;

    let name = profile["name"].as_str().unwrap_or("");
    if let Some(idx) = profiles.iter().position(|p| p["name"] == name) {
        profiles[idx] = profile;
    } else {
        profiles.push(profile);
    }

    let path = get_app_dir().join("profiles.json");
    fs::write(&path, serde_json::to_string_pretty(&profiles).unwrap())
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn open_file_in_editor(file_type: &str) -> Result<(), std::io::Error> {
    let app_dir = get_app_dir();
    let path = match file_type {
        "list_general" => app_dir.join("lists").join("list-general.txt"),
        "list_exclude" => app_dir.join("lists").join("list-exclude.txt"),
        "profiles" => app_dir.join("profiles.json"),
        "doh_services" => defaults_dir().join("doh-services.txt"),
        "hosts" => crate::hosts::hosts_path(),
        _ => return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "Unknown file type")),
    };

    Command::new("cmd")
        .args(["/C", "start", "", "notepad", path.to_str().unwrap()])
        .creation_flags(0x08000000)
        .spawn()?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// M3 v2 (13.11.26): UDP:443-секция профилей матчится по list-general —
    /// без googlevideo.com подменный QUIC Initial для медиа не отправлялся
    /// вовсе, и Chrome застревал на мёртвом TCP к googlevideo-IP.
    #[test]
    fn default_general_list_has_googlevideo() {
        let list = include_str!("../defaults/list-general.txt");
        assert!(
            list.lines().any(|l| l.trim() == "googlevideo.com"),
            "googlevideo.com обязан быть в дефолтном general-списке"
        );
    }

    #[test]
    fn accepts_full_url_and_bare_host() {
        // Полный URL и bare host одного сервера нормализуются к одному хосту
        // и схлопываются дедупом в единственную запись.
        let (hosts, warnings) =
            parse_doh_services("https://dns.dagami.ru/dns-query\nDns.Dagami.Ru\n");
        assert_eq!(hosts, vec!["dns.dagami.ru".to_string()]);
        assert!(warnings.is_empty());
    }

    #[test]
    fn comments_and_blank_lines_are_skipped() {
        let text = "\n# comment\n   \n  # с пробелом\nhttps://xbox-dns.ru/dns-query\n";
        let (hosts, warnings) = parse_doh_services(text);
        assert_eq!(hosts, vec!["xbox-dns.ru".to_string()]);
        assert!(warnings.is_empty());
    }

    #[test]
    fn http_scheme_is_rejected_with_warning() {
        let (hosts, warnings) = parse_doh_services("http://dns.example.com/dns-query\n");
        assert!(hosts.is_empty());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("https"));
    }

    #[test]
    fn garbage_line_produces_warning() {
        let (hosts, warnings) = parse_doh_services("https://not a host here\n");
        assert!(hosts.is_empty());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("строка 1"));
    }

    #[test]
    fn path_and_trailing_dot_are_trimmed() {
        let (hosts, warnings) = parse_doh_services("https://geohide.ru/dns-query\nEu.Geohide.Ru.\n");
        assert_eq!(hosts, vec!["geohide.ru".to_string(), "eu.geohide.ru".to_string()]);
        assert!(warnings.is_empty());
    }

    #[test]
    fn duplicates_kept_once_in_order() {
        let text = "a.example.ru\nb.example.ru\na.example.ru\n";
        let (hosts, warnings) = parse_doh_services(text);
        assert_eq!(hosts, vec!["a.example.ru".to_string(), "b.example.ru".to_string()]);
        assert!(warnings.is_empty());
    }

    #[test]
    fn empty_text_yields_nothing() {
        let (hosts, warnings) = parse_doh_services("");
        assert!(hosts.is_empty());
        assert!(warnings.is_empty());
    }

    #[test]
    fn default_embedded_file_parses_clean() {
        // Встроенный дефолт всегда обязан парситься без единого warning —
        // защита от опечаток при будущих правках defaults/doh-services.txt.
        let (hosts, warnings) = parse_doh_services(include_str!("../defaults/doh-services.txt"));
        assert!(warnings.is_empty(), "warnings: {:?}", warnings);
        assert_eq!(
            hosts,
            vec![
                "xbox-dns.ru",
                "geohide.ru",
                "eu.geohide.ru",
                "dns.comss.one",
                "dns.bezmezhau.com",
                "dns.dns-ai.ru",
                "dns.dagami.ru",
                "dns.magicdns.ru",
                "unfiltered.adguard-dns.com",
                "cloudflare-dns.com",
                "dns.google",
                "doh.sandbox.opendns.com",
                "doh.dns.sb",
                "dns10.quad9.net",
                "wikimedia-dns.org",
                "doh.libredns.gr",
                "unfiltered.joindns4.eu",
                "dns.digitale-gesellschaft.ch",
                "dns.decloudus.com",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn ensure_writes_defaults_and_migrates_old_layout() {
        // Полный smoke-контракт ensure_directories_and_files на временной папке:
        // 1) lists/defaults/ получает все 4 дефолта (жёсткая перезапись);
        // 2) старые места дефолтов удаляются;
        // 3) юзерские списки в корне lists/ не трогаются.
        let _guard = ENV_LOCK.lock().expect("ENV_LOCK");
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("время системное")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("dpi_gui_ensure_{}", unique));
        // Стартовая раскладка «до папки defaults/»:
        std::fs::create_dir_all(dir.join("lists").join("default-bypass"))
            .expect("создание старой раскладки");
        std::fs::write(dir.join("lists").join("default-exclude.txt"), "old.content\n")
            .expect("запись старого дефолта");
        std::fs::write(dir.join("lists").join("doh-services.txt"), "https://old.example/dns-query\n")
            .expect("запись старого doh");
        std::fs::write(dir.join("lists").join("default-bypass").join("list-google.txt"), "old\n")
            .expect("запись старого bypass");
        std::fs::write(dir.join("lists").join("list-general.txt"), "example.com\n")
            .expect("запись юзерского списка");

        std::env::set_var("DPI_GUI_APP_DIR", &dir);
        let ensured = ensure_directories_and_files();
        std::env::remove_var("DPI_GUI_APP_DIR");
        ensured.expect("ensure завершается без ошибок");

        let defaults = dir.join("lists").join("defaults");
        for (name, src) in [
            ("list-general.txt", include_str!("../defaults/list-general.txt")),
            ("list-google.txt", include_str!("../defaults/list-google.txt")),
            ("default-exclude.txt", include_str!("../defaults/default-exclude.txt")),
            ("doh-services.txt", include_str!("../defaults/doh-services.txt")),
        ] {
            let text = std::fs::read_to_string(defaults.join(name))
                .unwrap_or_else(|e| panic!("{} не создан: {}", name, e));
            assert_eq!(text, src, "{} обязан равняться встроенному дефолту", name);
        }

        assert!(!dir.join("lists").join("default-exclude.txt").exists(), "старый exclude удалён");
        assert!(!dir.join("lists").join("default-bypass").exists(), "старая папка bypass удалена");
        assert!(!dir.join("lists").join("doh-services.txt").exists(), "старый doh удалён");

        let user_list = std::fs::read_to_string(dir.join("lists").join("list-general.txt"))
            .expect("юзерский список на месте");
        assert_eq!(user_list, "example.com\n", "юзерские списки ensure не перезаписывает");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Оба env-теста (ensure… и merge-миграция) крутят общий DPI_GUI_APP_DIR —
    /// без сериализации они гонялись бы за переменной окружения.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn cookie_source_roundtrip_replaces_and_clears() {
        // Контракт источника автозабора (PRP 09.11.26): запись замещает
        // прошлое значение, (None, None) очищает; ключи живут в config.json
        // sandbox-папки (DPI_GUI_APP_DIR), а не в реальном AppData юзера.
        let _guard = ENV_LOCK.lock().expect("ENV_LOCK");
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("время системное")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("dpi_gui_cookie_src_{}", unique));
        std::fs::create_dir_all(&dir).expect("sandbox-папка");
        std::env::set_var("DPI_GUI_APP_DIR", &dir);

        let r = (|| -> Result<(), String> {
            update_cookie_source(Some("chrome".into()), None)?;
            assert_eq!(cookie_source(), (Some("chrome".to_string()), None));
            update_cookie_source(None, Some("C:\\браузеры\\Thorium\\User Data".into()))?;
            assert_eq!(
                cookie_source(),
                (None, Some("C:\\браузеры\\Thorium\\User Data".to_string()))
            );
            update_cookie_source(Some("edge".into()), Some("C:\\x".into()))?;
            assert_eq!(cookie_source(), (Some("edge".to_string()), Some("C:\\x".to_string())));
            update_cookie_source(None, None)?;
            assert_eq!(cookie_source(), (None, None));
            Ok(())
        })();

        std::env::remove_var("DPI_GUI_APP_DIR");
        let _ = std::fs::remove_dir_all(&dir);
        r.expect("round-trip источника автозабора");
    }

    #[test]
    fn profiles_default_json_valid_unique_and_bins_exist() {
        // Корпус дефолтных профилей (1.9.1/1.10.4 + 2.0.0 на winws2): JSON валиден,
        // имена уникальны, мусор конвертации отсутствует, все .bin/lua существуют,
        // движок профиля валиден, а zapret2-аргументы не несут диалекта winws1.
        let profiles: Vec<serde_json::Value> = serde_json::from_str(include_str!("../profiles_default.json"))
            .expect("profiles_default.json обязан быть валидным JSON-массивом");
        assert!(!profiles.is_empty(), "дефолтный набор профилей не пуст");

        let names: Vec<&str> = profiles.iter().filter_map(|p| p["name"].as_str()).collect();
        assert_eq!(names.len(), profiles.len(), "у каждого профиля есть имя");
        let uniq: std::collections::HashSet<&&str> = names.iter().collect();
        assert_eq!(uniq.len(), names.len(), "имена профилей уникальны: {:?}", names);

        let bin_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("bin");
        let z2_dir = bin_dir.join("zapret2");
        let z2_lua_dir = z2_dir.join("lua");
        let z2_bin_dir = z2_dir.join("bin");

        // Бандл zapret2 обязан быть полным: blobs.lua грузит .bin целиком пачкой
        // и падает, если хоть один файл отсутствует (winws_engine::ensure_runtime
        // копирует всё, поэтому проверяем источник).
        let mut blob_names: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut blob_files: Vec<String> = Vec::new();
        let blobs_lua = std::fs::read_to_string(z2_lua_dir.join("blobs.lua"))
            .expect("bin/zapret2/lua/blobs.lua на месте");
        for line in blobs_lua.lines() {
            let Some((key, val)) = line.split_once('=') else { continue };
            let Some(q1) = val.find('"') else { continue };
            let Some(q2) = val[q1 + 1..].find('"') else { continue };
            let file = &val[q1 + 1..q1 + 1 + q2];
            if !file.ends_with(".bin") {
                continue;
            }
            let key = key.trim();
            assert!(!key.is_empty(), "ключ блоба пуст: {}", line);
            blob_names.insert(key.to_string());
            blob_files.push(file.to_string());
            blob_names.insert(file.trim_end_matches(".bin").to_string());
        }
        assert_eq!(blob_files.len(), 27, "blobs.lua объявляет 27 блобов (найдено {})", blob_files.len());
        for file in &blob_files {
            let path = z2_bin_dir.join(file);
            let meta = std::fs::metadata(&path)
                .unwrap_or_else(|e| panic!("bin/zapret2/bin/{} отсутствует: {}", file, e));
            assert!(meta.len() > 0, "bin/zapret2/bin/{} пустой", file);
        }
        // fake_default_tls — встроенный блоб самого winws2.
        blob_names.insert("fake_default_tls".to_string());

        for p in &profiles {
            let name = p["name"].as_str().unwrap_or("?");
            let args = p["args"].as_str().unwrap_or_else(|| panic!("{}: args — строка", name));
            assert!(!args.is_empty(), "{}: args не пусты", name);
            for bad in ["%", "^", "user.txt"] {
                assert!(!args.contains(bad), "{}: остался мусор конвертации «{}»", name, bad);
            }
            let engine = crate::winws_engine::WinwsEngine::from_profile(p)
                .unwrap_or_else(|e| panic!("{}: некорректное поле engine: {}", name, e));
            for (idx, _) in args.match_indices(".bin") {
                // Имя файла — от предыдущей кавычки/пробела/равно до конца «.bin».
                let end = idx + ".bin".len();
                let start = args[..end]
                    .rsplit(|c: char| c == '"' || c == ' ' || c == '=')
                    .next()
                    .unwrap_or("");
                let rel = start.trim_start_matches('/');
                let rel = rel.strip_prefix("{BIN_DIR}/").unwrap_or(rel);
                let path = bin_dir.join(rel);
                assert!(path.exists(), "{}: файл {} отсутствует в bin/", name, start);
            }

            if engine != crate::winws_engine::WinwsEngine::Zapret2 {
                continue;
            }

            // --- Контракт zapret2-профиля (winws2 не понимает диалект winws1) ---
            // `--template=`, `--import=`, `--ipset*` — НЕ winws1-эксклюзив: это
            // штатные флаги winws2 (Flowseal 2.0.0 строит на них фильтры i/h),
            // поэтому они разрешены (правка 21.12.26 после живой сверки).
            for bad in ["--dpi-desync", "--wf-tcp=", "--wf-udp=", "--wf-raw="] {
                assert!(
                    !args.contains(bad),
                    "{}: zapret2-профиль не должен нести winws1-флаг «{}»",
                    name, bad
                );
            }
            let tokens = shlex::split(args).unwrap_or_else(|| panic!("{}: аргументы парсятся", name));

            // lua-файлы из --lua-init=@"{LUA_DIR}/x.lua" обязаны существовать в бандле;
            // inline --lua-init="NAME=код" объявляет блоб/переменную прямо в профиле.
            let mut inline_defs: std::collections::HashSet<String> = std::collections::HashSet::new();
            for tok in &tokens {
                if let Some(rest) = tok.strip_prefix("--lua-init=@") {
                    let file = rest.rsplit('/').next().unwrap_or(rest);
                    assert!(
                        z2_lua_dir.join(file).exists(),
                        "{}: lua-файл {} отсутствует в bin/zapret2/lua/",
                        name, file
                    );
                } else if let Some(rest) = tok.strip_prefix("--lua-init=") {
                    if let Some((var, _)) = rest.split_once('=') {
                        inline_defs.insert(var.trim().to_string());
                    }
                } else if let Some(rest) = tok.strip_prefix("--blob=") {
                    if let Some((var, _)) = rest.split_once(':') {
                        inline_defs.insert(var.trim().to_string());
                    }
                }
            }

            // Ссылки blob=/seqovl_pattern= обязаны резолвиться: blobs.lua ∪ inline ∪ builtin.
            for tok in &tokens {
                for field in ["blob=", "seqovl_pattern="] {
                    let mut from = 0;
                    while let Some(pos) = tok[from..].find(field) {
                        let start = from + pos + field.len();
                        let raw: String = tok[start..]
                            .chars()
                            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                            .collect();
                        if !raw.is_empty() && !raw.starts_with("0x") {
                            assert!(
                                blob_names.contains(&raw) || inline_defs.contains(&raw),
                                "{}: ссылка на неизвестный блоб «{}»",
                                name, raw
                            );
                        }
                        from = start;
                    }
                }
            }
            assert!(
                args.contains("--wf-tcp-out=") || args.contains("--wf-udp-out="),
                "{}: zapret2-профиль обязан задавать sniff-область --wf-*-out",
                name
            );
        }
    }

    #[test]
    fn read_profiles_merges_new_defaults_by_name() {
        // Merge-миграция read_profiles (появилась с профилями 1.10.4):
        // существующий profiles.json не трогается, недостающие дефолты
        // дописываются в конец, повторный вызов ничего не добавляет.
        let _guard = ENV_LOCK.lock().expect("ENV_LOCK");

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("время системное")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("dpi_gui_profiles_merge_{}", unique));
        std::fs::create_dir_all(&dir).expect("создание временной папки");

        let defaults: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../profiles_default.json")).expect("дефолтный JSON");
        let default_names: Vec<&str> = defaults.iter().filter_map(|p| p["name"].as_str()).collect();

        // Имитация старой установки: первый дефолт «пережил» юзерские правки,
        // остальные дефолты отсутствуют + один сугубо юзерский профиль.
        let mut old_file = vec![defaults[0].clone()];
        old_file.push(serde_json::json!({
            "name": "Мой собственный профиль",
            "args": "--hostlist=\"C:/my/list.txt\" --dpi-desync=fake,split2"
        }));
        std::fs::write(
            dir.join("profiles.json"),
            serde_json::to_string_pretty(&old_file).expect("сериализация старого файла"),
        )
        .expect("запись profiles.json");

        std::env::set_var("DPI_GUI_APP_DIR", &dir);
        let merged = read_profiles().expect("read_profiles без ошибок");
        std::env::remove_var("DPI_GUI_APP_DIR");

        // 1) Существующие профили не тронуты и идут первыми.
        assert_eq!(&merged[0], &defaults[0], "существующий дефолт не изменён");
        assert_eq!(merged[1]["name"], "Мой собственный профиль", "юзерский профиль на месте");
        assert_eq!(
            merged[1]["args"], "--hostlist=\"C:/my/list.txt\" --dpi-desync=fake,split2",
            "юзерские args не переписаны"
        );
        // 2) Все недостающие дефолты дописаны в конец в порядке дефолтного файла.
        assert_eq!(merged.len(), defaults.len() + 1, "добавлены все недостающие дефолты");
        for (i, d) in defaults.iter().skip(1).enumerate() {
            assert_eq!(&merged[2 + i], d, "дефолт «{}» дописан как есть", d["name"]);
        }
        // 3) Повторный вызов идемпотентен (дублей нет) и файл остаётся валидным.
        std::env::set_var("DPI_GUI_APP_DIR", &dir);
        let merged2 = read_profiles().expect("повторный read_profiles без ошибок");
        std::env::remove_var("DPI_GUI_APP_DIR");
        assert_eq!(merged2.len(), merged.len(), "повторный вызов не дублирует дефолты");
        assert_eq!(merged2, merged, "повторный вызов ничего не меняет");
        let reread: Vec<serde_json::Value> = serde_json::from_str(
            &std::fs::read_to_string(dir.join("profiles.json")).expect("чтение файла после миграции"),
        )
        .expect("profiles.json остаётся валидным JSON");
        assert_eq!(reread, merged, "файл совпадает с результатом merge");
        assert!(default_names.contains(&"1.10.4 - General (ALT12)"), "новый профиль в дефолтах");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_profiles_replaces_stale_preset_entries() {
        // Метка `preset` (21.12.26): одноимённая пользовательская запись с
        // ЧУЖИМ preset заменяется дефолтной (лечит испорченную конвертацию
        // 2.0.0), но профиль без `preset` (юзерский или старый 1.9.1)
        // не перезаписывается, даже если имя совпадает с дефолтом.
        let _guard = ENV_LOCK.lock().expect("ENV_LOCK");

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("время системное")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("dpi_gui_profiles_preset_{}", unique));
        std::fs::create_dir_all(&dir).expect("создание временной папки");

        let defaults: Vec<serde_json::Value> =
            serde_json::from_str(include_str!("../profiles_default.json")).expect("дефолтный JSON");
        let preset_default = defaults
            .iter()
            .find(|p| p.get("preset").is_some())
            .expect("в дефолтах есть preset-профиль 2.0.0");
        let plain_default = defaults
            .iter()
            .find(|p| p.get("preset").is_none())
            .expect("в дефолтах есть профиль без preset (1.9.1)");

        // Старая установка: испорченная 2.0.0-запись с прежней меткой r1 и
        // юзерская правка 1.9.1-профиля (без preset, args изменены руками).
        let mut old_file = vec![
            serde_json::json!({
                "name": preset_default["name"],
                "preset": "flowseal-2.0.0-r1",
                "args": "--lua-desync=broken-conversion"
            }),
            serde_json::json!({
                "name": plain_default["name"],
                "args": "--hostlist=\"C:/my/list.txt\" --dpi-desync=fake"
            }),
        ];
        std::fs::write(
            dir.join("profiles.json"),
            serde_json::to_string_pretty(&old_file).expect("сериализация старого файла"),
        )
        .expect("запись profiles.json");

        std::env::set_var("DPI_GUI_APP_DIR", &dir);
        let merged = read_profiles().expect("read_profiles без ошибок");
        std::env::remove_var("DPI_GUI_APP_DIR");

        let migrated = merged
            .iter()
            .find(|p| p["name"] == preset_default["name"])
            .expect("preset-профиль на месте");
        assert_eq!(
            migrated, preset_default,
            "устаревшая запись preset «{}» заменена дефолтной",
            preset_default["name"]
        );
        let untouched = merged
            .iter()
            .find(|p| p["name"] == plain_default["name"])
            .expect("профиль без preset на месте");
        assert_eq!(
            untouched["args"], "--hostlist=\"C:/my/list.txt\" --dpi-desync=fake",
            "профиль без `preset` не перезаписывается"
        );
        assert!(
            merged
                .iter()
                .find(|p| p["name"] == plain_default["name"])
                .and_then(|p| p.get("preset"))
                .is_none(),
            "миграция не дописывает preset юзерской записи"
        );

        // Повторный вызов идемпотентен.
        std::env::set_var("DPI_GUI_APP_DIR", &dir);
        let merged2 = read_profiles().expect("повторный read_profiles без ошибок");
        std::env::remove_var("DPI_GUI_APP_DIR");
        assert_eq!(merged2, merged, "повторный вызов ничего не меняет");

        let _ = std::fs::remove_dir_all(&dir);
    }
}