//! Unit-тесты переноса профиля (Тикет 4b, часть 1/2). Все тесты — на temp-каталогах.

use super::*;
use std::sync::atomic::{AtomicU32, Ordering};

static SEQ: AtomicU32 = AtomicU32::new(0);

fn temp_roots(tag: &str) -> BundleRoots {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let base = std::env::temp_dir().join(format!(
        "dpi_gui_pt_{}_{}_{}",
        std::process::id(),
        tag,
        n
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("data")).unwrap();
    fs::create_dir_all(base.join("app")).unwrap();
    BundleRoots {
        data_dir: base.join("data"),
        app_dir: base.join("app"),
    }
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

const SECRET_YAML: &str = "proxies:\n  - name: s1\n    server: secret.example\n";
const SECRET_URL: &str = "https://subscription.example/api/v1/client/subscribe?token=TOPSECRET";

/// Источник Windows: каналы с Windows-ключами, подписка с секретами, креды,
/// профиль канала и настройки с путями/DPI-профилем.
fn seed_windows_source(roots: &BundleRoots) {
    write(
        &roots.data_dir.join("channels.json"),
        &json!({
            "version": 2,
            "instances": {
                "ch1": {
                    "kind": "paid", "name": "Мой канал", "enabled": true,
                    "port": 7897, "intercept": true, "slot": 0,
                    "config": {
                        "paid_profile": "sub1",
                        "url": "https://subscription.example/should-not-leak",
                        "token": "LEAK-ME-NOT"
                    }
                },
                "ch2": {
                    "kind": "combo", "name": "Комбо", "enabled": false,
                    "port": 7900, "intercept": false, "slot": 1,
                    "config": { "members": ["ch1"] }
                }
            },
            "order": ["ch1", "ch2"],
            "pac_instance": "ch1"
        })
        .to_string(),
    );
    write(&roots.data_dir.join("paid_channels/sub1.yaml"), SECRET_YAML);
    write(
        &roots.data_dir.join("paid_channels/sub1.json"),
        &json!({"type": "subscription", "url": SECRET_URL, "updated_at": 1798339473}).to_string(),
    );
    write(
        &roots.data_dir.join("wg_creds.json"),
        &json!({"wg1": {"private_key": "SECRET-PRIVKEY", "address": "10.0.0.2"}}).to_string(),
    );
    write(&roots.data_dir.join("warp_profile.yaml"), "warp_account: SECRET\n");
    write(
        &roots.data_dir.join("server.json"),
        &json!({"token": "LOCAL-CONTROL-TOKEN"}).to_string(),
    );
    write(
        &roots.data_dir.join("app_routes.json"),
        &json!({"apps": [{"exe": "C:\\Program Files\\App\\app.exe"}]}).to_string(),
    );
    write(
        &roots.app_dir.join("config.json"),
        &json!({
            "game_filter": false,
            "domain_monitor_mode": "off",
            "cookie_dir": "C:\\Users\\user\\AppData\\Local\\Chromium",
            "cookie_browser": "chrome",
            "selected_profile": "p1",
            "dpiProfile": "p1",
            "hwid": "HW-SERIAL-XXXX",
            "signing_key": "SIGN-KEY-BLOB",
            "custom_launch": "C:\\Tools\\winws.exe"
        })
        .to_string(),
    );
}

#[test]
fn bundle_has_no_windows_keys_no_paths_no_stray_secrets() {
    let src = temp_roots("export");
    seed_windows_source(&src);
    let built = build_bundle(&src).unwrap();
    let text = serde_json::to_string(&built.bundle).unwrap();

    // Windows-специфика каналов вырезана
    for bad in [
        "\"port\"", "\"intercept\"", "\"slot\"", "\"pac_instance\"", "7897", "7900",
    ] {
        assert!(!text.contains(bad), "в бандле остался Windows-ключ {bad}");
    }
    // Пути, HWID и ключи подписи не уехали
    for bad in [
        "C:\\\\Users", "C:\\\\Tools", "cookie_dir", "cookie_browser", "dpiProfile",
        "selected_profile", "HW-SERIAL-XXXX", "SIGN-KEY-BLOB", "app_routes", "app.exe",
        "LOCAL-CONTROL-TOKEN", "should-not-leak", "LEAK-ME-NOT",
    ] {
        assert!(!text.contains(bad), "в бандле утекло запрещённое: {bad}");
    }
    // Секреты переносимых каналов — есть (это полезная нагрузка)
    assert!(text.contains("Мой канал"));
    assert!(text.contains("proxies:"));
    // Переносимые настройки остались
    assert_eq!(built.bundle["app_settings"]["game_filter"], json!(false));
    assert_eq!(built.bundle["app_settings"]["domain_monitor_mode"], json!("off"));
    // Отчёт по вырезанным настройкам — только имена
    let dropped = built.dropped_settings.join(",");
    assert!(dropped.contains("cookie_dir"));
    assert!(dropped.contains("hwid"));
    assert!(!dropped.contains("HW-SERIAL-XXXX"));
    // Схема/метка
    assert_eq!(built.bundle["schema"], json!(SCHEMA_V1));
    assert_eq!(built.bundle["app"], json!(APP_TAG));
}

#[test]
fn roundtrip_export_then_import_into_empty_target() {
    let src = temp_roots("rt_src");
    seed_windows_source(&src);
    let built = build_bundle(&src).unwrap();
    let bytes = bundle_bytes(&built.bundle).unwrap();
    let parsed = parse_bundle(&bytes).unwrap();

    let dst = temp_roots("rt_dst");
    let report = merge_bundle(&dst, &parsed).unwrap();

    assert!(report.skipped_conflict.is_empty(), "{:?}", report.skipped_conflict);
    assert!(report.skipped_invalid.is_empty(), "{:?}", report.skipped_invalid);

    let ch: Value =
        serde_json::from_str(&fs::read_to_string(dst.data_dir.join("channels.json")).unwrap())
            .unwrap();
    assert_eq!(ch["instances"]["ch1"]["name"], json!("Мой канал"));
    assert_eq!(ch["instances"]["ch2"]["config"]["members"], json!(["ch1"]));
    assert!(ch["instances"]["ch1"].get("port").is_none());
    assert!(ch["instances"]["ch1"].get("url").is_none());
    assert_eq!(ch["order"], json!(["ch1", "ch2"]));

    assert_eq!(
        fs::read_to_string(dst.data_dir.join("paid_channels/sub1.yaml")).unwrap(),
        SECRET_YAML
    );
    let meta: Value =
        serde_json::from_str(&fs::read_to_string(dst.data_dir.join("paid_channels/sub1.json")).unwrap())
            .unwrap();
    assert_eq!(meta["url"], json!(SECRET_URL));
    assert!(dst.data_dir.join("wg_creds.json").exists());
    assert!(dst.data_dir.join("warp_profile.yaml").exists());
    // Windows-специфика соседа не приехала
    assert!(!dst.data_dir.join("server.json").exists());
    assert!(!dst.data_dir.join("app_routes.json").exists());

    let cfg: Value =
        serde_json::from_str(&fs::read_to_string(dst.app_dir.join("config.json")).unwrap()).unwrap();
    assert_eq!(cfg["game_filter"], json!(false));
    assert!(cfg.get("cookie_dir").is_none());
    assert!(cfg.get("hwid").is_none());
    assert!(cfg.get("signing_key").is_none());

    // Повторный импорт того же бандла — всё «совпало», ничего не добавляется
    let second = merge_bundle(&dst, &parsed).unwrap();
    assert!(second.added.is_empty(), "{:?}", second.added);
    assert!(!second.skipped_same.is_empty());
    assert!(second.skipped_conflict.is_empty());
}

#[test]
fn conflict_by_name_is_skipped_and_reported() {
    let src = temp_roots("conf_src");
    seed_windows_source(&src);
    let built = build_bundle(&src).unwrap();

    let dst = temp_roots("conf_dst");
    // У приёмника уже есть канал ch1 с другим содержимым и своя подписка sub1
    write(
        &dst.data_dir.join("channels.json"),
        &json!({
            "version": 2,
            "instances": { "ch1": { "kind": "paid", "name": "Другой канал", "enabled": false, "port": 7999, "config": {} } },
            "order": ["ch1"],
            "pac_instance": "ch1"
        })
        .to_string(),
    );
    write(&dst.data_dir.join("paid_channels/sub1.yaml"), "own-local-yaml: true\n");

    let report = merge_bundle(&dst, &built.bundle).unwrap();

    assert!(
        report.skipped_conflict.iter().any(|s| s.contains("ch1")),
        "конфликт канала не попал в отчёт: {:?}",
        report.skipped_conflict
    );
    assert!(report.skipped_conflict.iter().any(|s| s.contains("sub1")));
    // Пользовательские данные не перезаписаны
    let ch: Value =
        serde_json::from_str(&fs::read_to_string(dst.data_dir.join("channels.json")).unwrap())
            .unwrap();
    assert_eq!(ch["instances"]["ch1"]["name"], json!("Другой канал"));
    assert_eq!(ch["instances"]["ch1"]["port"], json!(7999));
    assert_eq!(
        fs::read_to_string(dst.data_dir.join("paid_channels/sub1.yaml")).unwrap(),
        "own-local-yaml: true\n"
    );
    // А новый канал ch2 при этом добавился
    assert_eq!(ch["instances"]["ch2"]["name"], json!("Комбо"));
    assert!(report.added.iter().any(|s| s.contains("ch2")));
}

#[test]
fn bak_is_created_before_overwrite() {
    let src = temp_roots("bak_src");
    seed_windows_source(&src);
    let built = build_bundle(&src).unwrap();

    let dst = temp_roots("bak_dst");
    let old_channels = json!({
        "version": 2,
        "instances": { "keep": { "kind": "paid", "name": "Старый", "enabled": true, "config": {} } },
        "order": ["keep"],
        "pac_instance": "keep"
    })
    .to_string();
    let old_cfg = json!({"game_filter": true, "cookie_dir": "C:\\Users\\x"}).to_string();
    write(&dst.data_dir.join("channels.json"), &old_channels);
    write(&dst.app_dir.join("config.json"), &old_cfg);

    let report = merge_bundle(&dst, &built.bundle).unwrap();
    assert!(report.added.iter().any(|s| s.contains("ch1")));

    // .bak содержит прежнюю версию, а не новую
    assert_eq!(
        fs::read_to_string(dst.data_dir.join("channels.json.bak")).unwrap(),
        old_channels
    );
    let cfg_bak = fs::read_to_string(dst.app_dir.join("config.json.bak")).unwrap();
    assert_eq!(cfg_bak, old_cfg);
    // Существующий канал «keep» сохранён вместе с Windows-ключами (port/pac не тронуты)
    let ch: Value =
        serde_json::from_str(&fs::read_to_string(dst.data_dir.join("channels.json")).unwrap())
            .unwrap();
    assert_eq!(ch["instances"]["keep"]["name"], json!("Старый"));
    assert_eq!(ch["pac_instance"], json!("keep"));
    assert_eq!(ch["instances"]["keep"]["port"], Value::Null);
    // Бэкап настроек — только у файла, который менялся; секретов в нём нет
    assert!(!cfg_bak.contains("HW-SERIAL"));
}

#[test]
fn secret_values_never_appear_in_report_or_errors() {
    let src = temp_roots("sec_src");
    seed_windows_source(&src);
    let built = build_bundle(&src).unwrap();
    let dst = temp_roots("sec_dst");
    let report = merge_bundle(&dst, &built.bundle).unwrap();
    let report_text = serde_json::to_string(&report).unwrap();

    for secret in ["TOPSECRET", "secret.example", "SECRET-PRIVKEY", "warp_account"] {
        assert!(
            !report_text.contains(secret),
            "секрет {secret} утёк в отчёт мержа"
        );
    }
    // Ошибки на битом/чужом бандле тоже без содержимого
    let err = parse_bundle(b"{\"schema\":1,\"app\":\"other\",\"secret\":\"TOPSECRET\"}").unwrap_err();
    assert!(!err.contains("TOPSECRET"), "секрет утёк в текст ошибки: {err}");
    let err2 = parse_bundle(b"not-json TOPSECRET").unwrap_err();
    assert!(!err2.contains("TOPSECRET"), "секрет утёк в текст ошибки: {err2}");
    // И в имени файла ошибок нет содержимого
    let err3 = merge_bundle(&dst, &json!({"schema": 1, "app": APP_TAG, "channels": {"instances": {"../evil": {"name": "x.."}}}})).unwrap();
    assert!(err3.skipped_invalid.iter().any(|s| s.contains("../evil")));
}

#[test]
fn limit_64kb_is_enforced() {
    let src = temp_roots("limit_src");
    seed_windows_source(&src);
    // Раздуваем подписку выше 64 КБ
    let big = "x".repeat(MAX_BUNDLE_BYTES + 512);
    write(&src.data_dir.join("paid_channels/sub1.yaml"), &big);

    let built = build_bundle(&src).unwrap();
    let err = bundle_bytes(&built.bundle).unwrap_err();
    assert!(err.contains("64 КБ"), "{err}");

    // Импорт слишком большого (но валидного) JSON тоже отвергается
    let mut big_bundle = built.bundle.clone();
    big_bundle["app_settings"] = json!({"pad": "y".repeat(MAX_BUNDLE_BYTES)});
    let bytes = serde_json::to_vec(&big_bundle).unwrap();
    let err2 = parse_bundle(&bytes).unwrap_err();
    assert!(err2.contains("64 КБ"), "{err2}");

    // Файл слишком большого размера не расшифровывается вообще
    let err3 = open_bundle(&vec![0u8; MAX_BUNDLE_BYTES + 8192], None).unwrap_err();
    assert!(err3.contains("64 КБ"), "{err3}");
}

#[test]
fn file_exchange_roundtrip_with_and_without_password() {
    let src = temp_roots("file_src");
    seed_windows_source(&src);
    let built = build_bundle(&src).unwrap();

    // С паролем
    let sealed = seal_bundle(&built.bundle, Some("пароль-владельца")).unwrap();
    assert!(!sealed.is_empty());
    let plain = open_bundle(&sealed, Some("пароль-владельца")).unwrap();
    assert_eq!(plain["schema"], json!(SCHEMA_V1));
    assert_eq!(
        plain["channels"]["instances"]["ch1"]["name"],
        json!("Мой канал")
    );
    // Неверный пароль — честная ошибка
    assert!(open_bundle(&sealed, Some("неверный")).is_err());
    // Без пароля (встроенная фраза) файл тоже читается
    let sealed_default = seal_bundle(&built.bundle, None).unwrap();
    assert!(open_bundle(&sealed_default, None).is_ok());
    assert!(open_bundle(&sealed_default, Some("  ")).is_ok());
}

#[test]
fn unsafe_names_are_rejected() {
    let dst = temp_roots("unsafe");
    let bundle = json!({
        "schema": SCHEMA_V1,
        "app": APP_TAG,
        "channels": {"instances": {"../escape": {"kind": "paid", "name": "x"}}},
        "paid_channels": [{"id": "../../evil", "yaml": "a: b"}],
        "profiles": {"files": {"evil.bat": "x", "warp_profile.yaml": "ok: true"}},
        "app_settings": {"game_filter": false}
    });
    let report = merge_bundle(&dst, &bundle).unwrap();
    assert!(report.skipped_invalid.iter().any(|s| s.contains("../escape")));
    assert!(report.skipped_invalid.iter().any(|s| s.contains("../../evil")));
    assert!(report.skipped_invalid.iter().any(|s| s.contains("evil.bat")));
    assert!(!dst.data_dir.join("evil.bat").exists());
    assert!(!dst.data_dir.parent().unwrap().join("evil.yaml").exists());
    // Валидный профиль при этом записался
    assert_eq!(
        fs::read_to_string(dst.data_dir.join("warp_profile.yaml")).unwrap(),
        "ok: true"
    );
}
