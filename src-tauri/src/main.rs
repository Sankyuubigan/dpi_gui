#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod branding;
mod autostart;
mod config;
mod atomic_file;
// Каталог пресетов иконки приложения (SSOT — app-icons/presets.json).
mod app_icon_presets;
// ACL-страховка: main.rs ↔ build.rs ↔ capabilities сверяются тестом
// (расхождение = молчаливый отказ команды в рантайме, инцидент 22.12.26).
mod acl_check;
mod app_routing;
mod channels;
mod stability;
mod mihomo_api;
mod metrics_contract;
mod app_packet;
mod packet_filter;
mod combo_policy;
mod combo_socks;
#[cfg(test)]
mod combo_socks_tests;
mod app_socks;
mod app_capture;
mod app_capture_loop;
mod app_tcp_relay;
mod app_udp_relay;
mod dpi_direct;
mod dpi_socks;
mod dpi_socks_resolver;
mod dpi_socks_framing;
#[cfg(test)]
mod dpi_socks_tests;
mod dpi_channel;
mod dpi_probe;
// ССОТ движков обхода (zapret1/winws.exe, zapret2/winws2.exe): имена exe,
// изоляция бандла/runtime, строгий парсинг поля "engine" профиля.
mod winws_engine;
mod process;
mod analyzer;
mod analyzer_probe;
mod analyzer_report;
mod analyzer_ip_report;
mod bypass_toggle;
mod ip_candidates;
 mod ip_probe;

 mod ip_range_scan;
mod ip_target;
mod site_probe;
mod big_ch;
mod site_solution;
mod site_verdict;
mod testing;
mod bypass_lists;
mod cancel;
mod diagnostics;
mod diagnostics_probe;
mod diagnostics_techniques;
mod diagnostics_report;
mod hosts;
mod events;
mod win_divert;
mod domain_monitor;
mod reanim;
mod channel_test;
mod fake_payloads;
mod tls_sni;
mod tls_meta;
mod quic_sniff;
mod list_index;
mod dns_pick;
mod browser_cookies;
mod cert_info;
mod process_owner;
// Владелец relay-порта при bind 10048 (23.12.26): отличает живой процесс от
// унаследованного хэндла мёртвого PID пережившего GUI mihomo/winws2.
mod port_owner;
mod analysis_queue;
mod mass_analysis;
mod probe_budget;
mod proxy_core;
mod proc_own;
// Изолированный спавн долгоживущих процессов (CreateProcessW + явный
// список наследуемых stdio-хэндлов) — без утечки relay-сокетов в mihomo/winws.
mod win_spawn;
// Выбор страны выхода платного канала (08.12.26): группы-страны и задержки
// из живого REST mihomo, yaml — только имя MATCH-группы.
mod generation;
mod node_stability;
mod paid_countries;
// Транспорт голоса Discord (Этап 3, 02-ответ спеца): STUN / IP Discovery /
// TCP gateway — строгие пробы с изоляцией от фейков winws.
mod voice_probe;
// Импорт HAPP/URI-подписок в платный канал (20.12.26): чистый парсер/генератор.
mod subscription;
// HAPP-диплинки happ://crypt* (расшифровка URL) и тело AES-128-GCM (21.12.26).
mod happ_crypt;
#[cfg(test)]
mod subscription_tests;
mod reserve;
mod channel_endpoints;
mod pac_policy;
mod pac_server;
// WARP-канал (Этап B, PRP 19.11.26): учётка/парсеры — warp.rs, оркестрация
// регистрации/гарда — warp_ops.rs (файл ≤ 500 строк).
mod warp;
mod warp_ops;
// Бесплатные каналы (PRP 20.11.26 «Три бесплатных канала»): AWG-учётка/
// регистрация (warpscout) — awg.rs, генераторы конфигов AWG/pawg — awg_config.rs,
// Psiphon-канал (sidecar aether.exe) — psiphon.rs.
mod awg;
mod awg_config;
mod psiphon;
// Job Object Windows (22.11.26): дерево процессов sidecar'ов гасится атомарно.
mod win_job;
// Типизированные отказы бэкенда `{code,message}` (спец 22.12.26, Этап 1):
// фронт не парсит формулировки, а ветвится по машиночитаемому коду.
mod app_error;
// Единый реестр долгих заданий (спец 22.12.26, Этап 3): циклы тестов живут
// в Rust, UI — проекция через job_event; ремаунт вкладки их не теряет.
mod job_registry;
mod profile_transfer;

use tauri::AppHandle;

#[tauri::command]
fn init_app(app: AppHandle) -> Result<(), String> {
    // 09-ответ Блок 1.3 — порядок инициализации (каналы переживают GUI):
    //   ensure → ensure_proxy_files → adopt mihomo → adopt winws →
    //   cleanup_stale_windivert (только без winws) → PAC →
    //   dpi restore → start_persisted перехватов → migrate → auto_grab.
    // Чужого/остаточного WinDivert не трогаем, пока жив усыновлённый winws;
    // иначе индикатор врал бы «ПРОЦЕСС АКТИВЕН» на мёртвом обходе.
    config::ensure_directories_and_files().map_err(|e| e.to_string())?;
    // Тикет 6 (split-brain): однократная идемпотентная миграция личных данных
    // из `%LOCALAPPDATA%\DPI_GUI\proxy` в папку демона `%LOCALAPPDATA%\proxy-channels`
    // (тот же marker-контракт, что у `proxy-channels-core::state::migrate_from_legacy`:
    // кто первым перенёс — тот и владелец; повторный запуск — no-op).
    // Оригиналы не удаляются, существующие файлы демона не перезаписываются.
    match channel_endpoints::migrate_legacy_data() {
        Ok(report) => {
            if report.migrated {
                println!(
                    "[migrate] DPI_GUI/proxy -> proxy-channels: files={:?} dirs={:?} backup={:?}",
                    report.copied_files, report.copied_dirs, report.backup_dir
                );
            } else {
                println!(
                    "[migrate] пропущено: {}",
                    report.skipped_reason.as_deref().unwrap_or("неизвестно")
                );
            }
        }
        Err(e) => println!("[migrate] ошибка миграции (не критична): {e}"),
    }
    app_capture::refresh_ipv6_policy_from_config();
    // Мульти-ячейки (21.12.26): v1→v2 на диске с бэкапом (wg_creds.v1.bak.json
    // и channels.v1.bak.json). Порядок важен: сначала реестр WG-кредов (его
    // creds_ids читает миграция channels), потом channels; оба ДО
    // ensure_proxy_files (тот засеивает/мигрирует поверх v2).
    reserve::ensure_creds_v2_on_disk();
    channels::ensure_v2_on_disk();
    // История стабильности каналов (Этап 4): кэш в памяти, диск читается один
    // раз при старте; карточки каналов берут снимок из кэша.
    stability::init();
    // Сироты aether/psiphon прошлых сессий (сборки до Job Object kill-on-
    // close) держали файлы bin/pt/ и валили сборку релиза os error 32.
    // чистим при старте, как WinDivert (инцидент 22.11.26). aether НЕ
    // усыновляется осознанно (psiphon.rs): kill-on-close остаётся.
    psiphon::cleanup_stale_sidecar();
    // Осиротевший тест-стенд прошлой сессии (упавший GUI оставил winws2 с
    // фильтром тест-пула 38400..=38415) гасим ДО усыновления: adoption по
    // инварианту стенд в primary не берёт (спец 22.12.26), а живой хендл
    // WinDivert лочил бы тест-пул для всех будущих голосовых проб.
    process::cleanup_stale_test_stand(&app);

    // Усыновление (09): живые runtime-процессы прошлой GUI становятся
    // Adopted — связь на 7897/обход НЕ рвётся, UI сразу зелёный.
    // ВАЖНО (баг 22.12.26): усыновление — ДО ensure_proxy_files. Любой сбой
    // генерации конфигов при старте не должен оставлять живой runtime-winws
    // неусыновлённым: иначе DPI-enable видит «другой winws2.exe» и всё
    // заблокировано до ручного убийства процесса.
    proxy_core::adopt_live_instances(&app);
    process::adopt_live_winws(&app);

    // Файлы прокси-движка: шаблон запасного + пул нод (жёсткая перезапись из
    // встроенных defaults — контракт владельца) + тихая миграция личных данных
    // прошлых версий в списки вкладки «Канал» (PRP 18.11.26).
    proxy_core::ensure_proxy_files(&app).map_err(|e| e.to_string())?;
    // Остаточная служба без живого winws — мусор, блокирующий .sys.
    process::cleanup_stale_windivert(&app);

    // PAC-слушатель сохраняет подключение браузеров к выбранному живому
    // каналу без расширения; доменных групп в его скрипте больше нет.
    pac_server::start(app.clone());

    // DPI-восстановление (09): enabled(DPI) → поднять 7903/pool поверх
    // усыновлённого scoped winws без пересоздания процесса обхода.
    dpi_channel::restore_on_startup(&app);
    // Combo — in-process listener поверх участников; после рестарта GUI
    // поднимаем заново те, что были включены (иначе gateway теряет порт).
    proxy_core::restore_enabled_combos(&app);
    // Перехват программ усыновлённых живых каналов (except DPI — он поднят
    // внутри restore_on_startup при intercept).
    app_capture::start_persisted_except(channels::DPI);
    // Миграция правил перехвата старой схемы (08.12.26): цель `active` →
    // конкретный канал (тот, что был активен), `direct` → отброшено (в новой
    // модели «вне списков = напрямую»). Идемпотентно, один лог при изменениях.
    let legacy_channel = channels::legacy_default_channel();
    match app_routing::migrate_legacy(&legacy_channel) {
        Ok(0) => {}
        Ok(n) => log::info!(
            "[Программы] правила перехвата мигрированы на канал «{}» (изменено: {})",
            legacy_channel, n
        ),
        Err(e) => log::warn!("[Программы] миграция правил не удалась: {}", e),
    }
    // Автозабор кукисов (PRP 09.11.26): фоновой задачей — старт приложения
    // не ждёт чтения чужих кукис-баз; итог придёт событием cookies-updated.
    tauri::async_runtime::spawn(browser_cookies::auto_grab_on_startup(app.clone()));
    Ok(())
}

#[tauri::command]
fn get_config() -> Result<serde_json::Value, String> {
    config::read_config().map_err(|e| e.to_string())
}

#[tauri::command]
fn save_config(config: serde_json::Value) -> Result<(), String> {
    // Смена DPI-профиля меняет поведение канала — старая история стабильности
    // к нему не относится (правка 7 спеца). Сравниваем ДО записи.
    let before = config::read_config()
        .ok()
        .and_then(|c| c.get("dpiProfile").and_then(|v| v.as_str()).map(String::from))
        .unwrap_or_default();
    config::write_config(&config).map_err(|e| e.to_string())?;
    app_capture::set_ipv6_policy_all(app_capture::Ipv6Policy::from_config_value(
        config.get(app_capture::CFG_IPV6_POLICY),
    ));
    let after = config
        .get("dpiProfile")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if before != after {
        stability::reset_on_config_change(channels::DPI);
    }
    Ok(())
}

#[tauri::command]
fn autostart_get() -> Result<serde_json::Value, String> {
    autostart::status_json()
}

/// Включить/выключить автозапуск при входе в систему. SSOT — сама задача
/// планировщика: возвращаем фактическое состояние после операции, а не то,
/// что просил UI. Честная ошибка (без админа, отказ schtasks) — как есть.
#[tauri::command]
fn autostart_set(enabled: bool) -> Result<serde_json::Value, String> {
    let actual = autostart::set_enabled(enabled)?;
    autostart::status_json().map(|mut v| {
        if let Some(obj) = v.as_object_mut() {
            obj.insert("enabled".into(), serde_json::Value::Bool(actual));
        }
        v
    })
}

/// Pre-flight профиля DPI-канала по ответу спеца 05 (этап 4.2):
/// `candidate=false` — быстрый скан УЖЕ перезапущенного живого DPI-пула
/// (SyntheticLarge1800); `candidate=true` — проверка кандидата ДО перезапуска
/// через тест-стенд, только если `test_stand_parallel: true` (после smoke).
/// При `overall == "failed"` пишет WARN и возвращает готовое предупреждение
/// для UI; молчать о сломанном профиле запрещено.
#[tauri::command]
async fn dpi_profile_preflight(
    app: AppHandle,
    profile_name: String,
    previous_profile: Option<String>,
    candidate: Option<bool>,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let is_candidate = candidate.unwrap_or(false);
        let (report, warning) = if is_candidate {
            if !process::parallel_stand_confirmed() {
                return Ok(serde_json::json!({
                    "skipped": true,
                    "reason": "test_stand_parallel_disabled",
                    "note": "Проверка кандидата до перезапуска доступна только при test_stand_parallel: true",
                }));
            }
            let stand = match process::start_test_stand(&app, &profile_name, false) {
                Ok(pid) => pid,
                Err(e) => {
                    log::warn!("[Голос] preflight кандидата «{}» не запущен: {}", profile_name, e);
                    return Ok(serde_json::json!({
                        "skipped": true,
                        "reason": "test_stand_unavailable",
                        "error": e,
                    }));
                }
            };
            let report = voice_probe::quick_scan(voice_probe::ProbePath::TestStand);
            if let Err(e) = process::stop_test_stand() {
                log::warn!("[Голос] preflight кандидата stop_test_stand: {}", e);
            }
            let summary = voice_probe::summarize_quick_for_log(&profile_name, &report);
            let warning = preflight_warning(&profile_name, previous_profile.as_deref(), &report);
            if report.get("overall").and_then(|v| v.as_str()) == Some("failed") {
                log::warn!("[Голос] preflight кандидата НЕ ПРОШЁЛ: {}", summary);
            } else {
                log::info!("[Голос] preflight кандидата: {}", summary);
            }
            let mut report = report;
            report["stand_pid"] = serde_json::json!(stand);
            (report, warning)
        } else {
            let report = voice_probe::quick_scan(voice_probe::ProbePath::LiveDpi);
            let summary = voice_probe::summarize_quick_for_log(&profile_name, &report);
            let warning = preflight_warning(&profile_name, previous_profile.as_deref(), &report);
            if report.get("overall").and_then(|v| v.as_str()) == Some("failed") {
                log::warn!("[Голос] preflight DPI-профиля НЕ ПРОШЁЛ: {}", summary);
            } else {
                log::info!("[Голос] preflight DPI-профиля: {}", summary);
            }
            (report, warning)
        };
        Ok(serde_json::json!({
            "skipped": false,
            "candidate": is_candidate,
            "profile": profile_name,
            "warning": warning,
            "report": report,
        }))
    })
    .await
    .map_err(|e| format!("preflight профиля: {}", e))?
}

fn preflight_warning(profile: &str, previous: Option<&str>, report: &serde_json::Value) -> Option<String> {
    if report.get("overall").and_then(|v| v.as_str()) != Some("failed") {
        return None;
    }
    let prev = previous.map(str::trim).filter(|p| !p.is_empty() && *p != profile);
    Some(match prev {
        Some(p) => format!(
            "Выбранный профиль {} не пропускает TLS до Discord (возможен сбой чата/голоса) — верните предыдущий профиль {}",
            profile, p
        ),
        None => format!(
            "Выбранный профиль {} не пропускает TLS до Discord (возможен сбой чата/голоса)",
            profile
        ),
    })
}

#[tauri::command]
fn get_profiles() -> Result<Vec<serde_json::Value>, String> {
    config::read_profiles().map_err(|e| e.to_string())
}

#[tauri::command]
fn open_file(file_type: String) -> Result<(), String> {
    config::open_file_in_editor(&file_type).map_err(|e| e.to_string())
}

#[tauri::command]
async fn start_bypass(
    app: AppHandle, profile_name: String, game_filter: bool,
) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let _dpi_tx = channels::channel_config_tx()?;
        if dpi_channel::owns_transport() || channels::enabled(channels::DPI) {
            dpi_channel::start_with_profile(&app, &profile_name)?;
            return Ok("DPI-канал: явный SOCKS5 listener и scoped winws запущены (без AllTraffic fallback)".into());
        }
        process::start_winws(app, &profile_name, game_filter).map_err(|e| e.to_string())
    }).await.unwrap_or_else(|e| Err(format!("запуск обхода: {}", e)))
}

#[tauri::command]
async fn stop_bypass(app: AppHandle) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let _dpi_tx = channels::channel_config_tx()?;
        if dpi_channel::owns_transport() || channels::enabled(channels::DPI) {
            dpi_channel::stop(&app)?;
            return Ok("DPI-канал, его SOCKS5-сессии и scoped winws остановлены.".into());
        }
        process::stop_winws().map_err(|e| e.to_string())
    }).await.unwrap_or_else(|e| Err(format!("остановка обхода: {}", e)))
}

#[tauri::command]
fn check_status() -> bool {
    process::is_winws_running()
}

/// Статус интернет-канала (proxy-only движок mihomo, PRP «18.11.26»).
/// async: детект перехвата внутри (системный резолв до 3с раз в 10с) не
/// должен блокировать UI-поток.
#[tauri::command]
async fn channel_status() -> serde_json::Value {
    proxy_core::status()
}

/// Системный PAC-подхват браузеров (Этап A): включить/выключить наш proxy.pac
/// (AutoConfigURL в HKCU; чужой PAC не перезаписываем — честная ошибка).
#[tauri::command]
fn pac_set(enabled: bool) -> Result<String, String> {
    pac_server::pac_set(enabled)
}

/// «Починить систему» (баннер перехвата): гасим сторожа Koala и чужие
/// mihomo-процессы, снимаем их fake-ip маршруты, сбрасываем DNS-кэш.
#[tauri::command]
fn channel_fix_system(app: AppHandle) -> Result<Vec<String>, String> {
    proxy_core::channel_fix_system(&app)
}

// ==== Реестр каналов (редизайн 08.12.26) ===========================
// Фиксированный набор типов: канал нельзя создать/удалить, только включить.
// `channels.json` хранит выбор юзера; живое состояние — в channel_status.
// async + spawn_blocking: state()/enable() ходят в proxy_core::status (детект
// перехвата до 3с) и поднимают ядро (mihomo ждёт живой порт) — синхронная
// команда исполняется на главном потоке и замораживает окно (инцидент 08.12.26).
#[tauri::command]
async fn channels_state() -> serde_json::Value {
    tauri::async_runtime::spawn_blocking(channels::state)
        .await
        .unwrap_or_else(|e| serde_json::json!({ "error": format!("каналы: {}", e) }))
}

#[tauri::command]
async fn channel_enable(
    app: AppHandle,
    id: String,
    on: bool,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || channels::enable(&app, &id, on))
        .await
        .map_err(|e| format!("канал: {}", e))?
}

#[tauri::command]
async fn channel_set_port(
    app: AppHandle, id: String, port: u16,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if id == channels::DPI {
            dpi_channel::set_port(&app, port)
        } else {
            channels::set_port(&id, port)
        }
    }).await.unwrap_or_else(|e| Err(format!("сохранение порта: {}", e)))
}

#[tauri::command]
async fn dpi_probe_tcp(host: String, port: u16) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || dpi_probe::probe_tcp(host, port))
        .await
        .unwrap_or_else(|e| Err(format!("DPI TCP probe: {}", e)))
}

#[tauri::command]
fn channel_set_pac(id: String) -> Result<serde_json::Value, String> {
    channels::set_pac(&id)
}

// ==== Мульти-ячейки (PRP 21.12.26): добавить/переименовать/удалить/перевязать ====

#[tauri::command]
fn channel_add(kind: String, name: String, config: serde_json::Value) -> Result<String, String> {
    channels::add_instance(&kind, &name, config)
}

#[tauri::command]
async fn channel_rename(id: String, name: String) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        channels::rename_instance(&id, &name)?;
        Ok(channels::state())
    })
    .await
    .map_err(|e| format!("переименование канала: {}", e))?
}

#[tauri::command]
async fn channel_delete(_app: AppHandle, id: String) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        // Порядок 22-ответа: гейты ДО остановки перехвата (отказ не должен
        // оставлять ячейку с уже снятым intercept), затем drain, затем удаление.
        channels::can_delete(&id)?;
        app_capture::stop_channel(&id)?;
        channels::remove_instance(&id)?;
        Ok(channels::state())
    })
    .await
    .map_err(|e| format!("удаление канала: {}", e))?
}

#[tauri::command]
async fn channel_bind_config(
    id: String,
    key: String,
    value: String,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        channels::bind_config(&id, &key, &value)?;
        Ok(channels::state())
    })
    .await
    .map_err(|e| format!("привязка конфига: {}", e))?
}

/// Обновить состав участников combo-ячейки (hot-update живого listener'а).
#[tauri::command]
async fn channel_set_combo_members(
    id: String,
    members: Vec<String>,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || channels::set_combo_members(&id, &members))
        .await
        .map_err(|e| format!("состав комбо: {}", e))?
}

/// Ручной сброс истории стабильности (одной ячейки или всей).
/// Историю ядер ведёт демон (Тикет 6): сбрасываем и у него
/// (DELETE /api/stability/:id), локальную копию — как раньше.
#[tauri::command]
fn stability_reset(id: Option<String>) -> Result<(), String> {
    let daemon_ids: Vec<String> = match &id {
        Some(id) if !id.trim().is_empty() => vec![id.trim().to_string()],
        _ => channels::instance_ids(&channels::load_state()),
    };
    if let Ok(d) = channels::daemon() {
        for did in &daemon_ids {
            if let Err(e) = d.stability_reset(did) {
                log::warn!("сброс стабильности демона {}: {}", did, e);
            }
        }
    }
    match id {
        Some(id) if !id.trim().is_empty() => stability::reset(&id),
        _ => stability::reset_all(),
    }
    Ok(())
}

// ==== Транспорт голоса Discord (Этап 3, 02-ответ спеца) ====
// Честность: это пробы ТРАНСПОРТА (STUN / IP Discovery / TCP gateway), а не
// реальный SRTP-аудиопоток — UI показывает пометку из voice_probe::HONEST_NOTE.

/// Жив ли scoped winws DPI-канала (пробы тогда идут через его пул напрямую).
fn dpi_scoped_live() -> bool {
    process::winws_scope() == process::WinwsScope::BoundedDirectPorts
        && process::owned_winws_is_running()
}

/// Прогоны голосовых проб профиля: живой DPI-пул или СОБСТВЕННЫЙ тест-стенд
/// (второй winws на изолированном пуле 38400..=38415). Стенд останавливается
/// всегда (в т.ч. при ошибке проб) — живой обход юзера не затрагивается.
fn voice_probe_profile(
    app: &AppHandle,
    profile_name: &str,
    soak: bool,
    probes: u64,
) -> Result<serde_json::Value, String> {
    let stand_pid = if dpi_scoped_live() {
        None
    } else {
        Some(process::start_test_stand(app, profile_name, false)?)
    };
    let path = if stand_pid.is_some() {
        voice_probe::ProbePath::TestStand
    } else {
        voice_probe::ProbePath::LiveDpi
    };
    let mut v = if soak {
        voice_probe::deep_soak(path, probes, voice_probe::SOAK_STEP_SECS, |sent, received| {
            let _ = tauri::Emitter::emit(
                app,
                "log",
                format!("Голос (замер): отправлено {}, получено {}", sent, received),
            );
            // Отдельное событие для UI-прогресса замера (фронт не парсит текст
            // лога): кнопка обязана показывать N/30, иначе замер выглядит
            // «зависанием» на ~5 минут.
            let _ = tauri::Emitter::emit(
                app,
                "voice-soak-progress",
                serde_json::json!({ "sent": sent, "received": received, "total": probes }),
            );
        })
    } else {
        voice_probe::quick_scan(path)
    };
    if stand_pid.is_some() {
        let _ = process::stop_test_stand();
    }
    if let Some(pid) = stand_pid {
        v["stand_pid"] = serde_json::json!(pid);
    }
    let summary = voice_probe::summarize_quick_for_log(profile_name, &v);
    if v.get("overall").and_then(|x| x.as_str()) == Some("failed") {
        log::warn!("[Голос] {}", summary);
    } else {
        log::info!("[Голос] {}", summary);
    }
    Ok(v)
}

/// Явный экспорт голосовой диагностики для клиентов (этап 5 ответа спеца 05):
/// только безопасные поля — без URL подписок, токенов и приватных ключей.
#[tauri::command]
async fn export_voice_diag() -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let cfg = config::read_config().unwrap_or_else(|_| serde_json::json!({}));
        let profile = cfg.get("dpiProfile").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let engine = config::read_profiles()
            .ok()
            .and_then(|profiles| {
                profiles
                    .iter()
                    .find(|p| p.get("name").and_then(|v| v.as_str()) == Some(profile.as_str()))
                    .and_then(|p| winws_engine::WinwsEngine::from_profile(p).ok())
                    .map(|e| e.as_str().to_string())
            })
            .unwrap_or_else(|| {
                if dpi_scoped_live() {
                    process::owned_winws_engine().as_str().to_string()
                } else {
                    "unknown".to_string()
                }
            });
        let game_filter = cfg.get("game_filter").and_then(|v| v.as_bool()).unwrap_or(false);
        let ipv6_policy = app_capture::current_ipv6_policy().as_str();
        let status = app_capture::status_json();
        let mut ipv6_exes = std::collections::BTreeSet::new();
        let mut ipv6_unresolved = std::collections::BTreeSet::new();
        let mut upstream_errors = 0u64;
        let mut udp_associate_errors = 0u64;
        let mut udp_channels: Vec<serde_json::Value> = Vec::new();
        if let Some(channels) = status.get("channels").and_then(|v| v.as_array()) {
            for ch in channels {
                if let Some(arr) = ch.get("unmatched_ipv6_exes").and_then(|v| v.as_array()) {
                    for exe in arr.iter().filter_map(|v| v.as_str()) {
                        ipv6_exes.insert(exe.to_string());
                    }
                }
                if let Some(arr) = ch.get("ipv6_unresolved").and_then(|v| v.as_array()) {
                    for item in arr.iter().filter_map(|v| v.as_str()) {
                        ipv6_unresolved.insert(item.to_string());
                    }
                }
                upstream_errors += ch.get("upstream_errors").and_then(|v| v.as_u64()).unwrap_or(0);
                udp_associate_errors +=
                    ch.get("udp_associate_errors").and_then(|v| v.as_u64()).unwrap_or(0);
                udp_channels.push(serde_json::json!({
                    "id": ch.get("id").cloned().unwrap_or(serde_json::Value::Null),
                    "relay_port": ch.get("relay_port").cloned().unwrap_or(serde_json::Value::Null),
                    "tcp_running": ch.get("tcp_running").cloned().unwrap_or(serde_json::json!(false)),
                    "udp_running": ch.get("udp_running").cloned().unwrap_or(serde_json::json!(false)),
                    "udp_error": ch.get("udp_error").cloned().unwrap_or(serde_json::Value::Null),
                    "udp_owner": ch.get("udp_owner").cloned().unwrap_or(serde_json::Value::Null),
                }));
            }
        }
        let udp_running = !udp_channels.is_empty()
            && udp_channels.iter().all(|ch| {
                ch.get("udp_running").and_then(|v| v.as_bool()).unwrap_or(false)
            });
        let udp_error = udp_channels.iter().find_map(|ch| {
            ch.get("udp_error").and_then(|v| v.as_str()).map(str::to_string)
        });
        let udp_owner = udp_channels
            .iter()
            .find_map(|ch| ch.get("udp_owner").filter(|v| !v.is_null()).cloned());
        let status_slice = serde_json::json!({
            "ipv6_policy": status.get("ipv6_policy").cloned().unwrap_or(serde_json::json!(ipv6_policy)),
            "ipv6_exes": ipv6_exes.into_iter().collect::<Vec<_>>(),
            "ipv6_unresolved": ipv6_unresolved.into_iter().collect::<Vec<_>>(),
            "ipv6_suppressed": status.get("ipv6_suppressed").cloned().unwrap_or(serde_json::json!(0)),
            "ipv6_split_risk": status.get("ipv6_split_risk").cloned().unwrap_or(serde_json::json!(false)),
            "upstream_errors": upstream_errors,
            "udp_associate_errors": udp_associate_errors,
            "udp_running": udp_running,
            "udp_error": udp_error,
            "udp_owner": udp_owner,
            "udp_relay_channels": udp_channels,
        });
        let quick = voice_probe::quick_scan(voice_probe::ProbePath::LiveDpi);
        let summary = voice_probe::summarize_quick_for_log(&profile, &quick);
        if quick.get("overall").and_then(|v| v.as_str()) == Some("failed") {
            log::warn!("[Голос] экспорт диагностики: {}", summary);
        } else {
            log::info!("[Голос] экспорт диагностики: {}", summary);
        }
        Ok(serde_json::json!({
            "generated_at_unix": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            "app": {
                "name": branding::APP_NAME,
                "version": env!("CARGO_PKG_VERSION"),
                "os": format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
            },
            "dpi": {
                "profile": profile,
                "engine": engine,
                "game_filter": game_filter,
                "ipv6_policy": ipv6_policy,
                "live": dpi_scoped_live(),
            },
            "status": status_slice,
            "voice_quick": quick,
            "voice_summary": summary,
            "relay_close_last30": app_tcp_relay::recent_relay_close_errors(30),
        }))
    })
    .await
    .map_err(|e| format!("экспорт голосовой диагностики: {}", e))?
}

#[tauri::command]
async fn profile_voice_quick(
    app: AppHandle,
    profile_name: String,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        cancel::reset(cancel::PROFILE_TEST);
        // Стенд сам стартует/глушит winws: очередь анализа на это время пауза.
        let _guard = analysis_queue::begin_external()?;
        voice_probe_profile(&app, &profile_name, false, 0)
    })
    .await
    .unwrap_or_else(|e| Err(format!("Ошибка потока: {}", e)))
}

#[tauri::command]
async fn profile_voice_soak(
    app: AppHandle,
    profile_name: String,
    probes: u64,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        cancel::reset(cancel::PROFILE_TEST);
        let _guard = analysis_queue::begin_external()?;
        voice_probe_profile(&app, &profile_name, true, probes)
    })
    .await
    .unwrap_or_else(|e| Err(format!("Ошибка потока: {}", e)))
}

/// Голосовые пробы живой ячейки канала. Прокси-ячейки — SOCKS5 UDP ASSOCIATE
/// (порт только из in-process `proxy_core::instance_port`, не из настройки);
/// DPI — живой DPI-пул. Выключенный канал — честная ошибка, без подмен.
#[tauri::command]
async fn channel_voice_probe(id: String) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        cancel::reset(cancel::PROFILE_TEST);
        let kind = channels::instance_kind(&id)
            .ok_or_else(|| format!("ячейка «{}» не найдена", id))?;
        let path = if kind == channels::DPI {
            if !dpi_scoped_live() {
                return Err(
                    "DPI-канал не запущен: включите канал или прогоните проверку профиля"
                        .to_string(),
                );
            }
            voice_probe::ProbePath::LiveDpi
        } else {
            let port = proxy_core::instance_port(&id)
                .ok_or_else(|| "канал не запущен: порт ячейки не поднят".to_string())?;
            voice_probe::ProbePath::Socks(port)
        };
        let mut report = voice_probe::quick_scan(path);
        // Явная причина, если relay-порт канала не поднялся: пробы канала
        // могут быть зелёными (прямой порт), но перехват программ UDP не работает.
        if let Some(st) = app_capture::state_for(&id) {
            let stats = st.stats_json();
            let udp_running = stats
                .get("udp_running")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let udp_error = stats.get("udp_error").cloned().unwrap_or(serde_json::Value::Null);
            let cause = if udp_running {
                serde_json::Value::Null
            } else {
                serde_json::json!(stats
                    .get("udp_error")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("UDP-релей не запущен"))
            };
            report["udp_relay"] = serde_json::json!({
                "tcp_running": stats.get("tcp_running").cloned().unwrap_or(serde_json::json!(false)),
                "udp_running": udp_running,
                "udp_error": udp_error,
                "udp_owner": stats.get("udp_owner").cloned().unwrap_or(serde_json::Value::Null),
                "cause": cause,
            });
        }
        Ok(report)
    })
    .await
    .unwrap_or_else(|e| Err(format!("Ошибка потока: {}", e)))
}

// ==== Вкладка «Канал» (PRP 18.11.26): личные каналы юзера + WG-креды ====
// Личное живёт ТОЛЬКО в AppData и попадает туда только импортом на машине юзера.

/// Создать платный канал вместе с подпиской (ссылка / оффлайн / .yaml).
/// Сеть+валидация в spawn_blocking, канал появляется только при успехе.
#[tauri::command]
async fn paid_channel_create(
    app: AppHandle,
    name: String,
    input: Option<String>,
    path: Option<String>,
) -> Result<serde_json::Value, String> {
    let result = tauri::async_runtime::spawn_blocking(move || {
        proxy_core::paid_channel_create(
            &name,
            input.as_deref(),
            path.as_deref(),
            &app,
        )
    })
    .await
    .map_err(|e| format!("поток создания подписки прерван: {}", e))?;
    if let Err(err) = &result {
        log::warn!("[Канал] создание платного канала не удалось: {}", err);
    }
    result
}

#[tauri::command]
async fn paid_channel_replace(
    app: AppHandle,
    id: String,
    input: Option<String>,
    path: Option<String>,
) -> Result<serde_json::Value, String> {
    let result = tauri::async_runtime::spawn_blocking(move || {
        proxy_core::paid_channel_replace(&id, input.as_deref(), path.as_deref(), &app)
    })
    .await
    .map_err(|e| format!("поток замены подписки прерван: {}", e))?;
    if let Err(err) = &result {
        log::warn!("[Канал] замена подписки не удалась: {}", err);
    }
    result
}

#[tauri::command]
async fn paid_channel_refresh(
    app: AppHandle,
    id: String,
) -> Result<serde_json::Value, String> {
    let result = tauri::async_runtime::spawn_blocking(move || {
        proxy_core::paid_channel_refresh(&id, &app)
    })
    .await
    .map_err(|e| format!("поток обновления подписки прерван: {}", e))?;
    if let Err(err) = &result {
        log::warn!("[Канал] обновление подписки не удалось: {}", err);
    }
    result
}

// ==== Выбор страны выхода платного канала (08.12.26) ====
// Состояние и переключение — из живого REST mihomo (SSOT), не из нашего yaml:
// юзер видит то, что реально загружено в ядро. health ходит по сетям через
// каждую ноду, поэтому вынесен в spawn_blocking (как тесты каналов).

#[tauri::command]
fn paid_countries_list(channel_id: Option<String>) -> Result<serde_json::Value, String> {
    paid_countries::list(channel_id.as_deref())
}

#[tauri::command]
fn paid_country_select(channel_id: Option<String>, name: String) -> Result<serde_json::Value, String> {
    paid_countries::select(channel_id.as_deref(), &name)
}

#[tauri::command]
async fn paid_countries_health(channel_id: Option<String>) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || paid_countries::health(channel_id.as_deref()))
        .await
        .map_err(|e| format!("поток проверки стран прерван: {}", e))?
}

/// Живой тест одного канала (плашка «Тест каналов»): реальные пробы
/// (ютуб/медиа/гео/страна/скорость) выполняет демон — единственный владелец
/// mihomo и тестового стенда (Тикет 6).
/// Асинхронные команды (21.11.26): синхронные вешали main thread — окно
/// фризило на весь прогон. Тяжёлая работа вынесена в spawn_blocking.
#[tauri::command]
async fn channel_test_one(id: String) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || crate::channel_test::test_channel(&id))
        .await
        .map_err(|e| format!("поток теста прерван: {}", e))?
}

#[tauri::command]
async fn channel_test_all(app: AppHandle) -> Result<Vec<serde_json::Value>, String> {
    tauri::async_runtime::spawn_blocking(move || crate::channel_test::channel_test_all(&app))
        .await
        .map_err(|e| format!("поток теста прерван: {}", e))?
}

#[tauri::command]
fn wg_creds_status() -> serde_json::Value {
    crate::reserve::wg_creds_status()
}

#[tauri::command]
fn wg_creds_import(
    app: AppHandle,
    path: String,
    name: Option<String>,
) -> Result<serde_json::Value, String> {
    crate::reserve::wg_creds_import_named(&path, name.as_deref(), &app)
}

#[tauri::command]
fn wg_creds_reset(app: AppHandle, id: Option<String>) -> Result<String, String> {
    match id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => crate::reserve::wg_creds_reset_id(id, &app),
        None => crate::reserve::wg_creds_reset(&app),
    }
}

// ==== WARP-канал (Этап B, PRP 19.11.26): учётка Cloudflare ====
// Учётка (ключи/token/reserved) живёт ТОЛЬКО в AppData; статус приватные поля
// не отдаёт. Регистрация — долгая сеть (временный winws + HTTP) → async.

#[tauri::command]
async fn warp_setup(
    app: AppHandle,
    action: String,
    path: Option<String>,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        crate::warp_ops::warp_setup(&app, &action, path.as_deref())
    })
    .await
    .unwrap_or_else(|e| Err(format!("Ошибка потока: {}", e)))
}

#[tauri::command]
fn warp_status() -> serde_json::Value {
    crate::warp::warp_status_json()
}

// ==== Бесплатные каналы (PRP 20.11.26): AWG / Proton-over-AWG / Psiphon ====
// Регистрация AWG (warpscout, до 2 мин + резервный путь через aether) — долгая
// сеть → async. Статусы приватные поля (private_key/token) не отдают.

#[tauri::command]
async fn awg_setup(app: AppHandle, action: String) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || crate::awg::awg_setup(&app, action))
        .await
        .unwrap_or_else(|e| Err(format!("Ошибка потока: {}", e)))
}

#[tauri::command]
fn awg_status() -> serde_json::Value {
    crate::awg::awg_status_json()
}

#[tauri::command]
fn psiphon_status() -> serde_json::Value {
    crate::psiphon::psiphon_status_json()
}

// Оборачиваем долгие команды в асинхронные таски, чтобы не вешать UI-поток.
// Анализ идёт через общую очередь (analysis_queue): он глушит/восстанавливает
// обход, и два параллельных анализа перемешали бы свои окна «обход выключен».
#[tauri::command]
async fn run_domain_analysis(app: AppHandle, url: String) -> Result<analyzer::DomainAnalysisOutcome, String> {
    analysis_queue::enqueue_manual(app, url).await
}

/// Кнопка «Стоп»: запрос отмены долгой операции по имени (константы cancel::*,
/// парные фронтовые — src/ops.ts). Для анализа, помимо флага (его подхватывают
/// контрольные точки analyzer::analyze_domain), снимаются ждущие manual-джобы
/// очереди — иначе отменённый запрос продолжил бы ждать своей очереди и
/// ответил бы фронту много позже нажатия.
#[tauri::command]
fn cancel_operation(name: String) -> Result<(), String> {
    cancel::cancel(&name);
    if name == cancel::SITE_ANALYSIS {
        analysis_queue::cancel_manual_queued();
    }
    Ok(())
}

/// Скрипт подбора рабочего DNS (отдельная кнопка «Подбор рабочего DNS»):
/// перебирает doh-services.txt, резолвит домен через каждый сервис и
/// классифицирует ответы — кто проксирует (рабочий DNS), кто отдаёт прямые
/// адреса Google (бесполезен для посессийного гео-блока), кто мёртв.
/// Никаких проб страницы и очереди анализа — только DoH-опрос.
#[tauri::command]
async fn pick_dns(app: AppHandle, url: String) -> Result<dns_pick::DnsPickOutcome, String> {
    tauri::async_runtime::spawn_blocking(move || {
        cancel::reset(cancel::DNS_PICK);
        dns_pick::run_pick(Some(&app), &url)
    })
    .await
    .unwrap_or_else(|e| Err(format!("Ошибка потока: {}", e)))
}

/// Массовый анализ списка «Ошибки сети»: вся пачка в ОДНОМ окне без обхода
/// (mass_analysis), по-доменные события — analysis_progress, сводка — сюда.
#[tauri::command]
async fn run_mass_analysis(app: AppHandle, domains: Vec<String>) -> Result<String, String> {
    analysis_queue::enqueue_mass(app, domains).await
}

/// Применяет найденное решение (кнопки «Починить сайт» / «Починить» в списке
/// ошибок): правит списки обхода/исключений и/или hosts. При работающем обходе
/// правка списков требует перезапуска winws — списки читаются процессом только
/// на старте. Исполняется через общую очередь, чтобы не пересечься с окном
/// «обход выключен» идущего анализа.
#[tauri::command]
async fn apply_solution(app: AppHandle, solution: site_solution::SiteSolution) -> Result<String, String> {
    analysis_queue::enqueue_apply(app, solution).await
}

/// «Починить все» (список «Ошибки сети»): пачка найденных решений сливается
/// в одно (site_solution::merge_solutions) и применяется ОДНИМ проходом —
/// одна правка списков и один перезапуск обхода на всю пачку.
#[tauri::command]
async fn apply_solutions_batch(app: AppHandle, solutions: Vec<site_solution::SiteSolution>) -> Result<String, String> {
    analysis_queue::enqueue_apply_batch(app, solutions).await
}

#[tauri::command]
async fn test_profile(app: AppHandle, profile_name: String, url: String, game_filter: bool) -> Result<testing::ProfileTestOutcome, String> {
    tauri::async_runtime::spawn_blocking(move || {
        // Тест профиля сам стартует/глушит winws: очередь анализа на это
        // время ставится на паузу (иначе авто-анализ перемешал бы окна).
        cancel::reset(cancel::PROFILE_TEST);
        let _guard = analysis_queue::begin_external()?;
        testing::test_single_profile(app, &profile_name, &url, game_filter)
    }).await.unwrap_or_else(|e| Err(format!("Ошибка потока: {}", e)))
}

#[tauri::command]
async fn run_diagnostics(app: AppHandle, url: String, game_filter: bool) -> Result<diagnostics::DiagnosticsReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        // Диагностика сама рулит обходом — пауза очереди анализа на её время.
        cancel::reset(cancel::DIAGNOSTICS);
        let _guard = analysis_queue::begin_external()?;
        diagnostics::run_diagnostics(app, url, game_filter)
    }).await.unwrap_or_else(|e| Err(format!("Ошибка потока: {}", e)))
}

#[tauri::command]
fn apply_hosts_entry(ip: String, domain: String) -> Result<String, String> {
    hosts::apply_hosts_entry(&ip, &domain)
}

#[tauri::command]
fn remove_hosts_entry(domain: String) -> Result<String, String> {
    hosts::remove_hosts_entry(&domain)
}

/// Существующие записи системного hosts для перечисленных доменов (чип
/// «в hosts: …» в списке «Ошибки сети»). Возвращаются ТОЛЬКО домены, у которых
/// записи есть: отсутствие записи — норма, молчать об этом не ложь.
#[tauri::command]
fn hosts_entries_for_domains(
    domains: Vec<String>,
) -> Result<std::collections::HashMap<String, Vec<String>>, String> {
    let map = hosts::load_hosts_map()?;
    Ok(domains
        .into_iter()
        .map(|d| d.trim().trim_end_matches('.').to_lowercase())
        .filter(|d| !d.is_empty())
        .filter_map(|d| map.get(&d).cloned().map(|ips| (d, ips)))
        .collect())
}

/// Чей это собственный IP-шлюз среди DoH-сервисов (для предупреждения перед
/// записью в hosts). `None` — адрес не принадлежит инфраструктуре сервисов.
fn doh_gateway_owner_of(ip: &std::net::IpAddr) -> Option<String> {
    let (services, _, _) = diagnostics_probe::load_doh_resolvers();
    diagnostics_probe::doh_own_ips(&services)
        .into_iter()
        .find(|(_, ips)| ips.contains(ip))
        .map(|(svc, _)| svc)
}

/// Авто-проверка после записи в hosts: реально ли сайт открывается через этот IP.
#[tauri::command]
fn verify_site_via_ip(host: String, ip: String) -> Result<String, String> {
    use std::net::IpAddr;
    use std::str::FromStr;
    let ip = IpAddr::from_str(ip.trim())
        .map_err(|_| format!("«{}» — не похоже на IP-адрес", ip))?;
    let host = hosts::normalize_domain_public(&host)?;
    // Честность (core §2.2): проба через SNI-прокси DoH-сервиса реально даёт
    // HTTP 200, а сайт в браузере по такому адресу не открывается (кейс
    // openrouter.ai). Молча проверять шлюз — значит выдать ложный «успех».
    let gateway_note = match doh_gateway_owner_of(&ip) {
        Some(svc) => format!(
            "⚠️ ВНИМАНИЕ: {} — собственный IP DoH-сервиса «{}» (прокси-шлюз), а не адрес сайта. Проба через него может пройти, но браузер по нему сайт НЕ откроет.\n",
            ip, svc
        ),
        None => String::new(),
    };
    let text = match site_probe::probe_https_by_ip(&host, ip) {
        crate::diagnostics_probe::HttpResult::Ok(code) => {
            format!("✅ Сайт {} открывается через {} (HTTP {})", host, ip, code)
        }
        crate::diagnostics_probe::HttpResult::BlockPage => {
            format!("⚠️ {} через {} — страница блокировки (подставил оператор)", ip, host)
        }
        crate::diagnostics_probe::HttpResult::Forbidden(code) => {
            format!("🌍 {} через {} — отказ сервера HTTP {} без признаков подмены (возможно, региональное ограничение — проверьте через VPN)", ip, host, code)
        }
        crate::diagnostics_probe::HttpResult::ServiceRestrict => {
            format!("⚠️ {} через {} — сайт отдался, но сервис сам сообщает об ограничении (регион источника): сеть здесь не при чём, нужен VPN", ip, host)
        }
        crate::diagnostics_probe::HttpResult::Unverified => {
            format!("⚪ {} через {} — сайт отдался, но страница без видимого контента (JS-оболочка): доступность после входа в аккаунт не подтверждена", ip, host)
        }
        crate::diagnostics_probe::HttpResult::Rst => {
            format!("🚫 {} — HTTPS сброшен (RST). Блок по SNI/IP: подмена в hosts не поможет, нужен обход (winws).", ip)
        }
        crate::diagnostics_probe::HttpResult::Tls => {
            format!("🔐 {} — TLS-рукопожатие сломалось", ip)
        }
        crate::diagnostics_probe::HttpResult::BadCert => {
            format!("⚠️ {} — сертификат невалиден для {}", ip, host)
        }
        crate::diagnostics_probe::HttpResult::Timeout => {
            format!("⏳ {} — таймаут соединения", ip)
        }
        crate::diagnostics_probe::HttpResult::Dns => {
            format!("ℹ️ {} — DNS-ошибка", ip)
        }
        crate::diagnostics_probe::HttpResult::Other(m) => {
            format!("ℹ️ {} — {}", ip, m)
        }
    };
    if gateway_note.is_empty() {
        Ok(text)
    } else {
        Ok(format!("{}{}", gateway_note, text))
    }
}

// --- Вкладка «Программы» (29.11.26) --------------------------------------
// Путь А: Direct / Текущий активный канал. Один активный канал, один mihomo.

#[tauri::command]
fn app_routes_list() -> Result<serde_json::Value, String> {
    let config = app_routing::load()?;
    Ok(serde_json::json!({
        "rules": config.rules,
        // Старые файлы до SSOT J2: одно правило в нескольких каналах.
        "conflicts": app_routing::conflicts(&config),
    }))
}

fn parse_route_kind(kind: &str) -> Result<app_routing::RouteKind, String> {
    serde_json::from_str(&format!("\"{}\"", kind.to_lowercase()))
        .map_err(|e| format!("неизвестный тип правила: {}", e))
}

#[tauri::command]
fn app_route_add(
    kind: String,
    value: String,
    target: String,
    channel: Option<String>,
) -> Result<serde_json::Value, app_routing::AddError> {
    let kind = parse_route_kind(&kind).map_err(app_routing::AddError::Invalid)?;
    let target: app_routing::RouteTarget = serde_json::from_str(&format!("\"{}\"", target.to_lowercase()))
        .map_err(|e| app_routing::AddError::Invalid(format!("неизвестная цель правила: {}", e)))?;
    let config = app_routing::add(app_routing::AppRoute {
        kind,
        value,
        target,
        enabled: true,
        channel: channel.unwrap_or_default().trim().to_string(),
    })?;
    Ok(serde_json::json!({ "rules": config.rules }))
}

#[tauri::command]
fn app_route_remove(channel: String, kind: String, value: String) -> Result<serde_json::Value, String> {
    let kind = parse_route_kind(&kind)?;
    let config = app_routing::remove_rule(&channel, kind, &value)?;
    Ok(serde_json::json!({ "rules": config.rules }))
}

#[tauri::command]
fn app_route_set_enabled(
    channel: String,
    kind: String,
    value: String,
    enabled: bool,
) -> Result<serde_json::Value, String> {
    let kind = parse_route_kind(&kind)?;
    let config = app_routing::set_enabled_rule(&channel, kind, &value, enabled)?;
    Ok(serde_json::json!({ "rules": config.rules }))
}

/// Перенос правила в другой канал одной атомарной записью (SSOT J2).
#[tauri::command]
fn app_route_move(
    channel: String,
    kind: String,
    value: String,
    to_channel: String,
) -> Result<serde_json::Value, String> {
    let kind = parse_route_kind(&kind)?;
    let config = app_routing::move_rule(&channel, kind, &value, &to_channel)?;
    Ok(serde_json::json!({ "rules": config.rules }))
}

/// Разрешить старый конфликт: оставить правило только в выбранном канале.
#[tauri::command]
fn app_route_resolve(
    kind: String,
    value: String,
    keep_channel: String,
) -> Result<serde_json::Value, String> {
    let kind = parse_route_kind(&kind)?;
    let config = app_routing::resolve_conflict(kind, &value, &keep_channel)?;
    Ok(serde_json::json!({
        "rules": config.rules,
        "conflicts": app_routing::conflicts(&config),
    }))
}

#[tauri::command]
fn app_routing_status() -> Result<serde_json::Value, String> {
    Ok(app_capture::status_json())
}

#[tauri::command]
async fn app_routing_start(app: tauri::AppHandle, channel: String) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let started = if channel == channels::DPI {
            dpi_channel::start_capture(&app)?
        } else {
            app_capture::start_channel(&channel)?
        };
        Ok(serde_json::json!({ "started": started, "channel": channel, "status": app_capture::status_json() }))
    }).await.map_err(|e| format!("запуск перехвата: {}", e))?
}

#[tauri::command]
async fn app_routing_stop(channel: String) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if channel.is_empty() {
            app_capture::stop();
        } else if let Err(error) = app_capture::stop_channel(&channel) {
            // Недожившие workers честно в UI-ошибку, а не "остановлен".
            return Err(error);
        }
        Ok(app_capture::status_json())
    }).await.map_err(|e| format!("остановка перехвата: {}", e))?
}

#[tauri::command]
fn channel_set_intercept(id: String, on: bool) -> Result<serde_json::Value, String> {
    channels::set_intercept(&id, on)
}

/// Один GUI — один владелец PAC/DPI портов. Mutex остаётся открытым до выхода
/// процесса; второй экземпляр не поднимает пустой DpiRuntime и не занимает 7896/7903.
#[cfg(windows)]
fn acquire_single_instance() -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let name: Vec<u16> = std::ffi::OsStr::new(r"Local\DPI_GUI_SingleInstance")
        .encode_wide().chain(std::iter::once(0)).collect();
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle == 0 {
        log::error!("[Старт] single-instance mutex не создан: {}", std::io::Error::last_os_error());
        return false;
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(handle); }
        log::warn!(
            "[Старт] второй экземпляр {} отклонён: приложение уже запущено",
            branding::APP_NAME
        );
        return false;
    }
    // Не CloseHandle и не Drop: Windows освободит именованный mutex при смерти
    // процесса (включая аварийное завершение), а не при потере переменной в main.
    std::mem::forget(handle);
    true
}

fn main() {
    // Единый конвейер логов (08.11.26): краш-лог с первой миллисекунды,
    // до старта Tauri. SSOT подключения — docs/README.md плагина logs.
    plugin_log_collector::early_init(branding::LOG_FILE);
    plugin_log_collector::early_log("INFO", &format!("запуск {}…", branding::APP_NAME));
    if !acquire_single_instance() { return; }
    // Лог уровня INFO (плагин ставит DEBUG): DEBUG-шум tao («NewEvents emitted…»
    // на каждый redraw) захламлял вкладку «Логи». Наши строки — INFO и выше.
    log::set_max_level(log::LevelFilter::Info);
    tauri::Builder::default()
        // Выбор иконки приложения: WM_SETICON (окно/панель задач) + ярлыки
        // .lnk (фоновая сверка при старте), команды app_icon_list/get/set.
        .plugin(plugin_app_icon::init(app_icon_presets::config()))
        .plugin(plugin_log_collector::init())
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_dialog::init())
        // Плагин обновлений/откатов хранит отчёт и бэкап в каталоге данных
        // DPI_GUI (LocalAppData\DPI_GUI), а не в Roaming app_data_dir, который
        // у нас никогда не создаётся (откат 23.12.26 падал os error 3).
        .plugin(plugin_about_updates::init_with_data_dir(
            config::get_app_dir(),
        ))
        // Лог уровня INFO — ПОСЛЕ инициализации плагинов: tauri-plugin-logs при
        // init() сам ставит глобальный уровень DEBUG, и ранний
        // set_max_level(Info) в main() перекрывался — вкладка «Логи» тонула в
        // DEBUG-каше rustls/headless_chrome/tao (инцидент 09.11.26). Наши
        // строки — INFO и выше.
        .setup(|_app| {
            log::set_max_level(log::LevelFilter::Info);
            // Инцидент 28.12: ProxyHydra — тонкий клиент демона каналов, но
            // никто его не запускал. Поднимаем демон в фоне при старте
            // (в т.ч. через автозапуск Windows): не блокируем окно, ожидание
            // готовности — до 10 с внутри ensure_daemon.
            std::thread::spawn(|| {
                crate::channel_endpoints::ensure_daemon_logged();
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            init_app,
            get_config,
            save_config,
            autostart_get,
            autostart_set,
            get_profiles,
            open_file,
            start_bypass,
            stop_bypass,
            check_status,
            channel_status,
            channel_fix_system,
            channels_state,
            channel_enable,
            channel_set_port,
            channel_set_pac,
            channel_add,
            channel_rename,
            channel_delete,
            channel_bind_config,
            channel_set_combo_members,
            channel_set_intercept,
            stability_reset,
            profile_voice_quick,
            profile_voice_soak,
            channel_voice_probe,
            dpi_profile_preflight,
            export_voice_diag,
            job_registry::job_start,
            job_registry::job_cancel,
            job_registry::job_get_state,
            profile_transfer::profile_export_qr,
            profile_transfer::profile_export_cancel,
            profile_transfer::profile_import_by_uri,
            profile_transfer::profile_export_file,
            profile_transfer::profile_import_file,
            dpi_probe_tcp,
            pac_set,
            paid_channel_create,
            paid_channel_replace,
            paid_channel_refresh,
            paid_countries_list,
            paid_country_select,
            paid_countries_health,
            wg_creds_status,
            app_routes_list,
            app_route_add,
            app_route_remove,
            app_route_set_enabled,
            app_route_move,
            app_route_resolve,
            app_routing_status,
            app_routing_start,
            app_routing_stop,
            wg_creds_import,
            wg_creds_reset,
            warp_setup,
            warp_status,
            awg_setup,
            awg_status,
            psiphon_status,
            // Плашка «Тест каналов» (21.11.26): живой прогон по каналам.
            channel_test_one,
            channel_test_all,
            run_domain_analysis,
            cancel_operation,
            run_mass_analysis,
            pick_dns,
            apply_solution,
            apply_solutions_batch,
            test_profile,
            run_diagnostics,
            apply_hosts_entry,
            remove_hosts_entry,
            hosts_entries_for_domains,
            verify_site_via_ip,
            browser_cookies::cookies_browsers,
            browser_cookies::grab_cookies,
            browser_cookies::cookies_status
        ])
        .on_window_event(|window, event| {
            // Закрытие окна НЕ убивает каналы (09-ответ Блок 1.1): mihomo на
            // 7897+ и winws переживают GUI и усыновляются при следующем
            // старте. Гасим только внутрипроcessные сокеты dpi_gui.exe:
            // NETWORK-хендл/релеи 5800x, сниффер и DPI-listener 7903/pool.
            // Явное выключение канала из UI — stop_instance/stop_winws, не
            // этот путь. ТОЛЬКО label "main": это единственное окно.
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                if window.label() == "main" {
                    app_capture::stop();
                    domain_monitor::stop_domain_monitor();
                    dpi_channel::shutdown_in_process_for_exit();
                    proxy_core::shutdown_for_exit();
                    profile_transfer::shutdown();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}