fn main() {
    // Fail-closed: release-бинарник без встроенного фронтенда Tauri открывает
    // devUrl (`http://localhost:1420`) — без Vite это экран ERR_CONNECTION_REFUSED.
    // `tauri dev` идёт в debug-профиле с `--no-default-features`, поэтому
    // проверка release-профиля dev-режим не задевает.
    if std::env::var("PROFILE").as_deref() == Ok("release")
        && std::env::var_os("CARGO_FEATURE_CUSTOM_PROTOCOL").is_none()
    {
        panic!(
            "release build requires feature `custom-protocol` (tauri/custom-protocol): \
             иначе окно откроет devUrl localhost:1420 вместо встроенного dist; \
             собирайте через `npx tauri build` или обычным `cargo build --release` с default-фичами"
        );
    }
    let mut windows = tauri_build::WindowsAttributes::new();
    // Вшиваем манифест для запроса прав Администратора (необходимо для WinDivert)
    // ВАЖНО: Мы также обязаны добавить зависимость Common-Controls v6, 
    // иначе ядро отрисовки (wry/tao) не найдет функцию TaskDialogIndirect и прога крашнется.
    windows = windows.app_manifest(
        r#"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
      <security>
          <requestedPrivileges>
              <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
          </requestedPrivileges>
      </security>
  </trustInfo>
</assembly>
"#,
    );

    // AppManifest::commands задаёт ЯВНЫЙ список команд приложения: только
    // перечисленные здесь получают permission allow-<команда> (дефисы вместо
    // подчёркиваний) — неперечисленная команда запрещена ВСЕМ («Command
    // init_app not allowed by ACL», инцидент 08.11.26: список из одних
    // browser-команд убил автоген прав init_app/get_config/get_profiles —
    // «профили исчезли»). SSOT списка — generate_handler в main.rs: любая
    // новая команда добавляется СЮДА + allow-* в capabilities/default.json.
    // browser_* и get_doh_services удалены (22.12.26): их нет в generate_handler
    // и нет remote-capability browser.json — это были мёртвые записи.
    // Список ниже обязан совпадать с generate_handler в main.rs; расхождение
    // ловит cargo-тест acl_check::acl_manifests_match_generate_handler.
    println!("cargo:rerun-if-changed=src/main.rs");
    println!("cargo:rerun-if-changed=capabilities/default.json");
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .windows_attributes(windows)
            .app_manifest(tauri_build::AppManifest::new().commands(&[
                "init_app",
                "get_config",
                "save_config",
                "autostart_get",
                "autostart_set",
                "get_profiles",
                "open_file",
                "start_bypass",
                "stop_bypass",
                "check_status",
                "run_domain_analysis",
                "cancel_operation",
                "run_mass_analysis",
                "pick_dns",
                "apply_solution",
                "apply_solutions_batch",
                "test_profile",
                "run_diagnostics",
                "apply_hosts_entry",
                "remove_hosts_entry",
                "hosts_entries_for_domains",
                "verify_site_via_ip",
                "grab_cookies",
                "cookies_status",
                "cookies_browsers",
                // Вкладка «Канал» (PRP 18.11.26, редизайн: каналы юзера).
                // channel_set снят (22-ответ): фронт перешёл на channel_enable(id)
                // мульти-ячеек, легаси-путь гасил ВСЕ mihomo по имени.
                "channel_status",
                "channel_fix_system",
                // Системный PAC-подхват браузеров — отдельно от per-app правил;
                // старые routing_status/routing_set_mode групп доменов удалены.
                "pac_set",
                "paid_channel_create",
                "paid_channel_replace",
                "paid_channel_refresh",
                "wg_creds_status",
                "wg_creds_import",
                "wg_creds_reset",
                // Этап B «WARP-канал» (PRP 19.11.26): учётка Cloudflare —
                // регистрация по гейтам спеца / импорт wgcf .conf / сброс + статус.
                "warp_setup",
                "warp_status",
                // Бесплатные каналы (PRP 20.11.26): AWG-учётка (warpscout:
                // register/rescan/reset) + статус AWG и Psiphon-сайдкара.
                "awg_setup",
                "awg_status",
                "psiphon_status",
                // Плашка «Тест каналов» (21.11.26): живой прогон по каналам.
                "channel_test_one",
                "channel_test_all",
                // Мульти-ячейки каналов (22.12.26): реестр v2, CRUD ячеек,
                // перехват/PAC/порт на ячейку, подписки и страны платного.
                "channels_state",
                "channel_enable",
                "channel_set_port",
                "channel_set_pac",
                "channel_set_intercept",
                // Стабильность каналов (Этап 4): ручной сброс истории.
                "stability_reset",
                // Транспорт голоса Discord (Этап 3): quick scan / deep soak
                // профиля через тест-стенд и проба живой ячейки по SOCKS5.
                "profile_voice_quick",
                "profile_voice_soak",
                "channel_voice_probe",
                "dpi_profile_preflight",
                "export_voice_diag",
                // Единый реестр долгих заданий (спец 22.12.26, Этап 3).
                "job_start",
                "job_cancel",
                "job_get_state",
                "channel_add",
                "channel_rename",
                "channel_delete",
                "channel_bind_config",
                "channel_set_combo_members",
                "dpi_probe_tcp",
                "paid_countries_list",
                "paid_country_select",
                "paid_countries_health",
                // Per-app правила перехвата (app_routes.json).
                "app_routes_list",
                "app_route_add",
                "app_route_remove",
                "app_route_set_enabled",
                "app_route_move",
                "app_route_resolve",
                "app_routing_status",
                "app_routing_start",
                "app_routing_stop",
                // Перенос настроек Windows↔Android (Тикет 4b, 27.12.26):
                // QR-хендофф по LAN + обмен файлом (profile-transfer-core).
                "profile_export_qr",
                "profile_export_cancel",
                "profile_import_by_uri",
                "profile_export_file",
                "profile_import_file",
            ])),
    )
    .expect("failed to run tauri-build");
}