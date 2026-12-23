use super::*;
use crate::dpi_socks_resolver::DomainResolver;
use std::net::Ipv4Addr;

struct FixtureResolver;

impl DomainResolver for FixtureResolver {
    fn resolve_ipv4(&self, _host: &str) -> Result<Vec<Ipv4Addr>, String> {
        Err("Сетевые lookups в lifecycle fixture не используются".into())
    }

    fn label(&self) -> &'static str { "fixture" }
}

fn fixture_server() -> Arc<DpiSocksServer> {
    DpiSocksServer::start_test(Arc::new(FixtureResolver)).expect("loopback fixture")
}

/// Одна кнопка «Выключить» (14.12.26): stop, который с первого раза упирается
/// в гонку завершения (лог 10:46: accept-join 250 мс + живой UDP lease),
/// дожимается bounded-циклом ВНУТРИ одного вызова — без второго клика.
/// Чистая остановка с первой попытки не должна стоить лишних попыток.
#[test]
fn stop_bounded_retries_transient_failure_within_one_call() {
    let mut attempts = 0u32;
    let result = stop_bounded_with(&mut || {
        attempts += 1;
        if attempts < 3 { Err(format!("гонка завершения, попытка {}", attempts)) } else { Ok(()) }
    });
    assert!(result.is_ok(), "транзиентная гонка обязана дожиматься одним вызовом: {:?}", result);
    assert_eq!(attempts, 3);

    let mut attempts = 0u32;
    let result = stop_bounded_with(&mut || { attempts += 1; Ok(()) });
    assert!(result.is_ok());
    assert_eq!(attempts, 1, "чистый stop с первого раза — без лишних попыток");
}

#[test]
fn failed_new_bind_restores_original_running_metadata_without_process_mutation() {
    let original = fixture_server();
    let port = original.bound_port();
    let address = format!("socks5://{}", original.bound());
    let mut state = DpiRuntime {
        server: Some(original.clone()),
        phase: DpiPhase::Starting,
        ..DpiRuntime::default()
    };
    let previous = Some((port, address.clone(), "fixture".to_string()));
    // Здесь inject только результат process-гейта: taskkill/sc не вызываются.
    assert!(restore_previous_running_after_bind_error(
        &mut state, previous, "порт B занят".to_string(), true,
    ));
    assert!(matches!(state.phase, DpiPhase::Running));
    assert_eq!(state.bound_port, Some(port));
    assert_eq!(state.socks_address, Some(address));
    assert!(Arc::ptr_eq(state.server.as_ref().expect("original owner"), &original));
    assert!(state.last_error.as_deref().expect("restore diagnostic").contains("порт B занят"));
    original.stop().expect("fixture workers joined");
}

#[test]
fn failed_cleanup_retains_both_original_and_prepared_owners_for_retry() {
    let original = fixture_server();
    let prepared = fixture_server();
    let mut state = DpiRuntime {
        server: Some(original.clone()),
        pending_cleanup: vec![prepared.clone()],
        phase: DpiPhase::Stopping,
        ..DpiRuntime::default()
    };
    let errors = stop_servers_from_runtime(
        &mut state, false, &mut |_| Err("фиктивно незавершённый worker".into()),
    );
    assert_eq!(errors.len(), 2);
    assert_eq!(state.pending_cleanup.len(), 2);
    assert!(state.pending_cleanup.iter().any(|server| Arc::ptr_eq(server, &original)));
    assert!(state.pending_cleanup.iter().any(|server| Arc::ptr_eq(server, &prepared)));
    assert!(matches!(state.phase, DpiPhase::Stopping), "ошибка не выдаёт Disabled");
    for server in [original, prepared] { server.stop().expect("fixture workers joined"); }
}

/// 12-ответ гейт шага 4 (pinned lease): внешний DpiTcpStream жив при stop —
/// release пула обязан отказать с честной причиной и счётчиками, фаза —
/// StopFailed; после drop stream повторный stop_local_resources освобождает пул.
#[test]
fn pinned_external_lease_blocks_pool_release_until_drop() {
    use std::io::Read as _;
    crate::dpi_direct::ensure_source_port_pool().expect("test DPI pool");
    assert_eq!(crate::dpi_direct::active_leases(), (0, 0));

    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("pin server");
    let addr = listener.local_addr().expect("pin addr");
    let server_job = std::thread::spawn(move || {
        let (mut conn, _) = listener.accept().expect("pin accept");
        let mut buf = [0u8; 8];
        let _ = conn.read(&mut buf);
    });
    let pinned = crate::dpi_direct::connect_tcp(addr).expect("pinned upstream");
    assert_eq!(crate::dpi_direct::active_leases(), (1, 0));

    let mut state = DpiRuntime::default();
    let errors = stop_local_resources(&mut state, true, false);
    assert_eq!(errors.len(), 1, "один честный отказ release: {:?}", errors);
    assert!(
        errors[0].contains("TCP/UDP lease 1/0"),
        "причина обязана нести счётчики lease: {}", errors[0],
    );
    assert!(
        crate::dpi_direct::source_port_pool_is_active(),
        "pool не освобождён при живом внешнем lease",
    );

    drop(pinned);
    assert_eq!(crate::dpi_direct::active_leases(), (0, 0));
    let errors = stop_local_resources(&mut state, true, false);
    assert!(errors.is_empty(), "повторный stop после drop обязан быть чистым: {:?}", errors);
    assert!(!crate::dpi_direct::source_port_pool_is_active(), "pool освобождён чистым stop");
    server_job.join().expect("pin server thread");
}

/// Спец 22.12.26 Этап 6: владение транспортом = только Running с живым
/// server/winws. Error (clean_failed_start всегда ставит Error!) и StopFailed
/// владением НЕ считаются — иначе channels::enable глотает ошибку старта и
/// пишет enabled=true мёртвому каналу (главный баг логов jura-).
/// Глобальный DPI_RUNTIME: тесты идут последовательно (RUST_TEST_THREADS=1),
/// состояние сохраняем и возвращаем, лок не держим во время owns_transport().
#[test]
fn owns_transport_false_for_error_stop_failed_and_dead_running() {
    let previous = {
        let mut state = runtime().expect("runtime lock");
        std::mem::replace(&mut *state, DpiRuntime::default())
    };
    for phase in [
        DpiPhase::Disabled,
        DpiPhase::Starting,
        DpiPhase::Stopping,
        DpiPhase::StopFailed,
        DpiPhase::Error,
    ] {
        {
            let mut state = runtime().expect("runtime lock");
            state.server = None;
            state.phase = phase;
        }
        assert!(!owns_transport(), "фаза {:?} не владеет транспортом", phase);
    }
    // Running без живого server/scoped winws (например, «жив» только
    // тест-стенд — он в test_stand, не в primary) — тоже не владение.
    {
        let mut state = runtime().expect("runtime lock");
        state.server = None;
        state.phase = DpiPhase::Running;
    }
    assert!(!owns_transport(), "Running без живого server/winws не владеет транспортом");
    {
        let mut state = runtime().expect("runtime lock");
        *state = previous;
    }
}

fn coverage_fixture(files: &[(&str, &str)]) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "proxyhydra_dpi_coverage_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("coverage fixture dir");
    for (name, content) in files {
        std::fs::write(dir.join(name), content).expect("coverage fixture file");
    }
    dir
}

#[test]
fn dpi_coverage_outside_inside_excluded_and_suffix_semantics() {
    let dir = coverage_fixture(&[
        ("include.txt", "googlevideo.com\n"),
        ("exclude.txt", "bad.googlevideo.com\n"),
    ]);
    let include = format!("--hostlist={}", dir.join("include.txt").to_string_lossy().replace('\\', "/"));
    let exclude = format!("--hostlist-exclude={}", dir.join("exclude.txt").to_string_lossy().replace('\\', "/"));
    let args = vec![include.clone(), exclude.clone()];

    assert_eq!(
        dpi_host_coverage_from_args("example.org", &args),
        DpiHostCoverage::NotCovered,
        "домен вне hostlist не покрыт"
    );
    assert_eq!(
        dpi_host_coverage_from_args("googlevideo.com", &args),
        DpiHostCoverage::Matched
    );
    assert_eq!(
        dpi_host_coverage_from_args("a.googlevideo.com", &args),
        DpiHostCoverage::Matched,
        "обычная строка покрывает поддомены"
    );
    assert_eq!(
        dpi_host_coverage_from_args("bad.googlevideo.com", &args),
        DpiHostCoverage::NotCovered,
        "exclude проверяется раньше include"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dpi_coverage_strict_rule_matches_only_exact_host() {
    let dir = coverage_fixture(&[("include.txt", "^dns.google\n")]);
    let args = vec![format!("--hostlist={}", dir.join("include.txt").to_string_lossy().replace('\\', "/"))];
    assert_eq!(dpi_host_coverage_from_args("dns.google", &args), DpiHostCoverage::Matched);
    assert_eq!(
        dpi_host_coverage_from_args("a.dns.google", &args),
        DpiHostCoverage::NotCovered,
        "^dns.google не должен матчить поддомены"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dpi_coverage_without_hostlist_is_global_and_missing_file_is_unknown() {
    assert_eq!(
        dpi_host_coverage_from_args("any.example", &[]),
        DpiHostCoverage::Global,
        "профиль без --hostlist работает глобально"
    );
    let missing = vec![format!(
        "--hostlist={}",
        std::env::temp_dir().join("proxyhydra_no_such_hostlist.txt").to_string_lossy().replace('\\', "/")
    )];
    assert_eq!(
        dpi_host_coverage_from_args("any.example", &missing),
        DpiHostCoverage::Unknown,
        "нечитаемый hostlist — fail-closed Unknown"
    );
}
