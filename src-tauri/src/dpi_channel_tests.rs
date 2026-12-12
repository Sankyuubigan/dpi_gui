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
