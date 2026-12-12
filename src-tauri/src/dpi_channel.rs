//! Единый последовательный владелец DPI: SOCKS5, пул и scoped winws.
//! Transparent capture является отдельным экспериментальным дополнением.
//! DPI не меняет IP, не обходит геоблоки и не подтверждён суточной проверкой.

use crate::dpi_socks::DpiSocksServer;
use crate::dpi_socks_resolver::DohResolver;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};

pub const DPI_CHANNEL_ID: &str = "__dpi__";
pub const DPI_CHANNEL_NAME: &str = "DPI-обход (профиль winws)";
pub const DPI_STATUS_NOTE: &str =
    "Обход DPI на уровне пакетов: IP не меняется, геоблоки не обходит, 24/7-стабильность не подтверждена.";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum DpiPhase {
    #[default]
    Disabled,
    Starting,
    Running,
    Stopping,
    Error,
}

#[derive(Default)]
struct DpiRuntime {
    server: Option<Arc<DpiSocksServer>>,
    // Отдельно от одного живого listener: failed cleanup нового prepared не
    // должен вытеснить старый Arc с его ещё незавершёнными JoinHandles.
    pending_cleanup: Vec<Arc<DpiSocksServer>>,
    phase: DpiPhase,
    bound_port: Option<u16>,
    socks_address: Option<String>,
    resolver: String,
    last_error: Option<String>,
}

// Mutex удерживается на всю транзакцию. Два включения, смена порта или stop
// не могут параллельно владеть listener/pool/winws одного DPI-канала.
static DPI_RUNTIME: Mutex<DpiRuntime> = Mutex::new(DpiRuntime {
    server: None,
    pending_cleanup: Vec::new(),
    phase: DpiPhase::Disabled,
    bound_port: None,
    socks_address: None,
    resolver: String::new(),
    last_error: None,
});

fn runtime() -> Result<MutexGuard<'static, DpiRuntime>, String> {
    DPI_RUNTIME.lock().map_err(|_| "состояние DPI повреждено; ресурсы не сброшены".into())
}

fn can_reuse(server: &Option<Arc<DpiSocksServer>>, configured_port: u16) -> bool {
    server.as_ref().is_some_and(|server| {
        server.bound_port() == configured_port && server.is_alive()
    })
}

pub fn selected_profile() -> Result<String, String> {
    let cfg = crate::config::read_config().map_err(|e| format!("config.json не прочитан: {}", e))?;
    let name = cfg.get("dpiProfile").and_then(|v| v.as_str()).unwrap_or("").trim();
    if name.is_empty() {
        return Err("Выбери DPI-профиль в настройках, затем включай канал DPI".into());
    }
    Ok(name.to_string())
}

fn remember_error(state: &mut DpiRuntime, error: String) -> String {
    state.phase = DpiPhase::Error;
    state.bound_port = None;
    state.socks_address = None;
    state.last_error = Some(error.clone());
    error
}

/// Останавливаем зарегистрированные сессии до transparent capture и пула.
/// Незавершённые handles остаются в server: повторный stop сможет дождаться их.
fn live_metadata(state: &DpiRuntime) -> Option<(u16, String, String)> {
    let server = state.server.as_ref()?;
    if state.phase != DpiPhase::Running || !server.is_alive()
        || !crate::process::is_winws_for_apps_running()
    {
        return None;
    }
    Some((
        server.bound_port(),
        format!("socks5://{}", server.bound()),
        state.resolver.clone(),
    ))
}

fn stop_local_resources(
    state: &mut DpiRuntime, release_pool: bool, preserve_server: bool,
) -> Vec<String> {
    let mut errors = Vec::new();
    crate::app_capture::stop_channel(crate::channels::DPI);
    errors.extend(stop_servers_from_runtime(state, preserve_server, &mut |server| server.stop()));
    if release_pool {
        if let Err(error) = crate::dpi_direct::release_source_port_pool() {
            errors.push(error);
        }
    }
    if crate::dpi_direct::active_leases() != (0, 0) && state.server.is_none() {
        errors.push("активные direct leases ещё принадлежат capture/relay; пул не освобождён".into());
    }
    if !errors.is_empty() {
        state.phase = DpiPhase::Error;
        state.last_error = Some(errors.join("; "));
    }
    errors
}

fn stop_servers_from_runtime(
    state: &mut DpiRuntime,
    preserve_server: bool,
    stop: &mut dyn FnMut(&Arc<DpiSocksServer>) -> Result<(), String>,
) -> Vec<String> {
    let mut errors = Vec::new();
    let mut candidates = std::mem::take(&mut state.pending_cleanup);
    if !preserve_server {
        if let Some(server) = state.server.take() { candidates.push(server); }
    }
    for server in candidates {
        if let Err(error) = stop(&server) {
            errors.push(error);
            state.pending_cleanup.push(server);
        }
    }
    errors
}

fn restore_previous_running_after_bind_error(
    state: &mut DpiRuntime,
    previous: Option<(u16, String, String)>,
    error: String,
    scoped_process_live: bool,
) -> bool {
    let Some((port, address, resolver)) = previous else { return false; };
    let still_live = state.server.as_ref().is_some_and(|server| {
        server.bound_port() == port && server.is_alive()
    });
    if !still_live || !scoped_process_live { return false; }
    state.phase = DpiPhase::Running;
    state.bound_port = Some(port);
    state.socks_address = Some(address.clone());
    state.resolver = resolver;
    state.last_error = Some(format!(
        "{}; прежний endpoint {} продолжает работать", error, address,
    ));
    true
}

fn clean_failed_start(state: &mut DpiRuntime, prepared: Option<Arc<DpiSocksServer>>, error: String) -> String {
    let mut errors = vec![error];
    // Один вход для всех cleanup: новый prepared не вытесняет старый owner.
    // На prepared listener ещё нет accept-loop или клиентов (либо они уже закрыты).
    if let Some(server) = prepared { state.pending_cleanup.push(server); }
    errors.extend(stop_local_resources(state, true, false));
    if crate::process::winws_scope() == crate::process::WinwsScope::BoundedDirectPorts {
        if let Err(error) = crate::process::stop_winws_for_apps() { errors.push(error); }
    }
    crate::app_capture::start_persisted_except(crate::channels::DPI);
    remember_error(state, errors.join("; "))
}

/// Start/restart с одинаковым listener: он не пересоздаётся и не теряет сессии.
/// При другом порте новый bind проверяется ДО остановки текущего runtime.
pub fn start(app: &tauri::AppHandle) -> Result<(), String> {
    let profile = selected_profile()?;
    start_with_port_and_profile(app, crate::channels::port_for_mode(DPI_CHANNEL_ID), &profile)
}

/// Legacy-команда передаёт уже выбранный профиль, но DPI сохраняет единый owner.
pub fn start_with_profile(app: &tauri::AppHandle, profile: &str) -> Result<(), String> {
    let profile = profile.trim();
    if profile.is_empty() {
        return Err("Выбери DPI-профиль в настройках, затем включай канал DPI".into());
    }
    start_with_port_and_profile(app, crate::channels::port_for_mode(DPI_CHANNEL_ID), profile)
}

fn start_with_port(app: &tauri::AppHandle, port: u16) -> Result<(), String> {
    let profile = selected_profile()?;
    start_with_port_and_profile(app, port, &profile)
}

fn start_with_port_and_profile(
    app: &tauri::AppHandle, port: u16, profile: &str,
) -> Result<(), String> {
    crate::channels::validate_port(crate::channels::DPI, port)?;
    let mut state = runtime()?;
    let previous = live_metadata(&state);
    let reuse = can_reuse(&state.server, port);
    state.phase = DpiPhase::Starting;
    state.last_error = None;
    state.bound_port = None;
    state.socks_address = None;
    let mut prepared = if reuse { None } else {
        let new_server = DohResolver::new().map(Arc::new)
            .and_then(|resolver| DpiSocksServer::bind(port, resolver));
        match new_server {
            Ok(server) => Some(server),
            Err(error) => {
                let scoped_process_live = crate::process::winws_scope() == crate::process::WinwsScope::BoundedDirectPorts
                    && crate::process::is_winws_for_apps_running();
                if restore_previous_running_after_bind_error(
                    &mut state, previous, error.clone(), scoped_process_live,
                ) {
                    return Err(error);
                }
                return Err(remember_error(&mut state, error));
            }
        }
    };
    let resource_errors = stop_local_resources(&mut state, false, reuse);
    if !resource_errors.is_empty() {
        let error = format!("прежние DPI-сессии не остановлены: {}", resource_errors.join("; "));
        return Err(clean_failed_start(&mut state, prepared, error));
    }

    let started = crate::process::start_winws_for_apps(app, profile);
    crate::app_capture::start_persisted_except(crate::channels::DPI);
    if let Err(error) = started {
        return Err(clean_failed_start(&mut state, prepared, error));
    }
    if !crate::process::is_winws_for_apps_running() {
        return Err(clean_failed_start(
            &mut state, prepared, "scoped winws не подтверждён после запуска".into(),
        ));
    }

    if let Some(new_server) = prepared.take() {
        if let Err(error) = new_server.start_accept() {
            return Err(clean_failed_start(&mut state, Some(new_server), error));
        }
        if !new_server.is_alive() {
            let error = new_server.fatal_error()
                .unwrap_or_else(|| "SOCKS5 accept-loop не запущен".into());
            return Err(clean_failed_start(&mut state, Some(new_server), error));
        }
        state.server = Some(new_server.clone());
        state.resolver = new_server.resolver_label().to_string();
    } else {
        // Reuse проверен выше; не открываем второй listener на том же порту.
        state.server = state.server.clone().filter(|server| server.is_alive());
        if state.server.is_none() {
            return Err(clean_failed_start(
                &mut state, None, "прежний SOCKS5 listener завершился перед commit".into(),
            ));
        }
    }
    if crate::channels::intercept_enabled(crate::channels::DPI) {
        if let Err(error) = crate::app_capture::start_channel(crate::channels::DPI) {
            return Err(clean_failed_start(&mut state, prepared, error));
        }
    }
    let server = state.server.clone().expect("живой listener установлен");
    if !server.is_alive() {
        return Err(clean_failed_start(
            &mut state, prepared,
            server.fatal_error().unwrap_or_else(|| "accept-loop завершён".into()),
        ));
    }
    state.bound_port = Some(server.bound_port());
    state.socks_address = Some(format!("socks5://{}", server.bound()));
    state.phase = DpiPhase::Running;
    state.last_error = None;
    Ok(())
}

/// Меняем persisted port только после успешного live reconfigure. Ошибка bind
/// или winws не оставляет UI новый configured port без соответствующего listener.
pub fn set_port(app: &tauri::AppHandle, port: u16) -> Result<serde_json::Value, String> {
    let _config_tx = crate::channels::channel_config_tx()?;
    let previous_port = crate::channels::port_for_mode(DPI_CHANNEL_ID);
    if !crate::channels::enabled(crate::channels::DPI) {
        return crate::channels::set_port_dpi_locked(port);
    }
    start_with_port(app, port)?;
    match crate::channels::set_port_dpi_locked(port) {
        Ok(state) => Ok(state),
        Err(save_error) => {
            let message = format!("Порт {} не сохранён: {}", port, save_error);
            match start_with_port(app, previous_port) {
                Ok(()) => Err(format!(
                    "{}; прежний listener на порту {} восстановлен", message, previous_port,
                )),
                Err(rollback_error) => {
                    let cleanup = match stop(app) {
                        Ok(()) => "; ресурсы DPI остановлены".to_string(),
                        Err(error) => format!("; полная остановка DPI не удалась: {}", error),
                    };
                    Err(format!(
                        "{}; откат на {} не удался: {}{}",
                        message, previous_port, rollback_error, cleanup,
                    ))
                }
            }
        }
    }
}

pub fn stop(_app: &tauri::AppHandle) -> Result<(), String> {
    stop_inner(true)
}

pub fn shutdown_for_exit() {
    // Приложение закрывается: восстанавливать listeners остальных программ нельзя.
    if let Err(error) = stop_inner(false) {
        log::warn!("[DPI] shutdown: {}", error);
    }
}

fn stop_inner(restore_others: bool) -> Result<(), String> {
    let mut state = runtime()?;
    state.phase = DpiPhase::Stopping;
    let mut errors = stop_local_resources(&mut state, true, false);
    if crate::process::winws_scope() == crate::process::WinwsScope::BoundedDirectPorts {
        if let Err(error) = crate::process::stop_winws_for_apps() { errors.push(error); }
    }
    if restore_others { crate::app_capture::start_persisted_except(crate::channels::DPI); }
    state.bound_port = None;
    state.socks_address = None;
    if errors.is_empty() {
        state.phase = DpiPhase::Disabled;
        state.server = None;
        state.resolver.clear();
        state.last_error = None;
        Ok(())
    } else {
        Err(remember_error(&mut state, errors.join("; ")))
    }
}

pub fn owns_transport() -> bool {
    match DPI_RUNTIME.lock() {
        Ok(state) => state.phase != DpiPhase::Disabled || state.server.is_some()
            || crate::process::is_winws_for_apps_running(),
        // Нельзя переключить legacy global scope, если состояние owner нечитаемо.
        Err(_) => true,
    }
}

pub fn live_endpoint() -> Result<SocketAddr, String> {
    let state = runtime()?;
    if state.phase != DpiPhase::Running || !crate::process::is_winws_for_apps_running() {
        return Err(state.last_error.clone()
            .unwrap_or_else(|| "DPI SOCKS5 listener не запущен".into()));
    }
    let server = state.server.as_ref().ok_or_else(|| "DPI server owner отсутствует".to_string())?;
    if !server.is_alive() {
        return Err(server.fatal_error().unwrap_or_else(|| "DPI accept-loop завершён".into()));
    }
    Ok(server.bound())
}

#[cfg(test)]
#[path = "dpi_channel_tests.rs"]
mod dpi_channel_tests;

pub fn status_json() -> serde_json::Value {
    let configured_port = crate::channels::port_for_mode(DPI_CHANNEL_ID);
    let mut state = match runtime() {
        Ok(state) => state,
        Err(error) => return serde_json::json!({
            "enabled": crate::channels::enabled(crate::channels::DPI),
            "running": false, "phase": "error", "configured_port": configured_port,
            "last_error": error, "pac_supported": false,
            "transparent": { "experimental": true, "verified": false },
        }),
    };
    let winws_scoped = crate::process::is_winws_for_apps_running();
    let server_live = state.server.as_ref().is_some_and(|server| server.is_alive());
    let running = state.phase == DpiPhase::Running && server_live && winws_scoped;
    if state.phase == DpiPhase::Running && !running {
        let error = state.server.as_ref().and_then(|server| server.fatal_error())
            .unwrap_or_else(|| "listener или собственный scoped winws завершён".into());
        remember_error(&mut state, error);
    }
    let stats = state.server.as_ref().map(|server| server.session_stats());
    serde_json::json!({
        "enabled": crate::channels::enabled(crate::channels::DPI),
        "running": running,
        "phase": state.phase,
        "configured_port": configured_port,
        "bound_port": if running { state.bound_port } else { None },
        "socks_address": if running { state.socks_address.clone() } else { None },
        "resolver": state.resolver,
        "last_error": state.last_error,
        "sessions": { "tcp": stats.map_or(0, |stats| stats.tcp), "udp": stats.map_or(0, |stats| stats.udp) },
        "transparent": {
            "enabled": crate::channels::intercept_enabled(crate::channels::DPI),
            "winws_scoped": winws_scoped,
            "experimental": true,
            "verified": false,
        },
        "supported_commands": ["connect", "udp_associate"],
        "pac_supported": false,
    })
}

pub fn start_capture(app: &tauri::AppHandle) -> Result<bool, String> {
    start(app)?;
    Ok(crate::channels::intercept_enabled(crate::channels::DPI))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dpi_socks_resolver::DomainResolver;
    use std::net::Ipv4Addr;

    struct TestResolver;
    impl DomainResolver for TestResolver {
        fn resolve_ipv4(&self, _host: &str) -> Result<Vec<Ipv4Addr>, String> { Ok(vec![Ipv4Addr::LOCALHOST]) }
        fn label(&self) -> &'static str { "fake_loopback" }
    }

    #[test]
    fn same_live_listener_is_reused_and_dead_one_is_not() {
        let server = DpiSocksServer::start_test(Arc::new(TestResolver)).expect("loopback server");
        let mut state = DpiRuntime { server: Some(server.clone()), ..DpiRuntime::default() };
        assert!(can_reuse(&state.server, server.bound_port()));
        assert!(stop_local_resources(&mut state, false, true).is_empty());
        assert!(state.server.as_ref().is_some_and(|kept| Arc::ptr_eq(kept, &server)));
        assert!(server.is_alive(), "reuse не останавливает accept-loop");
        let other_port = if server.bound_port() == u16::MAX { server.bound_port() - 1 } else { server.bound_port() + 1 };
        assert!(!can_reuse(&state.server, other_port));
        assert!(stop_local_resources(&mut state, false, false).is_empty());
        assert!(state.server.is_none());
        assert!(!server.is_alive(), "новый порт требует остановки старого listener");
        crate::dpi_direct::release_source_port_pool().expect("pool released");
        let state = DpiRuntime::default();
        assert_eq!(state.phase, DpiPhase::Disabled);
        assert!(state.bound_port.is_none());
        assert!(state.socks_address.is_none());
    }

    #[test]
    fn dpi_id_and_name_stable() {
        assert_eq!(DPI_CHANNEL_ID, "__dpi__");
        assert!(DPI_CHANNEL_NAME.contains("DPI"));
    }
}
