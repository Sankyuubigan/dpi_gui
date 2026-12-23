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
    StopFailed,
    Error,
}

// Обходной импорт Emitter для restore_on_startup (лог в фронт при фейле).
use tauri::Emitter as _DpiEmitterTrait;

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
    stop_error: Option<String>,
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
    stop_error: None,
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

/// Покрывает ли активный DPI-профиль конкретный домен. DPI-обход — не
/// универсальный туннель: вне hostlist профиля winws не вмешивается.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpiHostCoverage {
    /// Профиль без hostlist — desync применяется ко всему scoped-трафику.
    Global,
    /// Домен в hostlist и не исключён.
    Matched,
    /// Hostlist используется, но домен не входит в него или исключён.
    NotCovered,
    /// Не удалось достоверно определить покрытие (fail-closed).
    Unknown,
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[derive(Debug, Clone)]
struct HostlineRule {
    pattern: String,
    strict: bool,
}

impl HostlineRule {
    /// Точная семантика `hostlist.c`: комментарии — только если первый
    /// символ строки `#`, `;` или `/`; пробелы не обрезаются; `^` снимается
    /// и включает strict-match (только точный хост, без поддоменов).
    fn parse(raw: &str) -> Option<Self> {
        let line = raw.trim_end_matches(['\r', '\n']);
        if line.is_empty() || matches!(line.as_bytes()[0], b'#' | b';' | b'/') {
            return None;
        }
        let (strict, rest) = match line.strip_prefix('^') {
            Some(rest) => (true, rest),
            None => (false, line),
        };
        if rest.is_empty() {
            return None;
        }
        Some(Self {
            pattern: rest.to_ascii_lowercase(),
            strict,
        })
    }

    /// Семантика zapret hostlist: обычная строка матчит хост и его
    /// поддомены, `^` — только точное совпадение.
    fn matches(&self, host: &str) -> bool {
        if self.strict {
            host == self.pattern
        } else {
            host == self.pattern || host.ends_with(&format!(".{}", self.pattern))
        }
    }
}

fn parse_domain_list(value: &str, out: &mut Vec<HostlineRule>) {
    for item in value.split(',') {
        if let Some(rule) = HostlineRule::parse(item) {
            out.push(rule);
        }
    }
}

fn read_hostlist_file(path: &str, out: &mut Vec<HostlineRule>) -> Result<(), ()> {
    let mut target = std::path::PathBuf::from(path);
    if !target.is_absolute() && !target.exists() {
        target = crate::config::get_app_dir().join(&target);
    }
    let text = std::fs::read_to_string(&target).map_err(|_| ())?;
    for line in text.lines() {
        if let Some(rule) = HostlineRule::parse(line) {
            out.push(rule);
        }
    }
    Ok(())
}

/// Чистое ядро покрытия по уже разрешённым аргументам winws (AppPorts):
/// читает `--hostlist`/`--hostlist-exclude` (файлы и списки доменов).
/// Отсутствие hostlist-аргументов означает Global; отсутствующий/нечитаемый
/// файл — Unknown (лучше не использовать DPI, чем соврать).
pub(crate) fn dpi_host_coverage_from_args(host: &str, args: &[String]) -> DpiHostCoverage {
    let host = normalize_host(host);
    if host.is_empty() {
        return DpiHostCoverage::Unknown;
    }
    let mut include_args = false;
    let mut includes: Vec<HostlineRule> = Vec::new();
    let mut excludes: Vec<HostlineRule> = Vec::new();
    for arg in args {
        if let Some(value) = arg.strip_prefix("--hostlist-domains=") {
            include_args = true;
            parse_domain_list(value, &mut includes);
        } else if let Some(value) = arg.strip_prefix("--hostlist-exclude-domains=") {
            parse_domain_list(value, &mut excludes);
        } else if let Some(value) = arg.strip_prefix("--hostlist=") {
            include_args = true;
            if read_hostlist_file(value, &mut includes).is_err() {
                return DpiHostCoverage::Unknown;
            }
        } else if let Some(value) = arg.strip_prefix("--hostlist-exclude=") {
            if read_hostlist_file(value, &mut excludes).is_err() {
                return DpiHostCoverage::Unknown;
            }
        }
    }
    // Нет hostlist-ограничения (или фактически пустой include-набор —
    // winws считает пустую коллекцию «пропускать всё») → покрытие глобальное.
    if !include_args || includes.is_empty() {
        return DpiHostCoverage::Global;
    }
    if excludes.iter().any(|rule| rule.matches(&host)) {
        return DpiHostCoverage::NotCovered;
    }
    if includes.iter().any(|rule| rule.matches(&host)) {
        return DpiHostCoverage::Matched;
    }
    DpiHostCoverage::NotCovered
}

/// Покрытие домена активным выбранным DPI-профилем. Ошибки чтения профиля
/// или конфига — честный Unknown (fail-closed).
pub fn dpi_host_coverage(host: &str) -> DpiHostCoverage {
    let host = normalize_host(host);
    if host.is_empty() {
        return DpiHostCoverage::Unknown;
    }
    let profile_name = match selected_profile() {
        Ok(name) => name,
        Err(_) => return DpiHostCoverage::Unknown,
    };
    let profiles = match crate::config::read_profiles() {
        Ok(profiles) => profiles,
        Err(_) => return DpiHostCoverage::Unknown,
    };
    let Some(profile) = profiles
        .iter()
        .find(|p| p.get("name").and_then(|v| v.as_str()) == Some(profile_name.as_str()))
    else {
        return DpiHostCoverage::Unknown;
    };
    match crate::process::resolve_dpi_profile_args(profile) {
        Ok(args) => dpi_host_coverage_from_args(&host, &args),
        Err(_) => DpiHostCoverage::Unknown,
    }
}

fn remember_error(state: &mut DpiRuntime, error: String) -> String {
    state.phase = DpiPhase::Error;
    state.bound_port = None;
    state.socks_address = None;
    state.last_error = Some(error.clone());
    error
}

/// Stop не завершился чисто: фаза StopFailed, bound/address скрыты, причина
/// одновременно в last_error (общая диагностика) и stop_error (UI «Ошибка
/// выключения»). Сервер НЕ выбрасывается — повторный stop дожмёт его handles.
fn remember_stop_failed(state: &mut DpiRuntime, error: String) -> String {
    state.phase = DpiPhase::StopFailed;
    state.bound_port = None;
    state.socks_address = None;
    state.last_error = Some(error.clone());
    state.stop_error = Some(error.clone());
    error
}

/// Живые relay-воркеры DPI capture (12-ответ): pending_registration или
/// ещё не завершённый drain. None = capture-state отсутствует (чисто).
fn pending_dpi_workers() -> usize {
    crate::app_capture::state_for(crate::channels::DPI)
        .map(|state| state.pending_relay_workers())
        .unwrap_or(0)
}

/// Автоповтор незавершённого stop на командной границе (12-ответ, отклонённая
/// альтернатива — из status_json: self-deadlock под CHANNEL_CONFIG_TX).
/// Зовётся из channels::state()/enable() ДО взятия config lock. Идемпотентно:
/// при phase != StopFailed — no-op; ошибки только в лог, состояние честно
/// остаётся StopFailed до чистой остановки.
pub fn reconcile_stop_failed() {
    let failed = DPI_RUNTIME.lock().map(|state| state.phase == DpiPhase::StopFailed).unwrap_or(false);
    if !failed { return; }
    match stop_inner(true) {
        Ok(()) => log::info!("[DPI] reconcile: отложенный stop завершён чисто"),
        Err(error) => log::warn!("[DPI] reconcile: stop всё ещё не завершён: {}", error),
    }
}

/// Одна кнопка «Выключить» DPI (14.12.26): первый stop часто упирается в
/// гонку завершения — accept-join окно 250 мс при живом трафике и ещё живой
/// UDP lease на момент проверки пула (лог 10:46/10:47). Раньше пользователь
/// жал второй клик «Отключить». Здесь идемпотентный stop дожимается
/// bounded-циклом в рамках ОДНОГО вызова: только чистый результат считается
/// успешным выключением; к дедлайну — честная последняя ошибка, фаза
/// остаётся StopFailed (повторный клик/статус-reconcile дожму́т снова).
pub fn stop_bounded() -> Result<(), String> {
    stop_bounded_with(&mut || stop_inner(true))
}

/// Bounded-цикл одного клика: ВАЖНО — замыкание НЕ должно удерживать
/// DPI_RUNTIME guard между попытками (stop_inner берёт его сам на попытку).
fn stop_bounded_with(stop: &mut dyn FnMut() -> Result<(), String>) -> Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        match stop() {
            Ok(()) => {
                if attempts > 1 {
                    log::info!("[DPI] stop завершён чисто после {} попыток в рамках одного клика", attempts);
                }
                return Ok(());
            }
            Err(error) => {
                if std::time::Instant::now() >= deadline {
                    return Err(error);
                }
                log::debug!("[DPI] stop попытка {} не завершена, повторяем в bounded-цикле: {}", attempts, error);
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
        }
    }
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
    // Capture-stop — единственный раз и только здесь (12-ответ Q5, дубль в
    // process::stop_winws_for_apps_locked убран). Недожившие workers —
    // честная ошибка в stop_failed, а не молчаливое продолжение к release.
    if let Err(error) = crate::app_capture::stop_channel(crate::channels::DPI) {
        errors.push(error);
    }
    errors.extend(stop_servers_from_runtime(state, preserve_server, &mut |server| server.stop()));
    // Release пула — ТОЛЬКО при pending=0 и leases (0,0) (12-ответ): иначе
    // порт ушёл бы из-под живого lease. Guard внутри release_source_port_pool
    // остаётся вторым эшелоном; здесь — честная причина отказа в ошибке.
    let pending = pending_dpi_workers();
    let leases = crate::dpi_direct::active_leases();
    if release_pool && pending == 0 && leases == (0, 0) {
        if let Err(error) = crate::dpi_direct::release_source_port_pool() {
            errors.push(error);
        }
    } else if release_pool {
        errors.push(format!(
            "DPI-пул не освобождён: ещё занято pending_workers={} TCP/UDP lease {}/{}; повторите stop",
            pending, leases.0, leases.1,
        ));
    }
    if !errors.is_empty() {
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

#[allow(dead_code)]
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

/// Движок профиля DPI из profiles.json (ССОТ — WinwsEngine::from_profile;
/// неизвестное значение engine = честная ошибка).
fn profile_engine(profile: &str) -> Result<crate::winws_engine::WinwsEngine, String> {
    let profiles = crate::config::read_profiles().map_err(|e| e.to_string())?;
    let p = profiles
        .iter()
        .find(|p| p["name"] == profile)
        .ok_or_else(|| format!("Профиль DPI «{}» не найден", profile))?;
    crate::winws_engine::WinwsEngine::from_profile(p)
        .map_err(|e| format!("Профиль «{}»: {}", profile, e))
}

/// Запись профиля DPI в live_state (09): усыновление scoped-winws сохраняет
/// имя профиля и движок, чтобы restore_on_startup поднял listener без
/// пересоздания процесса обхода. Пишем ФАКТИЧЕСКИЙ владелец процесса
/// (owned profile/engine), а не желаемый — иначе live_state лгал бы при
/// усыновлении старого процесса с другим профилем.
fn record_dpi_livewinws(profile: &str) {
    let (pid, ct) = crate::process::owned_winws();
    if pid == 0 {
        return;
    }
    let owned_profile = crate::process::owned_winws_profile();
    let actual_profile = if owned_profile.is_empty() { profile } else { owned_profile.as_str() };
    crate::proc_own::record_winws(
        "bounded_direct_ports",
        actual_profile,
        crate::process::owned_winws_engine(),
        pid,
        ct,
    );
}

/// Start/restart с одинаковым listener: он не пересоздаётся и не теряет сессии.
/// При другом порте новый bind проверяется ДО остановки текущего runtime.
pub fn start(app: &tauri::AppHandle) -> Result<(), String> {
    let profile = selected_profile()?;
    start_with_port_and_profile(app, crate::channels::port_for_mode(DPI_CHANNEL_ID), &profile, "start")
}

/// Legacy-команда передаёт уже выбранный профиль, но DPI сохраняет единый owner.
pub fn start_with_profile(app: &tauri::AppHandle, profile: &str) -> Result<(), String> {
    let profile = profile.trim();
    if profile.is_empty() {
        return Err("Выбери DPI-профиль в настройках, затем включай канал DPI".into());
    }
    start_with_port_and_profile(app, crate::channels::port_for_mode(DPI_CHANNEL_ID), profile, "start")
}

fn start_with_port(app: &tauri::AppHandle, port: u16) -> Result<(), String> {
    let profile = selected_profile()?;
    start_with_port_and_profile(app, port, &profile, "set_port")
}

fn start_with_port_and_profile(
    app: &tauri::AppHandle, port: u16, profile: &str, caller: &str,
) -> Result<(), String> {
    crate::channels::validate_port(crate::channels::DPI, port)?;
    // Движок целевого профиля проверяем ДО любых изменений listener/процесса:
    // неизвестный engine — честный отказ, а не запуск старого winws.exe.
    let target_engine = profile_engine(profile)?;
    let mut state = runtime()?;
    if state.phase == DpiPhase::StopFailed {
        // Предыдущий stop не завершён: сначала дожмём его (идемпотентно),
        // иначе новый start поверх живых handles даст ложную гонку (12-ответ).
        let errors = stop_local_resources(&mut state, true, false);
        if !errors.is_empty() {
            let joined = errors.join("; ");
            return Err(remember_stop_failed(&mut state, format!(
                "предыдущий stop DPI не завершён, старт отложен: {}", joined,
            )));
        }
        state.server = None;
        state.resolver.clear();
        state.stop_error = None;
    }
    let previous = live_metadata(&state);
    let reuse = can_reuse(&state.server, port);
    state.phase = DpiPhase::Starting;
    state.last_error = None;
    state.stop_error = None;
    state.bound_port = None;
    state.socks_address = None;
    if !reuse {
        let owns_same_port = state.server.as_ref().is_some_and(|s| s.bound_port() == port)
            || state.pending_cleanup.iter().any(|s| s.bound_port() == port);
        if owns_same_port {
            // Собственный stale/pending listener ОБЯЗАТЕЛЬНО до stop + join до bind:
            // bind-first на том же порту конфликтовал бы с самим собой (10048).
            let errors = stop_local_resources(&mut state, false, false);
            if !errors.is_empty() {
                return Err(remember_error(&mut state,
                    format!("прежний DPI listener на то же порт {} не освобождён: {}", port, errors.join("; "))));
            }
        }
    }
    let mut prepared = if reuse { None } else {
        let resolver = match DohResolver::new().map(Arc::new) {
            Ok(resolver) => resolver,
            Err(error) => return Err(remember_error(&mut state, error)),
        };
        let mut bind_error = None;
        let mut new_server = None;
        for attempt in 0..4 {
            match DpiSocksServer::bind(port, resolver.clone()) {
                Ok(server) => { new_server = Some(server); break; }
                Err(error) => {
                    let addr_in_use = error.contains("os error 10048");
                    bind_error = Some(error);
                    if !addr_in_use || attempt == 3 { break; }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
        }
        if let Some(server) = new_server {
            Some(server)
        } else {
            let error = bind_error.unwrap_or_else(|| "DPI SOCKS5 bind не выполнен".to_string());
            let error = if error.contains("os error 10048") {
                let owner = crate::process_owner::find_tcp_listen_owner(port)
                    .map(|(pid, name)| format!("owner_pid={} owner_exe={}", pid, name))
                    .unwrap_or_else(|| "owner не найден в TCP LISTEN-таблице".to_string());
                format!("{}; caller={} phase=Starting can_reuse={} {}", error, caller, reuse, owner)
            } else { error };
            let scoped_process_live = crate::process::winws_scope()
                == crate::process::WinwsScope::BoundedDirectPorts
                && crate::process::is_winws_for_apps_running();
            if restore_previous_running_after_bind_error(
                &mut state, previous, error.clone(), scoped_process_live,
            ) {
                return Err(error);
            }
            return Err(remember_error(&mut state, error));
        }
    };
    let resource_errors = stop_local_resources(&mut state, false, reuse);
    if !resource_errors.is_empty() {
        let error = format!("прежние DPI-сессии не остановлены: {}", resource_errors.join("; "));
        return Err(clean_failed_start(&mut state, prepared, error));
    }

    // Усыновлённый scoped-winws (09): живой обход НЕ пересоздаём — только
    // поднимаем в-процес­сные сокеты (7903 + pool) поверх него. Но только
    // если цель совпадает с живым процессом (движок И профиль) или это
    // restore: смена профиля на живом DPI-канале обязана перезапустить
    // процесс (иначе под новым именем работал бы старый движок/стратегия).
    let same_live_target = crate::process::owned_winws_engine() == target_engine
        && crate::process::owned_winws_profile() == profile;
    let adopted_scoped = crate::process::winws_scope() == crate::process::WinwsScope::BoundedDirectPorts
        && crate::process::is_winws_for_apps_running()
        && (caller == "restore" || same_live_target);
    let started = if adopted_scoped {
        crate::dpi_direct::ensure_source_port_pool().map_err(|e| e)?;
        log::info!(
            "[DPI] reuse усыновлённого scoped {} (процесс не пересоздаётся, caller={})",
            crate::process::owned_winws_engine().exe_name(),
            caller
        );
        Ok("scoped winws усыновлён".to_string())
    } else {
        crate::process::start_winws_for_apps(app, profile)
    };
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
    // live_state (09): профиль усыновлённого/запущенного scoped winws —
    // следующая GUI поднимет 7903 поверх него без пересоздания процесса.
    record_dpi_livewinws(profile);
    if crate::channels::intercept_enabled(crate::channels::DPI) {
        if let Err(error) = crate::app_capture::start_channel(crate::channels::DPI) {
            if adopted_scoped {
                // Усыновлённый (не нами запущенный) обход не рвём из-за сбоя
                // in-process перехвата: winws жив и обслуживает scoped-пул,
                // SOCKS5 7903 слушает. Прежний путь clean_failed_start звал
                // stop_winws_for_apps и клал рабочий обход (кейс 21.12.26:
                // WinDivertOpen 433 сразу после жёстко убитой прошлой GUI).
                let message = format!(
                    "перехват программ не включён (обход и SOCKS5 работают): {}", error,
                );
                state.last_error = Some(message.clone());
                log::warn!("[DPI] {}", message);
                return Err(message);
            }
            return Err(clean_failed_start(&mut state, prepared, error));
        }
    }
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

/// Штатное закрытие окна (09-ответ Блок 1.1): гасим ТОЛЬКО внутрипроцессные
/// ресурсы DPI (listener 7903, пул портов, capture) — процесс scoped winws
/// НЕ убиваем и `sc stop WinDivert` не вызываем: обход переживёт GUI, а
/// следующая GUI усыновит его при старте. Явное «Выключить» DPI-канала —
/// `stop()` (stop_inner убивает scoped winws по (pid, ct)).
pub fn shutdown_in_process_for_exit() {
    let mut state = match runtime() {
        Ok(s) => s,
        Err(error) => {
            log::warn!("[DPI] shutdown-in-process: {}", error);
            return;
        }
    };
    state.phase = DpiPhase::Stopping;
    let errors = stop_local_resources(&mut state, true, false);
    state.bound_port = None;
    state.socks_address = None;
    if !errors.is_empty() {
        // Процесс выходит: честно StopFailed, а не ложный Disabled поверх
        // ещё живых handles (следующая GUI увидит причину при старте).
        let joined = errors.join("; ");
        log::warn!("[DPI] shutdown-in-process (winws оставлен): {}", joined);
        state.phase = DpiPhase::StopFailed;
        state.last_error = Some(joined.clone());
        state.stop_error = Some(joined);
        return;
    }
    state.phase = DpiPhase::Disabled;
    state.server = None;
    state.resolver.clear();
    state.stop_error = None;
    // last_error не трогаем: следующий старт его сбросит/перезапишет.
}

/// Восстановление DPI после старта GUI (09-ответ Блок 1.3 шаг 6):
/// - channels.json enabled(DPI)=true → `start(app)` (reuse усыновлённого
///   scoped winws: поднимаются только 7903/pool/capture);
/// - enabled=false, но усыновлён BoundedDirectPorts winws → его в-процес­сный
///   пул уже закрыт выходом прошлой GUI: гасим неиспользуемый scoped winws
///   честным stop_winws_for_apps + warn-лог.
pub fn restore_on_startup(app: &tauri::AppHandle) {
    let enabled = crate::channels::enabled(crate::channels::DPI);
    if enabled {
        let profile = match selected_profile() {
            Ok(p) => p,
            Err(error) => {
                log::warn!("[DPI] restore_on_startup: профиль недоступен: {}", error);
                return;
            }
        };
        if let Err(error) = start_with_port_and_profile(
            app,
            crate::channels::port_for_mode(DPI_CHANNEL_ID),
            &profile,
            "restore",
        ) {
            log::warn!("[DPI] restore_on_startup не поднял канал: {}", error);
            let _ = app.emit(
                "log",
                format!("[DPI] не удалось восстановить включённый канал при старте: {}", error),
            );
        } else {
            record_dpi_livewinws(&profile);
            // Стабильность DPI (Этап 4): усыновлённый канал тоже наблюдаем.
            crate::stability::start_prober(app, crate::channels::DPI);
            log::info!("[DPI] включённый канал восстановлен при старте (профиль «{}»)", profile);
        }
        return;
    }
    if crate::process::winws_scope() == crate::process::WinwsScope::BoundedDirectPorts
        && crate::process::owned_winws().0 != 0
    {
        log::warn!("[DPI] усыновлён scoped winws при выключенном канале — гашу неиспользуемый обход");
        if let Err(error) = crate::process::stop_winws_for_apps() {
            log::warn!("[DPI] scoped stop при restore не удался: {}", error);
        }
    }
}

/// Имя сохранено для совместимости вызовов; при закрытии окна main.rs
/// зовёт `shutdown_in_process_for_exit` (winws НЕ убивается, 09 Блок 1.1).
/// Этот путь — явный останов всего DPI (spawn-стоп scoped winws).
#[allow(dead_code)]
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
    if errors.is_empty() {
        // Только чистый stop: остальные каналы можно поднимать обратно.
        if restore_others { crate::app_capture::start_persisted_except(crate::channels::DPI); }
        state.bound_port = None;
        state.socks_address = None;
        state.phase = DpiPhase::Disabled;
        state.server = None;
        state.resolver.clear();
        state.last_error = None;
        state.stop_error = None;
        Ok(())
    } else {
        let error = errors.join("; ");
        Err(remember_stop_failed(&mut state, error))
    }
}

/// Канал РЕАЛЬНО владеет транспортом: фаза Running И живой server ИЛИ живой
/// scoped winws. Фазы Error/StopFailed владением НЕ считаются (спец 22.12.26):
/// `clean_failed_start` всегда ставит Error, а старое `phase != Disabled`
/// оставляло «включённым» мёртвый канал навсегда — channels::enable глотал
/// любую ошибку старта и писал enabled=true (главный баг логов jura-).
pub fn owns_transport() -> bool {
    match DPI_RUNTIME.lock() {
        Ok(state) => {
            state.phase == DpiPhase::Running
                && (state.server.as_ref().is_some_and(|server| server.is_alive())
                    || crate::process::is_winws_for_apps_running())
        }
        // Отравлённый лок — не доказательство жизни: честно «не владеет».
        Err(_) => false,
    }
}

/// У канала остались незачищенные ресурсы (Starting/Running/Stopping/
/// StopFailed, живой server или pending-cleanup) — блокирует тесты, но НЕ
/// даёт каналу считаться «включённым» после провалившегося старта.
pub fn has_pending_resources() -> bool {
    match DPI_RUNTIME.lock() {
        Ok(state) => {
            matches!(
                state.phase,
                DpiPhase::Starting | DpiPhase::Running | DpiPhase::Stopping | DpiPhase::StopFailed
            ) || state.server.is_some()
                || !state.pending_cleanup.is_empty()
        }
        Err(_) => false,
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
    let (tcp_leases, udp_leases) = crate::dpi_direct::active_leases();
    serde_json::json!({
        "enabled": crate::channels::enabled(crate::channels::DPI),
        "running": running,
        "phase": state.phase,
        "configured_port": configured_port,
        "bound_port": if running { state.bound_port } else { None },
        "socks_address": if running { state.socks_address.clone() } else { None },
        "resolver": state.resolver,
        "last_error": state.last_error,
        "stop_error": state.stop_error,
        "active_leases": { "tcp": tcp_leases, "udp": udp_leases },
        "pending_workers": pending_dpi_workers(),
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
    fn stopped_listener_releases_socket_for_immediate_port_rebind() {
        let resolver: Arc<dyn DomainResolver> = Arc::new(TestResolver);
        let server = DpiSocksServer::start_test(resolver).expect("loopback server");
        let port = server.bound_port();
        server.stop().expect("clean stop");
        let rebound = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .expect("accept-loop отпустил единственный listener; Arc ещё жив");
        drop(rebound);

        let replacement = DpiSocksServer::bind_at(
            (Ipv4Addr::LOCALHOST, port).into(), Arc::new(TestResolver), false,
        ).expect("DPI так же биндит освобождённый порт");
        replacement.stop().expect("prepared listener cleanup");
        let mut runtime = DpiRuntime { server: Some(server), ..DpiRuntime::default() };
        assert!(stop_local_resources(&mut runtime, false, false).is_empty());
        assert!(runtime.server.is_none());
        crate::dpi_direct::release_source_port_pool().expect("replacement pool released");
    }

    #[test]
    fn foreign_listener_occupies_port_until_closed_without_kills() {
        let foreign = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("foreign loopback fixture");
        let port = foreign.local_addr().expect("foreign port").port();
        let conflict = DpiSocksServer::bind_at(
            (Ipv4Addr::LOCALHOST, port).into(), Arc::new(TestResolver), false,
        );
        assert!(conflict.err().is_some_and(|error| error.contains("os error 10048")),
            "чужой listener должен оставаться AddrInUse, без подмены порта");
        let (pid, name) = crate::process_owner::find_tcp_listen_owner(port)
            .expect("PID+exe чужого listener в диагностике");
        assert_eq!(pid, std::process::id());
        assert!(!name.is_empty());
        drop(foreign);
    }

    #[test]
    fn dpi_id_and_name_stable() {
        assert_eq!(DPI_CHANNEL_ID, "__dpi__");
        assert!(DPI_CHANNEL_NAME.contains("DPI"));
    }
}
