//! Единый реестр долгих заданий (ответ спеца 22.12.26, Этап 3).
//!
//! Зачем (баг из логов jura- 22.12.26): циклы «Тест ВСЕХ профилей по домену»
//! и «Тест ВСЕХ профилей по Voice Call Discord» жили в `ProfilesSection.tsx`.
//! При смене вкладки `ChannelTab` размонтируется → локальный стейт/guard
//! теряются, UI прогона исчезает, а цикл продолжает работать в фоне; повторный
//! клик запускал ВТОРОЙ параллельный цикл → мгновенные 50×FAIL за 0 секунд.
//!
//! Теперь долгие прогоны выполняет бэкенд (`std::thread`), а UI — тонкая
//! проекция: `job_get_state` при mount + событие `"job_event"` (payload
//! `JobSnapshot`). Ремаунт вкладки безопасен: задание не прерывается, прогресс
//! и итог восстанавливаются из снимка. Одновременно активно не более одного
//! задания (`AppError::JobAlreadyRunning` на повторный старт).
//!
//! Инварианты (спец, Этап 3):
//! - блокирующие ошибки ресурса (`DpiChannelActive`, `AppCaptureActive`,
//!   `WinwsBusy`, `ForeignWinwsRunning`, `Cancelled`) прерывают цикл ЦЕЛИКОМ
//!   и НЕ записываются в `failed[]` профиля — иначе отказ бэкенда выглядел
//!   бы как «все 50 профилей не работают»;
//! - отмена своя у каждого задания (`Arc<AtomicBool>`), без глобального
//!   `cancel::reset` на каждом профиле; для прерывания текущей пробы
//!   дублируется в `cancel::PROFILE_TEST`/`cancel::DIAGNOSTICS`;
//! - паника рабочего потока не оставляет «вечно Running» — `catch_unwind`
//!   фиксирует `Failed` и гасит тест-стенд.

use crate::app_error::AppError;
use crate::process::WinwsRole;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    ProfileTestAll,
    VoiceAll,
    VoiceSoak,
    Diagnostics,
}

impl JobKind {
    pub fn name(self) -> &'static str {
        match self {
            JobKind::ProfileTestAll => "profile_test_all",
            JobKind::VoiceAll => "voice_all",
            JobKind::VoiceSoak => "voice_soak",
            JobKind::Diagnostics => "diagnostics",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Running,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobProgress {
    pub done: usize,
    pub total: usize,
    pub current: String,
    /// Для VoiceSoak (N/30 замера):
    pub sent: Option<usize>,
    pub received: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobSnapshot {
    pub id: u64,
    pub kind: JobKind,
    pub status: JobStatus,
    pub progress: JobProgress,
    pub started_at_ms: u64,
    pub finished_at_ms: Option<u64>,
    pub elapsed_secs: u64,
    pub error: Option<AppError>,
    /// Типизированная сводка (JSON по контракту конкретного kind).
    pub summary: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct JobRegistryView {
    pub active: Option<JobSnapshot>,
    pub last: HashMap<JobKind, JobSnapshot>,
}

struct ActiveJob {
    snapshot: JobSnapshot,
    cancel: Arc<AtomicBool>,
}

struct JobRegistryState {
    active: Option<ActiveJob>,
    last_by_kind: HashMap<JobKind, JobSnapshot>,
    next_id: u64,
}

static JOB_REGISTRY: std::sync::LazyLock<Mutex<JobRegistryState>> = std::sync::LazyLock::new(|| {
    Mutex::new(JobRegistryState {
        active: None,
        last_by_kind: HashMap::new(),
        next_id: 1,
    })
});

fn registry() -> std::sync::MutexGuard<'static, JobRegistryState> {
    JOB_REGISTRY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ===================== План задания (параметры из UI) =====================

enum JobPlan {
    ProfileTestAll {
        url: String,
        game_filter: bool,
        profiles: Vec<String>,
    },
    VoiceAll {
        profiles: Vec<String>,
    },
    VoiceSoak {
        profile: String,
        probes: u64,
    },
    Diagnostics {
        url: String,
        game_filter: bool,
    },
}

impl JobPlan {
    fn kind(&self) -> JobKind {
        match self {
            JobPlan::ProfileTestAll { .. } => JobKind::ProfileTestAll,
            JobPlan::VoiceAll { .. } => JobKind::VoiceAll,
            JobPlan::VoiceSoak { .. } => JobKind::VoiceSoak,
            JobPlan::Diagnostics { .. } => JobKind::Diagnostics,
        }
    }

    fn total(&self) -> usize {
        match self {
            JobPlan::ProfileTestAll { profiles, .. } => profiles.len(),
            JobPlan::VoiceAll { profiles } => profiles.len(),
            JobPlan::VoiceSoak { probes, .. } => *probes as usize,
            JobPlan::Diagnostics { .. } => 1,
        }
    }
}

fn profile_names() -> Result<Vec<String>, AppError> {
    let profiles = crate::config::read_profiles().map_err(|e| AppError::internal(e.to_string()))?;
    let names: Vec<String> = profiles
        .iter()
        .filter_map(|p| p.get("name").and_then(Value::as_str).map(String::from))
        .filter(|n| !n.trim().is_empty())
        .collect();
    if names.is_empty() {
        return Err(AppError::internal("список профилей пуст — добавьте профиль обхода"));
    }
    Ok(names)
}

fn parse_url_param(params: &Value) -> Result<String, AppError> {
    params
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .ok_or_else(|| AppError::internal("не указан домен для проверки"))
}

fn plan_from_params(kind: JobKind, params: &Value) -> Result<JobPlan, AppError> {
    match kind {
        JobKind::ProfileTestAll => Ok(JobPlan::ProfileTestAll {
            url: parse_url_param(params)?,
            game_filter: params.get("game_filter").and_then(Value::as_bool).unwrap_or(false),
            profiles: profile_names()?,
        }),
        JobKind::VoiceAll => Ok(JobPlan::VoiceAll {
            profiles: profile_names()?,
        }),
        JobKind::VoiceSoak => {
            let profile = params
                .get("profile")
                .or_else(|| params.get("profile_name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| AppError::internal("не указан профиль для замера голоса"))?
                .to_string();
            let probes = params
                .get("probes")
                .and_then(Value::as_u64)
                .unwrap_or(30)
                .clamp(1, 360);
            Ok(JobPlan::VoiceSoak { profile, probes })
        }
        JobKind::Diagnostics => Ok(JobPlan::Diagnostics {
            url: parse_url_param(params)?,
            game_filter: params.get("game_filter").and_then(Value::as_bool).unwrap_or(false),
        }),
    }
}

// ===================== Реестр (тестируемое ядро) =====================

fn register_job(kind: JobKind, total: usize) -> Result<(u64, Arc<AtomicBool>, JobSnapshot), AppError> {
    let mut st = registry();
    if let Some(active) = st.active.as_ref() {
        let running_kind = active.snapshot.kind.name();
        return Err(AppError::JobAlreadyRunning {
            job_id: active.snapshot.id,
            kind: running_kind.to_string(),
            message: format!(
                "{} уже выполняется (задание #{}) — дождитесь окончания или нажмите «Стоп»",
                running_kind, active.snapshot.id
            ),
        });
    }
    let id = st.next_id;
    st.next_id += 1;
    let cancel = Arc::new(AtomicBool::new(false));
    let snapshot = JobSnapshot {
        id,
        kind,
        status: JobStatus::Running,
        progress: JobProgress {
            done: 0,
            total,
            current: String::new(),
            sent: None,
            received: None,
        },
        started_at_ms: now_ms(),
        finished_at_ms: None,
        elapsed_secs: 0,
        error: None,
        summary: None,
    };
    st.active = Some(ActiveJob {
        snapshot: snapshot.clone(),
        cancel: cancel.clone(),
    });
    Ok((id, cancel, snapshot))
}

/// Идемпотентная заявка на отмену активного задания (и в его персональный
/// флаг, и в ключ прерывания текущей пробы).
pub(crate) fn request_cancel(kind: Option<JobKind>) -> bool {
    let target = {
        let st = registry();
        match st.active.as_ref() {
            Some(active) if kind.is_none() || kind == Some(active.snapshot.kind) => {
                active.cancel.store(true, Ordering::SeqCst);
                Some(active.snapshot.kind)
            }
            _ => None,
        }
    };
    match target {
        Some(JobKind::ProfileTestAll | JobKind::VoiceAll | JobKind::VoiceSoak) => {
            crate::cancel::cancel(crate::cancel::PROFILE_TEST);
        }
        Some(JobKind::Diagnostics) => {
            crate::cancel::cancel(crate::cancel::DIAGNOSTICS);
        }
        None => {}
    }
    target.is_some()
}

/// Фиксация завершения задания в реестре (без события — для тестов).
fn finish_job_state(
    id: u64,
    status: JobStatus,
    error: Option<AppError>,
    summary: Option<Value>,
) -> Option<JobSnapshot> {
    let mut st = registry();
    if !st.active.as_ref().is_some_and(|a| a.snapshot.id == id) {
        return None;
    }
    let active = st.active.take()?;
    let mut snap = active.snapshot;
    let now = now_ms();
    snap.status = status;
    snap.finished_at_ms = Some(now);
    snap.elapsed_secs = now.saturating_sub(snap.started_at_ms) / 1000;
    snap.error = error;
    snap.summary = summary;
    st.last_by_kind.insert(snap.kind, snap.clone());
    Some(snap)
}

fn finish_job(
    app: &AppHandle,
    id: u64,
    status: JobStatus,
    error: Option<AppError>,
    summary: Option<Value>,
) {
    if let Some(snap) = finish_job_state(id, status, error, summary) {
        let _ = app.emit("job_event", snap);
    }
}

/// Обновить прогресс активного задания и эмитить `job_event`.
pub(crate) fn emit_progress(app: &AppHandle, id: u64, f: impl FnOnce(&mut JobProgress)) {
    let snapshot = {
        let mut st = registry();
        let Some(active) = st.active.as_mut() else {
            return;
        };
        if active.snapshot.id != id {
            return;
        }
        f(&mut active.snapshot.progress);
        active.snapshot.elapsed_secs = now_ms().saturating_sub(active.snapshot.started_at_ms) / 1000;
        active.snapshot.clone()
    };
    let _ = app.emit("job_event", snapshot);
}

// ===================== Tauri-команды =====================

pub(crate) fn app_error_from_legacy(text: String) -> AppError {
    if text.starts_with(crate::process::DPI_CHANNEL_ACTIVE) {
        AppError::DpiChannelActive { message: text }
    } else if text.starts_with(crate::process::APP_CAPTURE_ACTIVE) {
        AppError::AppCaptureActive { message: text }
    } else if text.starts_with(crate::process::WINWS_BUSY) {
        let (owner, pid) = if crate::process::test_stand_running() {
            (WinwsRole::TestStand, crate::process::test_stand_owned().0)
        } else {
            (WinwsRole::LegacyHostlist, crate::process::owned_winws().0)
        };
        AppError::WinwsBusy { owner, pid, message: text }
    } else if text.starts_with(crate::process::FOREIGN_WINWS) {
        AppError::ForeignWinwsRunning { pid: 0, exe: String::new(), message: text }
    } else {
        AppError::Internal { message: text }
    }
}

#[tauri::command]
pub fn job_start(app: AppHandle, kind: JobKind, params: Option<Value>) -> Result<JobSnapshot, AppError> {
    let params = params.unwrap_or(Value::Null);
    let plan = plan_from_params(kind, &params)?;
    // Голосовым проходкам по профилям (тест-стенд на тест-пуле) разрешено
    // сосуществование с живым DPI-каналом ТОЛЬКО при подтверждённом
    // параллельном стенде; иначе — общий честный блокер.
    let parallel_voice =
        matches!(kind, JobKind::VoiceAll | JobKind::VoiceSoak) && crate::process::parallel_stand_confirmed();
    if !parallel_voice {
        if let Some(blocker) = crate::process::global_winws_blocker() {
            return Err(match blocker {
                crate::process::GlobalWinwsBlocker::DpiChannelActive => AppError::DpiChannelActive {
                    message: crate::process::global_winws_blocker_message(blocker),
                },
                crate::process::GlobalWinwsBlocker::AppCaptureActive => AppError::AppCaptureActive {
                    message: crate::process::global_winws_blocker_message(blocker),
                },
            });
        }
    }
    if crate::process::test_stand_running() {
        let (pid, _) = crate::process::test_stand_owned();
        return Err(AppError::WinwsBusy {
            owner: WinwsRole::TestStand,
            pid,
            message: format!("{}: тест-стенд уже запущен (PID {})", crate::process::WINWS_BUSY, pid),
        });
    }
    let (id, cancel, snapshot) = register_job(kind, plan.total())?;
    let _ = app.emit("job_event", snapshot.clone());
    let app_thread = app.clone();
    std::thread::spawn(move || run_job(app_thread, id, plan, cancel));
    Ok(snapshot)
}

#[tauri::command]
pub fn job_cancel(kind: Option<JobKind>) -> Result<bool, AppError> {
    Ok(request_cancel(kind))
}

#[tauri::command]
pub fn job_get_state() -> JobRegistryView {
    let st = registry();
    JobRegistryView {
        active: st.active.as_ref().map(|a| a.snapshot.clone()),
        last: st.last_by_kind.clone(),
    }
}

// ===================== Рабочий поток =====================

struct JobFinish {
    status: JobStatus,
    error: Option<AppError>,
    summary: Value,
}

fn run_job(app: AppHandle, id: u64, plan: JobPlan, cancel: Arc<AtomicBool>) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        execute_job(&app, id, &plan, &cancel)
    }));
    let (status, error, summary) = match outcome {
        Ok(finish) => (finish.status, finish.error, Some(finish.summary)),
        Err(_) => {
            // Паника в шаге не должна оставлять активное задание навечно и
            // живой тест-стенд в фоне.
            let _ = crate::process::stop_test_stand();
            (
                JobStatus::Failed,
                Some(AppError::internal("рабочий поток задания аварийно завершился")),
                None,
            )
        }
    };
    finish_job(&app, id, status, error, summary);
}

fn execute_job(app: &AppHandle, id: u64, plan: &JobPlan, cancel: &Arc<AtomicBool>) -> JobFinish {
    match plan.kind() {
        JobKind::ProfileTestAll | JobKind::VoiceAll | JobKind::VoiceSoak => {
            crate::cancel::reset(crate::cancel::PROFILE_TEST);
        }
        JobKind::Diagnostics => crate::cancel::reset(crate::cancel::DIAGNOSTICS),
    }
    // Задание рулит обходом/стендом — общая очередь анализа на паузе до конца.
    let _queue_guard = match crate::analysis_queue::begin_external() {
        Ok(guard) => guard,
        Err(e) => {
            return JobFinish {
                status: JobStatus::Failed,
                error: Some(AppError::internal(e)),
                summary: Value::Null,
            };
        }
    };
    match plan {
        JobPlan::ProfileTestAll { .. } => run_profile_test_all(app, id, plan, cancel),
        JobPlan::VoiceAll { .. } => run_voice_all(app, id, plan, cancel),
        JobPlan::VoiceSoak { .. } => run_voice_soak(app, id, plan, cancel),
        JobPlan::Diagnostics { .. } => run_diagnostics_job(app, id, plan, cancel),
    }
}

/// Чистое ядро цикловой прогонки по профилям (тестируется без AppHandle):
/// - отмена проверяется ДО каждого шага;
/// - блокирующий отказ ресурса (см. `AppError::is_cycle_blocking`) рвёт
///   цикл немедленно и НЕ попадает в список результатов (а значит, и в
///   `failed[]` профилей);
/// - неблокирующий отказ остаётся результатом шага (пойдёт в `failed[]`).
pub(crate) struct CycleOutcome<T> {
    pub results: Vec<(String, Result<T, AppError>)>,
    pub blocking: Option<AppError>,
}

pub(crate) fn run_cycle<T>(
    cancel: &AtomicBool,
    items: &[String],
    mut step: impl FnMut(&str) -> Result<T, AppError>,
    mut progress: impl FnMut(usize, &str),
) -> CycleOutcome<T> {
    let mut results = Vec::new();
    for (i, name) in items.iter().enumerate() {
        if cancel.load(Ordering::SeqCst) {
            return CycleOutcome {
                results,
                blocking: Some(AppError::Cancelled {
                    message: "задание отменено".to_string(),
                }),
            };
        }
        progress(i, name);
        match step(name) {
            Err(e) if e.is_cycle_blocking() => {
                return CycleOutcome {
                    results,
                    blocking: Some(e),
                };
            }
            Ok(v) => results.push((name.clone(), Ok(v))),
            Err(e) => results.push((name.clone(), Err(e))),
        }
    }
    if cancel.load(Ordering::SeqCst) {
        return CycleOutcome {
            results,
            blocking: Some(AppError::Cancelled {
                message: "задание отменено".to_string(),
            }),
        };
    }
    CycleOutcome {
        results,
        blocking: None,
    }
}

fn log_line(app: &AppHandle, text: impl Into<String>) {
    let _ = app.emit("log", text.into());
}

// ---------- ProfileTestAll ----------

fn run_profile_test_all(app: &AppHandle, id: u64, plan: &JobPlan, cancel: &Arc<AtomicBool>) -> JobFinish {
    let JobPlan::ProfileTestAll { url, game_filter, profiles } = plan else {
        return JobFinish { status: JobStatus::Failed, error: Some(AppError::internal("неверный план")), summary: Value::Null };
    };
    let total = profiles.len();
    let started = std::time::Instant::now();
    log_line(app, format!("[Тест] Пинг сайта {} по всем профилям (всего {})...", url, total));
    let flat_url = url.replace("https://", "").replace("http://", "");
    let flat_url = flat_url.split('/').next().unwrap_or("").to_string();

    let step = |name: &str| -> Result<crate::testing::ProfileTestOutcome, AppError> {
        if cancel.load(Ordering::SeqCst) {
            return Err(AppError::Cancelled { message: "задание отменено".into() });
        }
        match crate::testing::test_single_profile(app.clone(), name, url, *game_filter) {
            // Вердикт «Отменено» от теста — это отмена цикла, не провал профиля.
            Ok(outcome) if outcome.verdict == "Отменено" => {
                Err(AppError::Cancelled { message: outcome.detail })
            }
            Ok(outcome) => Ok(outcome),
            Err(text) => Err(app_error_from_legacy(text)),
        }
    };
    let outcome = run_cycle(cancel, profiles, step, |i, name| {
        log_line(app, format!("[{}/{}] Тест профиля: {}", i + 1, total, name));
        if name.starts_with("Авто-профиль") {
            log_line(app, format!("   авто-профиль, привязан к своему домену (на {} не показателен)", flat_url));
        }
        emit_progress(app, id, |p| {
            p.done = i;
            p.total = total;
            p.current = name.to_string();
        });
    });

    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut ok_names: Vec<String> = Vec::new();
    let mut failed: Vec<Value> = Vec::new();
    for (name, res) in &outcome.results {
        match res {
            Ok(o) => {
                let secs = o.elapsed_ms as f64 / 1000.0;
                let verdict = if o.verdict.is_empty() { "Неудача" } else { o.verdict.as_str() };
                if o.ok {
                    log_line(app, format!("   Результат: {} · {:.1}с", verdict, secs));
                    *counts.entry("УСПЕХ".to_string()).or_insert(0) += 1;
                    ok_names.push(name.clone());
                } else {
                    log_line(app, format!("   Результат: {} · {:.1}с", verdict, secs));
                    if !o.detail.is_empty() && o.detail != verdict {
                        log_line(app, format!("   Причина: {}", o.detail));
                    }
                    *counts.entry(verdict.to_string()).or_insert(0) += 1;
                    failed.push(json!({ "name": name, "verdict": verdict }));
                }
            }
            Err(e) => {
                log_line(app, format!("   Результат: Ошибка теста: {}", e));
                *counts.entry("Ошибка теста".to_string()).or_insert(0) += 1;
                failed.push(json!({ "name": name, "verdict": "Ошибка теста" }));
            }
        }
    }

    let processed = outcome.results.len();
    let stopped = outcome.blocking.is_some();
    let mut status = JobStatus::Completed;
    let mut error = None;
    if let Some(blocking) = outcome.blocking {
        let label = match &blocking {
            AppError::Cancelled { .. } => "ТЕСТ ПРЕРВАН",
            _ => "ТЕСТ ПРЕРВАН (ресурс занят)",
        };
        log_line(
            app,
            format!("=== {} (пройдено {} из {}): {} ===", label, processed, total, blocking.message()),
        );
        status = match blocking {
            AppError::Cancelled { .. } => JobStatus::Cancelled,
            _ => JobStatus::Failed,
        };
        error = Some(blocking);
    } else {
        let elapsed = started.elapsed().as_secs();
        log_line(app, format!("=== ТЕСТИРОВАНИЕ ЗАВЕРШЕНО ({}с) ===", elapsed));
        let counts_line = counts
            .iter()
            .map(|(k, v)| format!("{}: {}", k, v))
            .collect::<Vec<_>>()
            .join(" · ");
        log_line(app, format!("Итог: {}", counts_line));
        if ok_names.is_empty() {
            log_line(app, "Успешных профилей нет");
        } else {
            log_line(app, format!("Успешные профили: {}", ok_names.join(", ")));
        }
        if !failed.is_empty() {
            let line = failed
                .iter()
                .map(|f| {
                    format!(
                        "{} ({})",
                        f["name"].as_str().unwrap_or(""),
                        f["verdict"].as_str().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            log_line(app, format!("Неудачные профили: {}", line));
        }
    }
    emit_progress(app, id, |p| {
        p.done = processed;
        p.total = total;
        p.current = String::new();
    });
    let summary = json!({
        "url": url,
        "total": total,
        "done": processed,
        "ok": ok_names,
        "failed": failed,
        "counts": counts,
        "elapsed_secs": started.elapsed().as_secs(),
        "stopped": stopped,
    });
    JobFinish { status, error, summary }
}

// ---------- Голосовые пробы ----------

/// Один профиль голоса: собственный тест-стенд (или живой DPI-пул), проба,
/// остановка стенда + пауза 250мс до следующего (WinDivert-хендл тест-пула
/// успевает освободиться — спец 22.12.26).
fn voice_step(
    app: &AppHandle,
    profile_name: &str,
    soak: bool,
    probes: u64,
    mut progress: impl FnMut(u64, u64),
) -> Result<Value, AppError> {
    let stand_pid = if crate::dpi_scoped_live() {
        None
    } else {
        Some(crate::process::start_test_stand(app, profile_name, false).map_err(app_error_from_legacy)?)
    };
    let path = if stand_pid.is_some() {
        crate::voice_probe::ProbePath::TestStand
    } else {
        crate::voice_probe::ProbePath::LiveDpi
    };
    let mut v = if soak {
        crate::voice_probe::deep_soak(
            path,
            probes,
            crate::voice_probe::SOAK_STEP_SECS,
            |sent, received| progress(sent, received),
        )
    } else {
        crate::voice_probe::quick_scan(path)
    };
    if stand_pid.is_some() {
        if let Err(e) = crate::process::stop_test_stand() {
            log::warn!("[Голос] stop_test_stand: {}", e);
            log_line(app, format!("[Голос] ВНИМАНИЕ: {}", e));
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    if let Some(pid) = stand_pid {
        v["stand_pid"] = json!(pid);
    }
    Ok(v)
}

fn run_voice_all(app: &AppHandle, id: u64, plan: &JobPlan, cancel: &Arc<AtomicBool>) -> JobFinish {
    let JobPlan::VoiceAll { profiles } = plan else {
        return JobFinish { status: JobStatus::Failed, error: Some(AppError::internal("неверный план")), summary: Value::Null };
    };
    let total = profiles.len();
    let started = std::time::Instant::now();
    log_line(
        app,
        format!("[Голос] Быстрая проверка Discord-транспорта по ВСЕМ профилям (всего {})...", total),
    );
    let step = |name: &str| -> Result<Value, AppError> {
        if cancel.load(Ordering::SeqCst) {
            return Err(AppError::Cancelled { message: "задание отменено".into() });
        }
        voice_step(app, name, false, 0, |_, _| {})
    };
    let outcome = run_cycle(cancel, profiles, step, |i, name| {
        log_line(app, format!("[{}/{}] Голосовая проверка профиля: {}", i + 1, total, name));
        emit_progress(app, id, |p| {
            p.done = i;
            p.total = total;
            p.current = name.to_string();
        });
    });

    let mut ok: Vec<Value> = Vec::new();
    let mut failed: Vec<Value> = Vec::new();
    for (name, res) in &outcome.results {
        match res {
            Ok(r) => {
                let summary_line = crate::voice_probe::summarize_quick_for_log(name, r);
                log_line(app, format!("   {}", summary_line));
                let overall = r.get("overall").and_then(Value::as_str).unwrap_or("");
                let gateway = r.get("gateway_tcp").or_else(|| r.get("tcp"));
                let gateway_ok = gateway
                    .and_then(|g| g.get("ok"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let ws = r.get("voice_ws_tcp");
                let ws_failed = ws
                    .and_then(|w| w.get("status"))
                    .and_then(Value::as_str) == Some("probed")
                    && !ws.and_then(|w| w.get("ok")).and_then(Value::as_bool).unwrap_or(false);
                let stun = r.get("neutral_stun").or_else(|| r.get("stun"));
                let stun_recv = stun
                    .and_then(|s| s.get("received"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let stun_sent = stun
                    .and_then(|s| s.get("sent"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let verdict = stun
                    .and_then(|s| s.get("verdict"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if overall != "failed" && gateway_ok && stun_recv > 0 {
                    let rtt = gateway
                        .and_then(|g| g.get("rtt_ms"))
                        .and_then(Value::as_u64)
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "—".to_string());
                    log_line(
                        app,
                        format!(
                            "   Результат: ГОЛОС OK (overall={}, TCP {} мс, STUN {}/{})",
                            if overall.is_empty() { "—" } else { overall },
                            rtt, stun_recv, stun_sent
                        ),
                    );
                    ok.push(json!({
                        "name": name, "overall": overall,
                        "stun_recv": stun_recv, "stun_sent": stun_sent
                    }));
                } else {
                    let reason = if overall == "failed" && (gateway_ok || !ws_failed) {
                        summary_line.trim_start_matches("[Голос] ").to_string()
                    } else if !gateway_ok {
                        match gateway.and_then(|g| g.get("error")).and_then(Value::as_str) {
                            Some(e) if !e.is_empty() => format!("TCP gateway FAIL ({})", e),
                            _ => "TCP gateway FAIL".to_string(),
                        }
                    } else if ws_failed {
                        let err = ws
                            .and_then(|w| w.get("error"))
                            .and_then(Value::as_str)
                            .unwrap_or("нет ответа");
                        format!("voice_ws FAIL ({})", err)
                    } else if verdict.is_empty() {
                        format!("STUN {}/{} (нет ответа)", stun_recv, stun_sent)
                    } else {
                        format!("STUN {}/{} ({})", stun_recv, stun_sent, verdict)
                    };
                    log_line(app, format!("   Результат: ГОЛОС FAIL — {}", reason));
                    failed.push(json!({ "name": name, "reason": reason, "overall": overall }));
                }
            }
            Err(e) => {
                log_line(app, format!("   Результат: Ошибка голосовой пробы: {}", e));
                failed.push(json!({ "name": name, "reason": format!("ошибка: {}", e) }));
            }
        }
    }

    let processed = outcome.results.len();
    let stopped = outcome.blocking.is_some();
    let mut status = JobStatus::Completed;
    let mut error = None;
    if let Some(blocking) = outcome.blocking {
        log_line(
            app,
            format!(
                "=== ГОЛОСОВОЙ ТЕСТ ПРЕРВАН (пройдено {} из {}): {} ===",
                processed,
                total,
                blocking.message()
            ),
        );
        status = match blocking {
            AppError::Cancelled { .. } => JobStatus::Cancelled,
            _ => JobStatus::Failed,
        };
        error = Some(blocking);
    } else {
        log_line(
            app,
            format!(
                "=== ГОЛОСОВОЙ ТЕСТ ВСЕХ ПРОФИЛЕЙ ЗАВЕРШЁН ({}с) ===",
                started.elapsed().as_secs()
            ),
        );
    }
    emit_progress(app, id, |p| {
        p.done = processed;
        p.total = total;
        p.current = String::new();
    });
    let summary = json!({
        "total": total,
        "done": processed,
        "ok": ok,
        "failed": failed,
        "elapsed_secs": started.elapsed().as_secs(),
        "stopped": stopped,
    });
    JobFinish { status, error, summary }
}

fn run_voice_soak(app: &AppHandle, id: u64, plan: &JobPlan, cancel: &Arc<AtomicBool>) -> JobFinish {
    let JobPlan::VoiceSoak { profile, probes } = plan else {
        return JobFinish { status: JobStatus::Failed, error: Some(AppError::internal("неверный план")), summary: Value::Null };
    };
    let total = *probes as usize;
    emit_progress(app, id, |p| {
        p.total = total;
        p.done = 0;
        p.current = profile.clone();
        p.sent = Some(0);
        p.received = Some(0);
    });
    let result = voice_step(app, profile, true, *probes, |sent, received| {
        log_line(app, format!("Голос (замер): отправлено {}, получено {}", sent, received));
        emit_progress(app, id, |p| {
            p.total = total;
            p.done = (sent as usize).min(total);
            p.current = profile.clone();
            p.sent = Some(sent as usize);
            p.received = Some(received as usize);
        });
    });
    let cancelled = cancel.load(Ordering::SeqCst);
    match result {
        Ok(v) => {
            let verdict = v.get("verdict").and_then(Value::as_str).unwrap_or("");
            if cancelled {
                log_line(app, format!("[Голос] Замер профиля «{}» остановлен пользователем.", profile));
                JobFinish {
                    status: JobStatus::Cancelled,
                    error: Some(AppError::Cancelled { message: "замер отменён".to_string() }),
                    summary: v,
                }
            } else {
                if !verdict.is_empty() {
                    log_line(app, format!("[Голос] Замер профиля «{}»: {}", profile, verdict));
                }
                emit_progress(app, id, |p| {
                    p.done = total;
                });
                JobFinish { status: JobStatus::Completed, error: None, summary: v }
            }
        }
        Err(e) => {
            let is_cancel = cancelled || matches!(e, AppError::Cancelled { .. });
            if is_cancel {
                log_line(app, format!("[Голос] Замер профиля «{}» остановлен пользователем.", profile));
                JobFinish {
                    status: JobStatus::Cancelled,
                    error: Some(AppError::Cancelled { message: "замер отменён".to_string() }),
                    summary: Value::Null,
                }
            } else {
                log_line(app, format!("[Голос] Ошибка пробы: {}", e));
                JobFinish { status: JobStatus::Failed, error: Some(e), summary: Value::Null }
            }
        }
    }
}

// ---------- Diagnostics ----------

fn run_diagnostics_job(app: &AppHandle, id: u64, plan: &JobPlan, cancel: &Arc<AtomicBool>) -> JobFinish {
    let JobPlan::Diagnostics { url, game_filter } = plan else {
        return JobFinish { status: JobStatus::Failed, error: Some(AppError::internal("неверный план")), summary: Value::Null };
    };
    log_line(app, format!("[Диагностика] Комплексная проверка соединения для: {}...", url));
    log_line(app, "Это займёт до ~1-2 минут: пробы DNS, WinDivert, connect, и прогон desync-техник.".to_string());
    log_line(app, "Если какой-то инструмент не сработает — он будет пропущен, диагностика продолжится.".to_string());
    emit_progress(app, id, |p| {
        p.total = 1;
        p.done = 0;
        p.current = url.clone();
    });
    match crate::diagnostics::run_diagnostics(app.clone(), url.clone(), *game_filter) {
        Ok(report) => {
            emit_progress(app, id, |p| {
                p.done = 1;
                p.current = String::new();
            });
            let summary = serde_json::to_value(&report).unwrap_or(Value::Null);
            log_line(app, "=== ДИАГНОСТИКА ЗАВЕРШЕНА ===");
            if let Some(fp) = summary.get("fingerprint").and_then(Value::as_str) {
                if !fp.is_empty() {
                    log_line(app, format!("Отпечаток: {}", fp));
                }
            }
            if cancel.load(Ordering::SeqCst) {
                JobFinish {
                    status: JobStatus::Cancelled,
                    error: Some(AppError::Cancelled { message: "диагностика остановлена".to_string() }),
                    summary,
                }
            } else {
                JobFinish { status: JobStatus::Completed, error: None, summary }
            }
        }
        Err(text) => {
            if cancel.load(Ordering::SeqCst) || crate::cancel::is_cancelled(crate::cancel::DIAGNOSTICS) {
                log_line(app, "[Диагностика] Остановлена пользователем.");
                JobFinish {
                    status: JobStatus::Cancelled,
                    error: Some(AppError::Cancelled { message: "диагностика остановлена".to_string() }),
                    summary: Value::Null,
                }
            } else {
                log_line(app, format!("[Ошибка диагностики]: {}", text));
                JobFinish { status: JobStatus::Failed, error: Some(app_error_from_legacy(text)), summary: Value::Null }
            }
        }
    }
}

// ===================== Тесты (без сети/AppHandle) =====================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_enforces_single_active_and_cancel() {
        let (id, cancel, snap) = register_job(JobKind::VoiceAll, 3).expect("первый job");
        assert_eq!(snap.id, id);
        assert_eq!(snap.status, JobStatus::Running);
        assert_eq!(snap.progress.total, 3);

        let err = register_job(JobKind::ProfileTestAll, 2).expect_err("второй при активном");
        assert!(
            matches!(err, AppError::JobAlreadyRunning { job_id, .. } if job_id == id),
            "ожидался JobAlreadyRunning, получено {:?}",
            err
        );

        // Отмена с чужим kind не трогает активный job.
        assert!(!request_cancel(Some(JobKind::Diagnostics)));
        assert!(!cancel.load(Ordering::SeqCst));
        // Свой kind и «любой» — идемпотентно.
        assert!(request_cancel(Some(JobKind::VoiceAll)));
        assert!(cancel.load(Ordering::SeqCst));
        assert!(request_cancel(None));

        let fin = finish_job_state(
            id,
            JobStatus::Cancelled,
            Some(AppError::Cancelled { message: "тест".into() }),
            Some(json!({ "stopped": true })),
        )
        .expect("finish");
        assert_eq!(fin.status, JobStatus::Cancelled);
        assert_eq!(fin.error.as_ref().map(|e| e.code()), Some("cancelled"));
        assert_eq!(fin.summary.as_ref().and_then(|s| s.get("stopped")), Some(&json!(true)));

        let view = job_get_state();
        assert!(view.active.is_none());
        assert!(view.last.contains_key(&JobKind::VoiceAll));

        // После завершения реестр снова свободен.
        let (id2, _, _) = register_job(JobKind::ProfileTestAll, 1).expect("после завершения");
        let _ = finish_job_state(id2, JobStatus::Completed, None, None);
        crate::cancel::reset(crate::cancel::PROFILE_TEST);
    }

    #[test]
    fn cycle_blocking_error_breaks_without_marking_profile_failed() {
        let cancel = AtomicBool::new(false);
        let items = vec!["p1".to_string(), "p2".to_string(), "p3".to_string()];
        let mut seen = Vec::new();
        let outcome = run_cycle(
            &cancel,
            &items,
            |name| {
                seen.push(name.to_string());
                if name == "p2" {
                    Err(AppError::WinwsBusy {
                        owner: WinwsRole::TestStand,
                        pid: 7,
                        message: "занято".into(),
                    })
                } else {
                    Ok(name.to_string())
                }
            },
            |_, _| {},
        );
        assert_eq!(seen, vec!["p1", "p2"]);
        // p2 (блокирующий отказ) НЕ попал в results → не станет «провалом профиля».
        assert_eq!(outcome.results.len(), 1);
        assert_eq!(outcome.results[0].0, "p1");
        assert!(matches!(outcome.blocking, Some(AppError::WinwsBusy { .. })));
    }

    #[test]
    fn cycle_cancel_stops_before_next_step() {
        let cancel = AtomicBool::new(false);
        let items = vec!["p1".to_string(), "p2".to_string(), "p3".to_string()];
        let mut seen = Vec::new();
        let outcome = run_cycle(
            &cancel,
            &items,
            |name| {
                seen.push(name.to_string());
                // Отмена пришла во время обработки p1.
                cancel.store(true, Ordering::SeqCst);
                Ok(())
            },
            |_, _| {},
        );
        assert_eq!(seen, vec!["p1"]);
        assert_eq!(outcome.results.len(), 1);
        assert!(matches!(outcome.blocking, Some(AppError::Cancelled { .. })));
    }

    #[test]
    fn cycle_non_blocking_error_is_recorded_per_item() {
        let cancel = AtomicBool::new(false);
        let items = vec!["p1".to_string(), "p2".to_string()];
        let outcome = run_cycle(
            &cancel,
            &items,
            |name| {
                if name == "p1" {
                    Err(AppError::internal("boom"))
                } else {
                    Ok(())
                }
            },
            |_, _| {},
        );
        assert!(outcome.blocking.is_none());
        assert_eq!(outcome.results.len(), 2);
        assert!(matches!(outcome.results[0].1, Err(AppError::Internal { .. })));
        assert!(outcome.results[1].1.is_ok());
    }

    #[test]
    fn legacy_error_codes_map_to_typed_app_error() {
        let e = app_error_from_legacy(format!("{}: занято", crate::process::WINWS_BUSY));
        assert_eq!(e.code(), "winws_busy");
        assert!(e.is_cycle_blocking());
        let e = app_error_from_legacy(format!("{}: dpi", crate::process::DPI_CHANNEL_ACTIVE));
        assert_eq!(e.code(), "dpi_channel_active");
        let e = app_error_from_legacy("просто ошибка".to_string());
        assert_eq!(e.code(), "internal");
        assert!(!e.is_cycle_blocking());
    }
}
