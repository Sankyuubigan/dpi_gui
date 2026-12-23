use crate::{cancel, process, diagnostics_probe};
use crate::winws_engine::WinwsEngine;
use std::thread;
use std::time::{Duration, Instant};
use serde::Serialize;
use tauri::AppHandle;

/// Профиль исполняется движком winws2? (нужно для бюджета прогрева)
fn profile_uses_zapret2(profile_name: &str) -> bool {
    crate::config::read_profiles()
        .ok()
        .and_then(|ps| ps.into_iter().find(|p| p["name"] == profile_name))
        .and_then(|p| WinwsEngine::from_profile(&p).ok())
        == Some(WinwsEngine::Zapret2)
}

/// Результат теста одного профиля — возвращается на фронтенд.
#[derive(Serialize, Debug)]
pub struct ProfileTestOutcome {
    pub name: String,
    pub ok: bool,
    /// Человеко-читаемый вердикт: «УСПЕХ (200 OK)», «Таймаут соединения», «RST — сброс (DPI)» и т.п.
    pub verdict: String,
    /// Дополнительная деталь (для провала).
    pub detail: String,
    pub elapsed_ms: u64,
}

/// Человеко-читаемое описание классифицированного результата HTTP-пробы.
fn verdict_from_http(r: &diagnostics_probe::HttpResult) -> (bool, String) {
    match r {
        diagnostics_probe::HttpResult::Ok(s) => (true, format!("УСПЕХ (HTTP {})", s)),
        diagnostics_probe::HttpResult::Unverified => (true, "УСПЕХ по транспорту, но страница без видимого контента (JS-оболочка) — доступность после входа не подтверждена".to_string()),
        diagnostics_probe::HttpResult::BlockPage => (false, "Страница блокировки (подставил оператор)".to_string()),
        diagnostics_probe::HttpResult::Forbidden(s) => (false, format!("Отказ сервера HTTP {} (возможно, региональное ограничение — проверьте через VPN)", s)),
        diagnostics_probe::HttpResult::ServiceRestrict => (false, "Сервис вернул страницу с сообщением об ограничении (регион/доступность) — профиль не при чём, нужен VPN".to_string()),
        diagnostics_probe::HttpResult::Dns => (false, "DNS не резолвится (NXDOMAIN / DNS-цензура)".to_string()),
        diagnostics_probe::HttpResult::Rst => (false, "RST — соединение сброшено (типично для DPI)".to_string()),
        diagnostics_probe::HttpResult::Tls => (false, "TLS-рукопожатие рвётся".to_string()),
        diagnostics_probe::HttpResult::BadCert => (false, "SSL-сертификат сайта невалиден (NET::ERR_CERT_*)".to_string()),
        diagnostics_probe::HttpResult::Timeout => (false, "Таймаут соединения".to_string()),
        diagnostics_probe::HttpResult::Other(msg) => (false, format!("Ошибка: {}", msg)),
    }
}

/// D1 (22-ответ, этап 3.1): единая точка отказа теста профилей ДО запуска
/// winws. Вынесена из `test_single_profile`, чтобы юнит-тест мог проверить
/// отказ без Wry-AppHandle (mock_app даёт MockRuntime, а start_winws_quiet
/// принимает AppHandle<Wry>).
pub fn profile_test_preflight() -> Result<(), String> {
    match process::global_winws_blocker() {
        Some(blocker) => Err(process::global_winws_blocker_message(blocker)),
        None => Ok(()),
    }
}

/// RAII-остановка тестового winws (P1, 02-ответ спеца): любой выход из
/// `test_single_profile` (ранний return, `?`, паника) гасит ТОЛЬКО свой
/// процесс по (pid, creation_time) и не трогает живой канал юзера.
struct OwnedWinwsGuard {
    pid: u32,
    ct: u64,
}

impl OwnedWinwsGuard {
    fn new(pid: u32, ct: u64) -> Self {
        Self { pid, ct }
    }

    /// Явная остановка (финализация теста). Повторный Drop — no-op.
    fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        if self.pid == 0 && self.ct == 0 {
            return;
        }
        let _ = process::stop_winws_owned(self.pid, self.ct);
        self.pid = 0;
        self.ct = 0;
    }
}

impl Drop for OwnedWinwsGuard {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

pub fn test_single_profile(app: AppHandle, profile_name: &str, url: &str, game_filter: bool) -> Result<ProfileTestOutcome, String> {
    let started = Instant::now();
    let target_url = if !url.starts_with("http") { format!("https://{}", url) } else { url.to_string() };

    // Честный вердикт отмены (ok=false, отдельный от обычных неудач): фронт
    // пишет его в лог как результат и рвёт цикл по оставшимся профилям.
    let cancelled = |detail: &str| ProfileTestOutcome {
        name: profile_name.to_string(),
        ok: false,
        verdict: "Отменено".to_string(),
        detail: detail.to_string(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    };

    // Контрольная точка до старта winws: отмена до прогрева — мгновенная.
    if cancel::is_cancelled(cancel::PROFILE_TEST) {
        return Ok(cancelled("остановлено до запуска профиля"));
    }

    // D1 (22-ответ): при живом DPI-канале/перехвате тест обязан отказать
    // СРАЗУ одним кодом, а не 48 одинаковыми ошибками spawn_winws.
    profile_test_preflight()?;

    if let Err(e) = process::start_winws_quiet(app.clone(), profile_name, game_filter) {
        return Ok(ProfileTestOutcome {
            name: profile_name.to_string(),
            ok: false,
            verdict: "Ошибка запуска".to_string(),
            detail: e,
            elapsed_ms: started.elapsed().as_millis() as u64,
        });
    }
    // Тест гасит ТОЛЬКО свой процесс по (pid, ct): глобальный stop_winws()
    // снёс бы живой DPI-канал юзера (22-ответ, этап 3.2). RAII-гард
    // гарантирует остановку на любом пути выхода.
    let (test_pid, test_ct) = process::owned_winws();
    let guard = OwnedWinwsGuard::new(test_pid, test_ct);

    // Даем WinDivert время на перехват трафика. Сон кусочками с проверкой
    // флага: тест рулит winws, «Стоп» не должен ждать лишних секунд.
    // winws2 на холодном старте поднимает LuaJIT и грузит 27 блобов из
    // blobs.lua — ему даём вдвое больше времени, иначе первый коннект
    // уходит в таймаут не из-за профиля, а из-за прогрева.
    let warmup_chunks = if profile_uses_zapret2(profile_name) { 16 } else { 8 };
    for _ in 0..warmup_chunks {
        if cancel::is_cancelled(cancel::PROFILE_TEST) {
            guard.stop();
            return Ok(cancelled("остановлено во время прогрева WinDivert"));
        }
        thread::sleep(Duration::from_millis(250));
    }

    // Десинк-профили часто пробивают только со второй/третьей попытки
    // (первый коннект съедается DPI, winws пересылает модифицированные пакеты).
    let mut result: diagnostics_probe::HttpResult = diagnostics_probe::HttpResult::Timeout;
    for attempt in 1..=2 {
        if cancel::is_cancelled(cancel::PROFILE_TEST) {
            break;
        }
        let r = diagnostics_probe::http_classify_with(&target_url, 5);
        if matches!(r, diagnostics_probe::HttpResult::Ok(_) | diagnostics_probe::HttpResult::Unverified) {
            result = r;
            break;
        }
        result = r;
        if attempt == 1 {
            for _ in 0..4 {
                if cancel::is_cancelled(cancel::PROFILE_TEST) {
                    break;
                }
                thread::sleep(Duration::from_millis(200));
            }
        }
    }

    // Финализация обязательна: тест сам поднимал winws — отменённый тест не
    // оставляет обход висеть. Факт отмены фиксируем ДО глушения.
    let was_cancelled = cancel::is_cancelled(cancel::PROFILE_TEST);
    guard.stop();
    if was_cancelled {
        return Ok(cancelled("остановлено во время пробы"));
    }
    thread::sleep(Duration::from_secs(1));

    let (ok, verdict) = verdict_from_http(&result);
    let detail = if ok {
        String::new()
    } else {
        match &result {
            diagnostics_probe::HttpResult::Other(m) => m.clone(),
            diagnostics_probe::HttpResult::BlockPage => "получена страница-заглушка вместо сайта".to_string(),
            diagnostics_probe::HttpResult::Forbidden(s) => format!("сервер отказал с HTTP {} без признаков подмены (возможно, гео-блок — проверьте через VPN)", s),
            diagnostics_probe::HttpResult::Dns => "запись домена не найдена системным DNS".to_string(),
            diagnostics_probe::HttpResult::Rst => "соединение оборвано RST при рукопожатии".to_string(),
            diagnostics_probe::HttpResult::Tls => "TLS-хендшейк не завершился за время пробы".to_string(),
            diagnostics_probe::HttpResult::BadCert => "сервер ответил, но его SSL-сертификат невалиден для домена — обход не починит это".to_string(),
            diagnostics_probe::HttpResult::Timeout => "сервер не ответил за ~5 секунд".to_string(),
            _ => format!("{:?}", result),
        }
    };

    Ok(ProfileTestOutcome {
        name: profile_name.to_string(),
        ok,
        verdict,
        detail,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod d1_preflight_tests {
    use super::*;

    /// Этап 3.2 + честная живость (спец 22.12.26): scoped winws DPI-канала
    /// обязан блокировать тест кодом DPI_CHANNEL_ACTIVE и НЕ трогать
    /// владельца. Блокер требует ЖИВОГО владельца (pid+ct), а не один флаг
    /// scope — симулируем живой scoped winws pid самого тест-процесса.
    #[test]
    fn preflight_refuses_when_dpi_owns_scoped_winws_and_keeps_owner_state() {
        let self_pid = std::process::id();
        let ct = crate::proc_own::proc_creation_time(self_pid).expect("ct собственного процесса");
        let previous = process::set_live_scoped_owner_for_test(self_pid, ct);
        let res = profile_test_preflight();
        let scope_after = process::winws_scope();
        let pid_after = process::winws_child_pid_for_test();
        process::restore_winws_owner_for_test(previous);
        let err = res.expect_err("живой scoped winws DPI-канала обязан блокировать тест");
        assert!(err.starts_with(process::DPI_CHANNEL_ACTIVE), "err={err}");
        assert_eq!(scope_after, process::WinwsScope::BoundedDirectPorts);
        assert_eq!(pid_after, self_pid);
    }

    /// Фронт распознаёт отказ по префиксу — коды обязаны быть в начале текста.
    #[test]
    fn blocker_messages_start_with_their_codes() {
        assert!(process::global_winws_blocker_message(process::GlobalWinwsBlocker::DpiChannelActive)
            .starts_with(process::DPI_CHANNEL_ACTIVE));
        assert!(process::global_winws_blocker_message(process::GlobalWinwsBlocker::AppCaptureActive)
            .starts_with(process::APP_CAPTURE_ACTIVE));
    }
}