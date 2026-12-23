//! Типизированные отказы бэкенда (ответ спеца 22.12.26, Этап 1).
//!
//! Сериализуются в Tauri-командах как `{ "code": "...", "message": "..." }`
//! (плюс поля варианта). Фронт-хелпер `errCode/errText` (ops.ts) распознаёт
//! и объект, и legacy-строку. ССОТ: код отказа — машиночитаемый, message —
//! человекочитаемый; фронт НЕ парсит формулировки.

use crate::process::WinwsRole;

#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum AppError {
    /// Живой DPI-канал (или его scoped winws) занимает слот обхода.
    DpiChannelActive { message: String },
    /// Живой перехват программ: остановка выгрузит WinDivert под релеем.
    AppCaptureActive { message: String },
    /// Слот winws занят другой ролью приложения (например, тест-стендом).
    WinwsBusy { owner: WinwsRole, pid: u32, message: String },
    /// В системе жив посторонний/неопознанный winws — DPI не будет его останавливать.
    ForeignWinwsRunning { pid: u32, exe: String, message: String },
    /// Реестр заданий уже выполняет такое (или пересекающееся) задание.
    JobAlreadyRunning { job_id: u64, kind: String, message: String },
    /// Тест-стенд упал при спавне (в т.ч. мгновенно, STATUS_DLL_INIT_FAILED).
    TestStandSpawnFailed { exe: String, exit_code: Option<i32>, message: String },
    /// Задание отменено пользователем.
    Cancelled { message: String },
    /// Прочая внутренняя ошибка (обёртка legacy-строк).
    Internal { message: String },
}

impl AppError {
    pub fn code(&self) -> &'static str {
        match self {
            AppError::DpiChannelActive { .. } => "dpi_channel_active",
            AppError::AppCaptureActive { .. } => "app_capture_active",
            AppError::WinwsBusy { .. } => "winws_busy",
            AppError::ForeignWinwsRunning { .. } => "foreign_winws_running",
            AppError::JobAlreadyRunning { .. } => "job_already_running",
            AppError::TestStandSpawnFailed { .. } => "test_stand_spawn_failed",
            AppError::Cancelled { .. } => "cancelled",
            AppError::Internal { .. } => "internal",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            AppError::DpiChannelActive { message }
            | AppError::AppCaptureActive { message }
            | AppError::WinwsBusy { message, .. }
            | AppError::ForeignWinwsRunning { message, .. }
            | AppError::JobAlreadyRunning { message, .. }
            | AppError::TestStandSpawnFailed { message, .. }
            | AppError::Cancelled { message }
            | AppError::Internal { message } => message,
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        AppError::Internal { message: message.into() }
    }

    /// Блокирующая для цикла заданий ошибка (должна прерывать прогон
    /// ЦЕЛИКОМ, а не записываться как «профиль не прошёл»).
    pub fn is_cycle_blocking(&self) -> bool {
        matches!(
            self,
            AppError::DpiChannelActive { .. }
                | AppError::AppCaptureActive { .. }
                | AppError::WinwsBusy { .. }
                | AppError::ForeignWinwsRunning { .. }
                | AppError::Cancelled { .. }
        )
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl std::error::Error for AppError {}

impl From<String> for AppError {
    fn from(value: String) -> Self {
        AppError::Internal { message: value }
    }
}

impl From<&str> for AppError {
    fn from(value: &str) -> Self {
        AppError::Internal { message: value.to_string() }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_code_and_message() {
        let err = AppError::WinwsBusy {
            owner: WinwsRole::TestStand,
            pid: 42,
            message: "идёт тест".into(),
        };
        let v = serde_json::to_value(&err).unwrap();
        assert_eq!(v["code"], "winws_busy");
        assert_eq!(v["message"], "идёт тест");
        assert_eq!(v["owner"], "test_stand");
        assert_eq!(v["pid"], 42);
    }

    #[test]
    fn cycle_blocking_flags() {
        assert!(AppError::Cancelled { message: String::new() }.is_cycle_blocking());
        assert!(!AppError::internal("x").is_cycle_blocking());
    }
}
