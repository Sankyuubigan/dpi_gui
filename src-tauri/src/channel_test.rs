//! Живой тест каналов — тонкий клиент демона `proxy-channels-daemon`
//! (Тикет 6: единственный владелец mihomo и тестового стенда 7920/9120).
//! Локальный стенд (спавн mihomo на TEST_MIXED_PORT, aether-сайдкар,
//! KillOnDrop) удалён: его поднимает демон на своей стороне, desktop только
//! вызывает `POST /api/channels/:id/test` и `POST /api/channels/test_all`
//! и рисует прогрессбар по событиям `channel-test-progress`.

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter};

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Живой тест одного канала: `POST /api/channels/:id/test` у демона.
/// Активный канал демон тестирует на его боевом порту, неактивный — на
/// своём тестовом стенде (гасится по выходу). Формат ответа — дословно
/// прежний desktop-контракт (id/name/status/note/active/port/country/
/// youtube/geo/speed/elapsed).
pub fn test_channel(id: &str) -> Result<Value, String> {
    crate::channels::daemon()?.test_channel(id)
}

/// Тест всех каналов: `POST /api/channels/test_all` у демона (DPI
/// пропускается, ошибка одного канала не рвёт прогон). Прогрессбар фронта
/// слушает события `channel-test-progress`: демон выполняет весь прогон
/// одним запросом, поэтому эмитим start → done(по каждому) → finished
/// вокруг вызова.
pub fn channel_test_all(app: &AppHandle) -> Result<Vec<Value>, String> {
    let started_ms = now_ms();
    let _ = app.emit(
        "channel-test-progress",
        json!({ "state": "start", "total": 0, "started_at_ms": started_ms }),
    );
    let res = crate::channels::daemon()?.test_all();
    let results: Vec<Value> = match &res {
        Ok(v) => v
            .get("results")
            .and_then(|r| r.as_array())
            .cloned()
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    let total = results.len();
    for (i, r) in results.iter().enumerate() {
        let id = r.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let name = r
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or(id)
            .to_string();
        let elapsed = r.get("elapsed").and_then(|v| v.as_u64()).unwrap_or(0);
        let _ = app.emit(
            "channel-test-progress",
            json!({
                "id": id, "name": name, "state": "done",
                "index": i + 1, "total": total, "elapsed": elapsed,
                "result": r,
            }),
        );
    }
    let _ = app.emit(
        "channel-test-progress",
        json!({
            "state": "finished", "total": total,
            "elapsed": now_ms().saturating_sub(started_ms),
        }),
    );
    res.map(|_| results)
}
