//! Общий generation-токен-реестр (Этап 4, 02-ответ спеца).
//!
//! Быстрый stop+start рабочего цикла (гард/пробер) не должен плодить два
//! потока на одну ячейку, а старый цикл при выходе не должен снимать запись
//! нового. Схема: при старте цикл получает монотонный `generation` и запись
//! `(id, generation)` в реестре; цикл жив, пока его ИМЕННО его токен в
//! реестре; `stop(id)` снимает все записи id — старый цикл видит чужую
//! генерацию и выходит.
//!
//! Один SSOT на три потребителя: `stability` (проберы), `reserve` (PMASQUE
//! гарды), `warp_ops` (trace-гарды) — раньше три копии одинакового кода.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

pub struct GenerationTokens {
    next: AtomicU64,
    active: Mutex<Vec<(String, u64)>>,
}

impl GenerationTokens {
    pub const fn new() -> Self {
        Self {
            next: AtomicU64::new(0),
            active: Mutex::new(Vec::new()),
        }
    }

    /// Зарегистрировать НОВУЮ генерацию id, сняв старую (stability-пробер:
    /// старая обязана умереть, увидев чужой токен). Возврат — токен.
    pub fn register_replace(&self, id: &str) -> u64 {
        let generation = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut list) = self.active.lock() {
            list.retain(|(x, _)| x != id);
            list.push((id.to_string(), generation));
        }
        generation
    }

    /// Идемпотентная регистрация (гарды): если id уже жив — None (второй
    /// цикл не стартует), иначе Some(токен).
    pub fn register_if_absent(&self, id: &str) -> Option<u64> {
        let generation = self.next.fetch_add(1, Ordering::SeqCst) + 1;
        match self.active.lock() {
            Ok(mut list) => {
                if list.iter().any(|(x, _)| x == id) {
                    None
                } else {
                    list.push((id.to_string(), generation));
                    Some(generation)
                }
            }
            // Отравленный лок — не блокируем старт (как раньше: already=false).
            Err(_) => Some(generation),
        }
    }

    /// Жив ли КАКОЙ-НИБУДЬ цикл id.
    pub fn is_active(&self, id: &str) -> bool {
        self.active
            .lock()
            .map(|a| a.iter().any(|(x, _)| x == id))
            .unwrap_or(false)
    }

    /// Жив ли ИМЕННО этот цикл (id, токен).
    pub fn is_generation_active(&self, id: &str, generation: u64) -> bool {
        self.active
            .lock()
            .map(|a| a.iter().any(|(x, g)| x == id && *g == generation))
            .unwrap_or(false)
    }

    /// Снять ТОЛЬКО свою запись (выход цикла): запись нового цикла того же
    /// id не трогаем.
    pub fn unregister(&self, id: &str, generation: u64) {
        if let Ok(mut list) = self.active.lock() {
            list.retain(|(x, g)| !(*x == id && *g == generation));
        }
    }

    /// Остановить id (все его генерации).
    pub fn stop(&self, id: &str) {
        if let Ok(mut list) = self.active.lock() {
            list.retain(|(x, _)| x != id);
        }
    }

    /// Остановить всех (выход из приложения).
    pub fn stop_all(&self) {
        if let Ok(mut list) = self.active.lock() {
            list.clear();
        }
    }

    /// Реестр пуст (для внешних «общих» флагов, как WARP_GUARD_ON).
    pub fn is_empty(&self) -> bool {
        self.active.lock().map(|a| a.is_empty()).unwrap_or(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_semantics_kills_old_generation() {
        let t = GenerationTokens::new();
        let g1 = t.register_replace("paid");
        assert!(t.is_active("paid"));
        assert!(t.is_generation_active("paid", g1));
        let g2 = t.register_replace("paid");
        assert_ne!(g1, g2);
        assert!(!t.is_generation_active("paid", g1), "старый токен мёртв");
        assert!(t.is_generation_active("paid", g2));
        assert!(t.is_active("paid"));
        assert!(!t.is_empty());
        t.stop("paid");
        assert!(!t.is_active("paid"));
        assert!(!t.is_generation_active("paid", g2));
        assert!(t.is_empty());
    }

    #[test]
    fn if_absent_is_idempotent_per_id() {
        let t = GenerationTokens::new();
        let g = t.register_if_absent("wg").expect("первый старт регистрируется");
        assert!(t.is_generation_active("wg", g));
        assert!(t.register_if_absent("wg").is_none(), "второй старт — no-op");
        assert!(t.is_active("wg-2") == false);
        let g2 = t.register_if_absent("wg-2").expect("другой id — свой цикл");
        t.unregister("wg-2", g2);
        assert!(!t.is_active("wg-2"));
        // unregister снял только wg-2, wg жив.
        assert!(t.is_active("wg"));
        t.unregister("wg", g);
        assert!(t.is_empty());
    }
}
