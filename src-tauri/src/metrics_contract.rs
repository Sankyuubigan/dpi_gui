//! Единый контракт метрик стабильности: окно, URL-пробы, пороги и тиры.
//!
//! Пороги КАНАЛА и НОДЫ разные по роли — числа НЕ объединять. Объединён только
//! контракт представления: тир + подпись считаются здесь (бэкенд), фронт не
//! пересчитывает пороги.

/// Окно агрегации для всех 24ч-метрик.
pub const WINDOW_HOURS: u64 = 24;
/// Проба стабильности канала (строго HTTP 204) — YouTube/Google.
pub const CHANNEL_PROBE_URL: &str = "https://redirector.googlevideo.com/generate_204";
/// Подпись пробы канала для UI.
pub const CHANNEL_PROBE_LABEL: &str = "YouTube/204";
/// Минимум проб канала для вердикта.
pub const CHANNEL_MIN_PROBES: u64 = 20;
/// Минимум наблюдения канала для вердикта — 1 час.
pub const CHANNEL_MIN_SPAN_SECS: u64 = 3600;
/// Порог «стабилен (24ч)».
pub const CHANNEL_STABLE_PERCENT: f64 = 99.5;
/// Минимум непустых часовых бакетов для «стабилен (24ч)».
pub const CHANNEL_STABLE_COVERED_HOURS: u64 = 20;

/// Минимум пассивных проб ноды mihomo для вердикта.
pub const NODE_MIN_PROBES: u64 = 15;
/// Порог доли сбоев ноды (%), выше которого нода нестабильна.
pub const NODE_FAIL_RATE_PCT: f64 = 20.0;
/// Порог серии подряд идущих сбоев ноды.
pub const NODE_CONSEC_FAIL_LIMIT: u64 = 5;

/// Тир канала + человекочитаемая подпись.
/// `accumulating_ok` — 100% есть, но сутки ещё не накоплены: НЕ зелёный
/// и НЕ абсурдные «редкие сбои».
pub fn channel_tier(percent: f64, covered_hours: u64, sufficient: bool) -> (&'static str, String) {
  if !sufficient {
    return ("observing", "наблюдаем".to_string());
  }
  if percent >= CHANNEL_STABLE_PERCENT {
    if covered_hours >= CHANNEL_STABLE_COVERED_HOURS {
      return ("stable_24h", "стабилен (24ч)".to_string());
    }
    return (
      "accumulating_ok",
      format!("пока ок ({}ч/24ч)", covered_hours),
    );
  }
  if percent >= 97.0 {
    return ("minor_issues", "редкие сбои".to_string());
  }
  if percent >= 90.0 {
    return ("degraded", "сбои".to_string());
  }
  ("unstable", "нестабилен".to_string())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn tier_contract_distinguishes_accumulation_from_stable_day() {
    assert_eq!(channel_tier(100.0, 5, true).0, "accumulating_ok");
    assert_eq!(channel_tier(99.6, 5, true).0, "accumulating_ok");
    assert_eq!(channel_tier(99.6, 20, true).0, "stable_24h");
    // 100% за 2ч не может быть зелёным «стабилен (24ч)» или «редкие сбои».
    assert_eq!(channel_tier(100.0, 2, true).0, "accumulating_ok");
    assert_eq!(channel_tier(100.0, 2, false).0, "observing");
    assert_eq!(channel_tier(98.0, 24, true).0, "minor_issues");
    assert_eq!(channel_tier(95.0, 24, true).0, "degraded");
    assert_eq!(channel_tier(80.0, 24, true).0, "unstable");
    assert_eq!(channel_tier(0.0, 0, false).0, "observing");
  }
}
