// Выбор прокси для системного PAC. Доменные группы здесь намеренно отсутствуют:
// браузер подключается к явно выбранному живому каналу, остальные программы
// направляются правилами app_route_*.

use serde_json::Value;

/// Определить порт живого канала, не подменяя явный выбор другим каналом.
/// own_pac_url поддерживает старый системный PAC, включённый до появления селектора.
pub fn selected_port<F>(
    state: &Value,
    active_channel: &str,
    own_pac_url: bool,
    live_port: F,
) -> Option<u16>
where
    F: FnOnce(&str) -> Option<u16>,
{
    let explicit = state.get("pac_channel").and_then(Value::as_str).unwrap_or("");
    let channel = if !explicit.is_empty() {
        explicit
    } else if own_pac_url {
        active_channel
    } else {
        return None;
    };
    let descriptor = crate::channels::descriptor(channel)?;
    if !descriptor.supports_pac {
        return None;
    }
    live_port(channel)
}

pub fn script(port: Option<u16>) -> String {
    match port {
        Some(port) => format!(
            "// Автогенерация {}: браузеры используют выбранный канал.\n\
             function FindProxyForURL(url, host) {{\n  return \"PROXY 127.0.0.1:{}; DIRECT\";\n}}\n",
            crate::branding::APP_NAME, port
        ),
        None => format!(
            "// {}: поддерживаемый живой канал для PAC не выбран.\n\
             function FindProxyForURL(url, host) {{\n  return \"DIRECT\";\n}}\n",
            crate::branding::APP_NAME
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn explicitly_selected_channel_uses_its_live_port() {
        let state = json!({"pac_channel": "warp"});
        let port = selected_port(&state, "paid", true, |id| {
            assert_eq!(id, "warp", "явный выбор нельзя заменять основным каналом");
            Some(7922)
        });
        assert_eq!(port, Some(7922));
        let body = script(port);
        assert!(body.contains("return \"PROXY 127.0.0.1:7922; DIRECT\";"));
        assert!(!body.contains("dnsDomainIs"), "старые доменные группы не должны возвращаться");
    }

    #[test]
    fn stopped_or_unsupported_channel_returns_direct() {
        for channel in ["dpi", "not-a-channel"] {
            let state = json!({"pac_channel": channel});
            assert_eq!(selected_port(&state, "paid", true, |_| Some(7897)), None);
        }
        let state = json!({"pac_channel": "paid"});
        assert_eq!(selected_port(&state, "paid", true, |_| None), None);
        assert_eq!(script(None), all_direct_reference());
    }

    #[test]
    fn legacy_own_pac_accepts_live_primary_but_unconfigured_stays_direct() {
        let state = json!({"pac_channel": ""});
        let port = selected_port(&state, "paid", true, |id| {
            assert_eq!(id, "paid");
            Some(7897)
        });
        assert_eq!(port, Some(7897));
        assert_eq!(selected_port(&state, "paid", false, |_| Some(7897)), None);
        assert_eq!(selected_port(&state, "off", true, |_| Some(7897)), None);
    }

    fn all_direct_reference() -> String {
        format!(
            "// {}: поддерживаемый живой канал для PAC не выбран.\n\
             function FindProxyForURL(url, host) {{\n  return \"DIRECT\";\n}}\n",
            crate::branding::APP_NAME
        )
    }
}
