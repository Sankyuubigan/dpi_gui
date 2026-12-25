// Защита доменов самих прокси-узлов от scoped/global winws.
// Это транспортное исключение, а НЕ выборка сайтов в канал: VPN/прокси-узлы
// должны получать неповреждённые ClientHello, чтобы работал сам канал.

use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::str::FromStr;

/// Извлекает домены прокси-нод из текста yaml-конфига (ключи server/sni/
/// server-name/servername). IP-адреса и плейсхолдеры пропускаются: hostlist
/// winws — доменный. Строчный проход вместо полного парсинга yaml: платные
/// подписки бывают любыми, и ломать их парсером недопустимо.
pub fn node_domains_from_yaml(text: &str) -> Vec<String> {
    const KEYS: [&str; 4] = ["server", "sni", "server-name", "servername"];
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        let Some(colon) = t.find(':') else { continue };
        let key = t[..colon].trim().to_lowercase();
        if !KEYS.contains(&key.as_str()) {
            continue;
        }
        let val = t[colon + 1..].trim().trim_matches(['"', '\'']).to_lowercase();
        if val.is_empty() || val.starts_with("__") || val.contains('$') {
            continue;
        }
        // host:port → срезаем порт
        let host = val.rsplit_once(':').map_or(val.as_str(), |(h, _)| h);
        if host.is_empty() || IpAddr::from_str(host).is_ok() {
            continue;
        }
        if !out.iter().any(|d| d == host) {
            out.push(host.to_string());
        }
    }
    out
}


/// Домены нод из ответа демона `GET /api/endpoints` (JSON).
/// IP и плейсхолдеры пропускаются: `channel-exclude.txt` — доменный список.
pub fn node_domains_from_endpoints_json(body: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(arr) = v.get("endpoints").and_then(|e| e.as_array()) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for item in arr {
        let Some(host) = item.get("host").and_then(|h| h.as_str()) else {
            continue;
        };
        let host = host.trim().trim_matches(['"', '\'']).to_lowercase();
        if host.is_empty()
            || host.starts_with("__")
            || host.contains('$')
            || host.contains('{')
            || host == "127.0.0.1"
            || host == "localhost"
            || host == "::1"
            || IpAddr::from_str(&host).is_ok()
        {
            continue;
        }
        if !out.iter().any(|d| d == &host) {
            out.push(host);
        }
    }
    out
}

fn read_daemon_endpoints_body(data_dir: &Path) -> Result<String, String> {
    let server = fs::read_to_string(data_dir.join("server.json"))
        .map_err(|e| format!("server.json не прочитан: {e}"))?;
    let rec: serde_json::Value =
        serde_json::from_str(&server).map_err(|e| format!("server.json: {e}"))?;
    let port = rec
        .get("port")
        .and_then(|p| p.as_u64())
        .filter(|p| *p > 0 && *p <= u16::MAX as u64)
        .ok_or_else(|| "server.json: нет корректного port".to_string())? as u16;
    let token = fs::read_to_string(data_dir.join("control.token"))
        .map_err(|e| format!("control.token не прочитан: {e}"))?;
    let token = token.trim();
    if token.is_empty() {
        return Err("control.token пуст".into());
    }

    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let mut stream = TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(700),
    )
    .map_err(|e| format!("демон 127.0.0.1:{port} недоступен: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(700)));
    let req = format!(
        "GET /api/endpoints HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("запрос /api/endpoints: {e}"))?;
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .map_err(|e| format!("ответ /api/endpoints: {e}"))?;
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| "ответ демона без заголовков".to_string())?;
    let status = head.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        return Err(format!("демон ответил: {}", status.trim()));
    }
    Ok(body.to_string())
}

pub fn daemon_node_domains() -> Result<Vec<String>, String> {
    let dir = crate::config::get_app_dir()
        .parent()
        .map(|p| p.join("proxy-channels"))
        .ok_or_else(|| "не удалось определить путь данных плагина".to_string())?;
    let body = read_daemon_endpoints_body(&dir)?;
    Ok(node_domains_from_endpoints_json(&body))
}

pub fn write_channel_exclude(domains: &[String]) -> Result<usize, String> {
    let path = crate::config::get_app_dir()
        .join("lists")
        .join("defaults")
        .join("channel-exclude.txt");
    write_channel_exclude_to(&path, domains)
}

fn write_channel_exclude_to(path: &Path, domains: &[String]) -> Result<usize, String> {
    let mut body = String::from(
        "# Генерируется channel_endpoints.rs из активных конфигов — НЕ РЕДАКТИРОВАТЬ.\n",
    );
    for domain in domains {
        body.push_str(domain);
        body.push('\n');
    }
    fs::write(path, body).map_err(|e| format!("channel-exclude.txt не пишется: {e}"))?;
    Ok(domains.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_domains_skip_ips_and_placeholders() {
        let yaml = "proxies:\n  - name: a\n    server: node.example.com\n  - name: b\n    server: 1.2.3.4\n  - name: c\n    server: \"__PRIVATE__\"\n    sni: cdn.example.org\n    server-name: reality.name.net\n    servername: 'Quoted.Host'\n    server: host:8443\n";
        assert_eq!(
            node_domains_from_yaml(yaml),
            ["node.example.com", "cdn.example.org", "reality.name.net", "quoted.host", "host"]
        );
    }

    #[test]
    fn exclude_contains_only_supplied_node_domains() {
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../target/channel-endpoint-tests");
        fs::create_dir_all(&dir).expect("каталог тестов создаётся");
        let path = dir.join("channel-exclude.txt");
        let domains = vec![String::from("node.example.com")];
        assert_eq!(write_channel_exclude_to(&path, &domains), Ok(1));
        let text = fs::read_to_string(&path).expect("тестовый exclude читается");
        assert_eq!(
            text,
            "# Генерируется channel_endpoints.rs из активных конфигов — НЕ РЕДАКТИРОВАТЬ.\nnode.example.com\n"
        );
    }

    #[test]
    fn endpoints_json_keeps_only_public_domains() {
        let body = r#"{"endpoints":[
            {"host":"Node.Example.com","port":443},
            {"host":"203.0.113.10","port":443},
            {"host":"__PRIVATE__","port":443},
            {"host":"127.0.0.1","port":7904},
            {"host":"node.example.com","port":8443}
        ]}"#;
        assert_eq!(
            node_domains_from_endpoints_json(body),
            vec!["node.example.com".to_string()]
        );
        assert!(node_domains_from_endpoints_json("not json").is_empty());
    }

}
