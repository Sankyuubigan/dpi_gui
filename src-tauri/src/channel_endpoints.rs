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
}
