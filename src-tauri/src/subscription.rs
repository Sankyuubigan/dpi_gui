//! Конвертер подписок (HAPP / v2ray / clash) в профиль канала «Платный».
//!
//! Вход — тело ответа по ссылке подписки: base64-список URI
//! (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `tuic://`),
//! обычный текст с URI или готовый YAML mihomo (пасс-тру как есть).
//! Выход — YAML, совместимый с контрактом `paid_countries`:
//! `rules: MATCH,ВЫХОД`, верхняя группа «ВЫХОД» — селектор из групп-стран
//! и одной URLTest-группы «⚡ Авто» (её `paid_countries::list` распознаёт
//! как «Авто»). Генератор чистый (без сети/файлов) — сеть в `proxy_core`.

use std::collections::{BTreeMap, HashSet};

use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_yaml::{Mapping, Value};

/// Верхняя группа профиля: на неё указывает `MATCH,<группа>`.
pub const TOP_GROUP: &str = "ВЫХОД";
/// Авто-группа (URLTest): `paid_countries` отдаёт её как пункт «⚡ Авто».
pub const AUTO_GROUP: &str = "⚡ Авто";
/// Группа узлов без распознанной страны.
pub const OTHER_COUNTRY: &str = "Прочее";
const AUTO_TEST_URL: &str = "https://www.gstatic.com/generate_204";

/// Разобранное тело подписки.
#[derive(Debug, Clone, PartialEq)]
pub enum DecodedBody {
    /// Список URI (по одному на строку).
    UriList(String),
    /// Готовый YAML mihomo — отдаётся как есть после проверки секций.
    MihomoYaml(String),
}

/// Результат конвертации: YAML профиля + статистика честности.
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileBuild {
    pub yaml: String,
    pub nodes: usize,
    pub warnings: Vec<String>,
}

/// Один узел подписки в нейтральном виде (до сериализации в YAML mihomo).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Node {
    pub name: String,
    pub kind: String,
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub password: String,
    pub cipher: String,
    pub alter_id: u32,
    pub tls: bool,
    pub sni: String,
    pub network: String,
    pub ws_path: String,
    pub ws_host: String,
    pub grpc_service: String,
    pub xhttp_path: String,
    pub xhttp_host: String,
    pub xhttp_mode: String,
    pub xhttp_extra: Option<serde_json::Value>,
    pub reality_pbk: String,
    pub reality_sid: String,
    pub fingerprint: String,
    pub flow: String,
    pub alpn: Vec<String>,
    pub skip_cert: bool,
    pub obfs: String,
    pub obfs_password: String,
}

/// Декодировать тело ответа подписки: YAML mihomo, base64-URI или plain-URI.
pub fn decode_body(raw: &str) -> Result<DecodedBody, String> {
    let text = raw.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Err(String::from("пустой ответ подписки"));
    }
    if looks_like_mihomo(text) {
        return Ok(DecodedBody::MihomoYaml(text.to_string()));
    }
    if !text.contains("://") {
        if let Some(decoded) = b64_text(text) {
            if looks_like_mihomo(&decoded) {
                return Ok(DecodedBody::MihomoYaml(decoded));
            }
            if decoded.contains("://") {
                return Ok(DecodedBody::UriList(decoded));
            }
        }
    }
    if text.contains("://") {
        return Ok(DecodedBody::UriList(text.to_string()));
    }
    Err(String::from(
        "ответ подписки не распознан: ни список URI, ни YAML mihomo",
    ))
}

/// Секции, по которым YAML считается профилем mihomo/clash.
pub fn looks_like_mihomo(text: &str) -> bool {
    ["proxies:", "proxy-providers:", "proxy-groups:"]
        .iter()
        .any(|k| text.contains(k))
}

/// Разобрать список URI. Битые/неподдержанные строки — в `warnings`, не молча.
pub fn parse_uri_list(text: &str) -> (Vec<Node>, Vec<String>) {
    let mut nodes = Vec::new();
    let mut warnings = Vec::new();
    let mut used = HashSet::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_uri(line) {
            Ok(mut node) => {
                // Неизвестный транспорт (httpupgrade/kcp/…) render_profile
                // молча отрисует как TCP — честно предупреждаем (22-ответ, B1).
                if !node.network.is_empty()
                    && !matches!(node.network.as_str(), "tcp" | "ws" | "grpc" | "xhttp")
                {
                    warnings.push(format!(
                        "строка {}: сеть «{}» не поддерживается — узел пойдёт как TCP",
                        idx + 1,
                        node.network
                    ));
                }
                node.name = unique_name(&node.name, &mut used);
                nodes.push(node);
            }
            Err(e) => warnings.push(format!("строка {}: {}", idx + 1, e)),
        }
    }
    (nodes, warnings)
}

/// Построить профиль из разобранного тела подписки.
pub fn build_profile(decoded: &DecodedBody) -> Result<ProfileBuild, String> {
    match decoded {
        DecodedBody::MihomoYaml(text) => {
            // Пасс-тру: честно проверяем, что это YAML с прокси-секцией.
            let root: Value = serde_yaml::from_str(text)
                .map_err(|e| format!("подписка похожа на YAML, но не разбирается: {}", e))?;
            let map = root
                .as_mapping()
                .ok_or("YAML подписки должен быть отображением (mapping)")?;
            let has_proxies = map.contains_key(Value::String("proxies".into()))
                || map.contains_key(Value::String("proxy-providers".into()));
            if !has_proxies {
                return Err(String::from(
                    "YAML подписки без секции proxies / proxy-providers",
                ));
            }
            let nodes = map
                .get(Value::String("proxies".into()))
                .and_then(|v| v.as_sequence())
                .map(|s| s.len())
                .unwrap_or(0);
            Ok(ProfileBuild {
                yaml: text.clone(),
                nodes,
                warnings: Vec::new(),
            })
        }
        DecodedBody::UriList(text) => {
            let (nodes, warnings) = parse_uri_list(text);
            if nodes.is_empty() {
                let detail = if warnings.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", warnings.join("; "))
                };
                return Err(format!(
                    "в подписке нет поддерживаемых узлов{}",
                    detail
                ));
            }
            let yaml = render_profile(&nodes)?;
            Ok(ProfileBuild {
                yaml,
                nodes: nodes.len(),
                warnings,
            })
        }
    }
}

// ===================== Генерация mihomo-YAML =====================

/// Иерархия под контракт `paid_countries`: страны (Selector) + «⚡ Авто»
/// (URLTest) внутри верхнего селектора «ВЫХОД», `rules: MATCH,ВЫХОД`.
pub fn render_profile(nodes: &[Node]) -> Result<String, String> {
    if nodes.is_empty() {
        return Err(String::from("нет узлов для профиля"));
    }
    let mut countries: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut labels: BTreeMap<String, String> = BTreeMap::new();
    let mut other: Vec<String> = Vec::new();
    for n in nodes {
        let (code, label) = country_of(&n.name);
        if code == "OTHER" {
            other.push(n.name.clone());
        } else {
            countries.entry(code.clone()).or_default().push(n.name.clone());
            labels.insert(code, label);
        }
    }

    let mut groups: Vec<Value> = Vec::new();
    let mut top_members: Vec<Value> = Vec::new();
    for (code, members) in &countries {
        let label = labels.get(code).cloned().unwrap_or_else(|| code.clone());
        groups.push(fallback_group_value(&label, &members.iter().map(String::as_str).collect::<Vec<_>>()));
        top_members.push(Value::String(label));
    }
    if !other.is_empty() || countries.is_empty() {
        let members: Vec<&str> = if other.is_empty() {
            // Страны не распознаны ни у одного узла — кладём все в «Прочее».
            nodes.iter().map(|n| n.name.as_str()).collect()
        } else {
            other.iter().map(String::as_str).collect()
        };
        groups.push(fallback_group_value(OTHER_COUNTRY, &members));
        top_members.push(Value::String(OTHER_COUNTRY.to_string()));
    }

    // «⚡ Авто» — URLTest по всем узлам (paid_countries видит её как auto).
    let all_names: Vec<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
    let mut auto = Mapping::new();
    auto.insert(s("name"), s(AUTO_GROUP));
    auto.insert(s("type"), s("url-test"));
    auto.insert(s("url"), s(AUTO_TEST_URL));
    auto.insert(s("interval"), Value::from(300u64));
    auto.insert(s("tolerance"), Value::from(50u64));
    auto.insert(s("proxies"), seq(&all_names));
    groups.push(Value::Mapping(auto));
    top_members.push(Value::String(AUTO_GROUP.to_string()));

    groups.push(group_value(TOP_GROUP, "select", &top_members.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>()));

    let mut root = Mapping::new();
    root.insert(s("mixed-port"), Value::from(7897u64));
    root.insert(s("allow-lan"), Value::Bool(false));
    root.insert(s("mode"), s("rule"));
    root.insert(s("log-level"), s("info"));
    root.insert(s("ipv6"), Value::Bool(false));
    root.insert(s("external-controller"), s("127.0.0.1:9097"));

    let mut dns = Mapping::new();
    dns.insert(s("enable"), Value::Bool(true));
    dns.insert(s("enhanced-mode"), s("redir-host"));
    dns.insert(
        s("default-nameserver"),
        seq(&["1.1.1.1", "8.8.8.8"]),
    );
    dns.insert(
        s("nameserver"),
        seq(&["https://dns.google/dns-query", "https://1.1.1.1/dns-query"]),
    );
    root.insert(s("dns"), Value::Mapping(dns));

    root.insert(
        s("proxies"),
        Value::Sequence(nodes.iter().map(node_to_yaml).collect()),
    );
    root.insert(s("proxy-groups"), Value::Sequence(groups));
    root.insert(
        s("rules"),
        Value::Sequence(vec![Value::String(format!("MATCH,{}", TOP_GROUP))]),
    );
    serde_yaml::to_string(&Value::Mapping(root))
        .map_err(|e| format!("не сериализовать профиль: {}", e))
}

fn group_value(name: &str, kind: &str, members: &[&str]) -> Value {
    let mut m = Mapping::new();
    m.insert(s("name"), s(name));
    m.insert(s("type"), s(kind));
    m.insert(s("proxies"), seq(members));
    Value::Mapping(m)
}

/// Группа-страна: `fallback` (13-ответ §6). UI обещал автопереключение внутри
/// страны, а `select` его не делал — юзер вручную сидел на мёртвой ноде.
/// `fallback` держит первую живую по url-test (интервал 180с), ручной выбор
/// конкретной ноды — отдельная настройка позже.
fn fallback_group_value(name: &str, members: &[&str]) -> Value {
    let mut m = Mapping::new();
    m.insert(s("name"), s(name));
    m.insert(s("type"), s("fallback"));
    m.insert(s("url"), s(AUTO_TEST_URL));
    m.insert(s("interval"), Value::from(180u64));
    m.insert(s("proxies"), seq(members));
    Value::Mapping(m)
}

fn s(v: &str) -> Value {
    Value::String(v.to_string())
}

fn seq(items: &[&str]) -> Value {
    Value::Sequence(items.iter().map(|x| Value::String((*x).to_string())).collect())
}

fn json_scalar_to_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn json_headers_to_yaml(v: &serde_json::Value) -> Option<Value> {
    let obj = v.as_object()?;
    let mut h = Mapping::new();
    for (k, val) in obj {
        if let Some(sv) = json_scalar_to_string(val) {
            h.insert(s(k), s(&sv));
        }
    }
    if h.is_empty() { None } else { Some(Value::Mapping(h)) }
}

/// Xray `extra.xmux` → mihomo `reuse-settings` (поля сверены с mihomo v1.19.34).
fn xmux_to_yaml(v: &serde_json::Value) -> Option<Value> {
    let obj = v.as_object()?;
    const FIELDS: [(&str, &str); 6] = [
        ("maxConnections", "max-connections"),
        ("maxConcurrency", "max-concurrency"),
        ("cMaxReuseTimes", "c-max-reuse-times"),
        ("hMaxRequestTimes", "h-max-request-times"),
        ("hMaxReusableSecs", "h-max-reusable-secs"),
        ("hKeepAlivePeriod", "h-keep-alive-period"),
    ];
    let mut out = Mapping::new();
    for (src, dst) in FIELDS {
        let Some(val) = obj.get(src) else { continue };
        if dst == "h-keep-alive-period" {
            let n = val.as_i64().or_else(|| {
                val.as_str().and_then(|x| x.trim().parse::<i64>().ok())
            });
            if let Some(n) = n {
                out.insert(s(dst), Value::from(n));
            }
        } else if let Some(sv) = json_scalar_to_string(val) {
            if !sv.is_empty() {
                out.insert(s(dst), s(&sv));
            }
        }
    }
    if out.is_empty() { None } else { Some(Value::Mapping(out)) }
}

/// Xray `extra.downloadSettings` → mihomo `download-settings`.
fn download_settings_to_yaml(v: &serde_json::Value) -> Option<Value> {
    let obj = v.as_object()?;
    let mut out = Mapping::new();
    if let Some(server) = obj
        .get("address")
        .or_else(|| obj.get("server"))
        .and_then(json_scalar_to_string)
    {
        if !server.is_empty() {
            out.insert(s("server"), s(&server));
        }
    }
    if let Some(port) = obj.get("port").and_then(|x| {
        x.as_u64()
            .or_else(|| x.as_str().and_then(|y| y.trim().parse::<u64>().ok()))
    }) {
        out.insert(s("port"), Value::from(port));
    }
    if let Some(sec) = obj.get("security").and_then(|x| x.as_str()) {
        out.insert(s("tls"), Value::Bool(sec.eq_ignore_ascii_case("tls")));
    }
    if let Some(ts) = obj.get("tlsSettings").and_then(|x| x.as_object()) {
        if let Some(sni) = ts
            .get("serverName")
            .or_else(|| ts.get("sni"))
            .and_then(json_scalar_to_string)
        {
            if !sni.is_empty() {
                out.insert(s("sni"), s(&sni));
            }
        }
    }
    if let Some(xs) = obj
        .get("xhttpSettings")
        .or_else(|| obj.get("xhttpOptions"))
        .and_then(|x| x.as_object())
    {
        if let Some(path) = xs.get("path").and_then(json_scalar_to_string) {
            if !path.is_empty() {
                out.insert(s("path"), s(&path));
            }
        }
        if let Some(host) = xs.get("host").and_then(json_scalar_to_string) {
            if !host.is_empty() {
                out.insert(s("host"), s(&host));
            }
        }
        if let Some(hdrs) = xs.get("headers").and_then(json_headers_to_yaml) {
            out.insert(s("headers"), hdrs);
        }
        if let Some(rs) = xs.get("extra").and_then(|e| e.get("xmux")).and_then(xmux_to_yaml) {
            out.insert(s("reuse-settings"), rs);
        }
    }
    if out.is_empty() { None } else { Some(Value::Mapping(out)) }
}

/// Перенести поля Xray `extra` в `xhttp-opts` mihomo (только реально
/// поддерживаемые mihomo v1.19.34 ключи; неизвестные не выдумываем).
fn apply_xhttp_extra(xo: &mut Mapping, extra: &serde_json::Value) {
    let Some(obj) = extra.as_object() else { return };
    const STRING_FIELDS: [(&str, &str); 9] = [
        ("xPaddingBytes", "x-padding-bytes"),
        ("xPaddingHeader", "x-padding-header"),
        ("xPaddingMethod", "x-padding-method"),
        ("xPaddingPlacement", "x-padding-placement"),
        ("xPaddingKey", "x-padding-key"),
        ("scMaxEachPostBytes", "sc-max-each-post-bytes"),
        ("sessionPlacement", "session-placement"),
        ("uplinkChunkSize", "uplink-chunk-size"),
        ("sessionLength", "session-length"),
    ];
    for (src, dst) in STRING_FIELDS {
        if let Some(val) = obj.get(src).and_then(json_scalar_to_string) {
            if !val.is_empty() {
                xo.insert(s(dst), s(&val));
            }
        }
    }
    if let Some(b) = obj.get("noGRPCHeader").and_then(|x| x.as_bool()) {
        xo.insert(s("no-grpc-header"), Value::Bool(b));
    }
    if let Some(hdrs) = obj.get("headers").and_then(json_headers_to_yaml) {
        xo.insert(s("headers"), hdrs);
    }
    if let Some(rs) = obj.get("xmux").and_then(xmux_to_yaml) {
        xo.insert(s("reuse-settings"), rs);
    }
    if let Some(ds) = obj.get("downloadSettings").and_then(download_settings_to_yaml) {
        xo.insert(s("download-settings"), ds);
    }
}

/// Сериализация узла в словарь proxy mihomo (только применимые к типу поля).
pub fn node_to_yaml(n: &Node) -> Value {
    let mut m = Mapping::new();
    m.insert(s("name"), s(&n.name));
    m.insert(s("type"), s(&n.kind));
    m.insert(s("server"), s(&n.server));
    m.insert(s("port"), Value::from(n.port as u64));
    match n.kind.as_str() {
        "vless" => {
            m.insert(s("uuid"), s(&n.uuid));
            m.insert(s("udp"), Value::Bool(true));
            if n.tls {
                m.insert(s("tls"), Value::Bool(true));
            }
            if !n.sni.is_empty() {
                m.insert(s("servername"), s(&n.sni));
            }
            if !n.flow.is_empty() {
                m.insert(s("flow"), s(&n.flow));
            }
            if !n.reality_pbk.is_empty() {
                let mut ro = Mapping::new();
                ro.insert(s("public-key"), s(&n.reality_pbk));
                if !n.reality_sid.is_empty() {
                    ro.insert(s("short-id"), s(&n.reality_sid));
                }
                m.insert(s("reality-opts"), Value::Mapping(ro));
            }
        }
        "vmess" => {
            m.insert(s("uuid"), s(&n.uuid));
            m.insert(s("alterId"), Value::from(n.alter_id as u64));
            let cipher = if n.cipher.is_empty() { "auto" } else { n.cipher.as_str() };
            m.insert(s("cipher"), s(cipher));
            m.insert(s("udp"), Value::Bool(true));
            if n.tls {
                m.insert(s("tls"), Value::Bool(true));
            }
            if !n.sni.is_empty() {
                m.insert(s("servername"), s(&n.sni));
            }
        }
        "trojan" => {
            m.insert(s("password"), s(&n.password));
            m.insert(s("udp"), Value::Bool(true));
            if !n.sni.is_empty() {
                m.insert(s("sni"), s(&n.sni));
            }
        }
        "ss" => {
            m.insert(s("cipher"), s(&n.cipher));
            m.insert(s("password"), s(&n.password));
            m.insert(s("udp"), Value::Bool(true));
        }
        "hysteria2" => {
            m.insert(s("password"), s(&n.password));
            if !n.sni.is_empty() {
                m.insert(s("sni"), s(&n.sni));
            }
            if !n.obfs.is_empty() {
                m.insert(s("obfs"), s(&n.obfs));
            }
            if !n.obfs_password.is_empty() {
                m.insert(s("obfs-password"), s(&n.obfs_password));
            }
        }
        "tuic" => {
            m.insert(s("uuid"), s(&n.uuid));
            m.insert(s("password"), s(&n.password));
            if !n.sni.is_empty() {
                m.insert(s("sni"), s(&n.sni));
            }
        }
        _ => {}
    }
    if !n.fingerprint.is_empty() {
        m.insert(s("client-fingerprint"), s(&n.fingerprint));
    }
    if n.skip_cert {
        m.insert(s("skip-cert-verify"), Value::Bool(true));
    }
    if !n.alpn.is_empty() {
        m.insert(s("alpn"), seq(&n.alpn.iter().map(String::as_str).collect::<Vec<_>>()));
    }
    if n.network == "ws" {
        let mut ws = Mapping::new();
        if !n.ws_path.is_empty() {
            ws.insert(s("path"), s(&n.ws_path));
        }
        if !n.ws_host.is_empty() {
            let mut h = Mapping::new();
            h.insert(s("Host"), s(&n.ws_host));
            ws.insert(s("headers"), Value::Mapping(h));
        }
        if !ws.is_empty() {
            m.insert(s("ws-opts"), Value::Mapping(ws));
        }
        m.insert(s("network"), s("ws"));
    } else if n.network == "grpc" {
        let mut g = Mapping::new();
        if !n.grpc_service.is_empty() {
            g.insert(s("grpc-service-name"), s(&n.grpc_service));
        }
        m.insert(s("grpc-opts"), Value::Mapping(g));
        m.insert(s("network"), s("grpc"));
    } else if n.network == "xhttp" {
        let mut xo = Mapping::new();
        if !n.xhttp_path.is_empty() {
            xo.insert(s("path"), s(&n.xhttp_path));
        }
        if !n.xhttp_host.is_empty() {
            xo.insert(s("host"), s(&n.xhttp_host));
        }
        if !n.xhttp_mode.is_empty() {
            xo.insert(s("mode"), s(&n.xhttp_mode));
        }
        if let Some(extra) = &n.xhttp_extra {
            apply_xhttp_extra(&mut xo, extra);
        }
        if !xo.is_empty() {
            m.insert(s("xhttp-opts"), Value::Mapping(xo));
        }
        m.insert(s("network"), s("xhttp"));
    }
    Value::Mapping(m)
}

// ===================== Страны =====================

fn flag_code(name: &str) -> Option<String> {
    let chars: Vec<char> = name.chars().collect();
    for w in chars.windows(2) {
        let a = w[0] as u32;
        let b = w[1] as u32;
        if (0x1F1E6..=0x1F1FF).contains(&a) && (0x1F1E6..=0x1F1FF).contains(&b) {
            let ca = (b'A' + (a - 0x1F1E6) as u8) as char;
            let cb = (b'A' + (b - 0x1F1E6) as u8) as char;
            return Some(format!("{}{}", ca, cb));
        }
    }
    None
}

fn flag_emoji(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_uppercase())
        .filter_map(|c| char::from_u32(0x1F1E6 + (c as u32 - 'A' as u32)))
        .collect()
}

/// Распространённые страны подписок: слова в имени узла → ISO-код.
const COUNTRY_WORDS: &[(&str, &str)] = &[
    ("netherlands", "NL"), ("нидерланды", "NL"), ("голландия", "NL"), ("holland", "NL"),
    ("germany", "DE"), ("германия", "DE"), ("deutschland", "DE"),
    ("usa", "US"), ("united states", "US"), ("сша", "US"), ("америка", "US"), ("america", "US"),
    ("finland", "FI"), ("финляндия", "FI"),
    ("poland", "PL"), ("польша", "PL"),
    ("france", "FR"), ("франция", "FR"),
    ("united kingdom", "GB"), ("britain", "GB"), ("великобритания", "GB"), ("англия", "GB"), ("london", "GB"),
    ("turkey", "TR"), ("турция", "TR"), ("istanbul", "TR"),
    ("russia", "RU"), ("россия", "RU"), ("moscow", "RU"), ("спб", "RU"),
    ("japan", "JP"), ("япония", "JP"), ("tokyo", "JP"),
    ("singapore", "SG"), ("сингапур", "SG"),
    ("sweden", "SE"), ("швеция", "SE"),
    ("switzerland", "CH"), ("швейцария", "CH"),
    ("austria", "AT"), ("австрия", "AT"),
    ("czech", "CZ"), ("чехия", "CZ"),
    ("italy", "IT"), ("италия", "IT"),
    ("spain", "ES"), ("испания", "ES"),
    ("canada", "CA"), ("канада", "CA"),
    ("kazakhstan", "KZ"), ("казахстан", "KZ"),
    ("latvia", "LV"), ("латвия", "LV"),
    ("lithuania", "LT"), ("литва", "LT"),
    ("estonia", "EE"), ("эстония", "EE"),
    ("romania", "RO"), ("румыния", "RO"),
    ("bulgaria", "BG"), ("болгария", "BG"),
    ("moldova", "MD"), ("молдова", "MD"),
    ("ukraine", "UA"), ("украина", "UA"),
    ("india", "IN"), ("индия", "IN"),
    ("south korea", "KR"), ("корея", "KR"), ("korea", "KR"),
    ("hong kong", "HK"), ("гонконг", "HK"),
    ("taiwan", "TW"), ("тайвань", "TW"),
    ("australia", "AU"), ("австралия", "AU"),
    ("brazil", "BR"), ("бразилия", "BR"),
    ("norway", "NO"), ("норвегия", "NO"),
    ("denmark", "DK"), ("дания", "DK"),
    ("belgium", "BE"), ("бельгия", "BE"),
    ("hungary", "HU"), ("венгрия", "HU"),
    ("greece", "GR"), ("греция", "GR"),
    ("israel", "IL"), ("израиль", "IL"),
    ("emirates", "AE"), ("эмираты", "AE"), ("dubai", "AE"), ("дубай", "AE"),
];

const COUNTRY_CODES: &[&str] = &[
    "NL", "DE", "US", "FI", "PL", "FR", "GB", "TR", "RU", "JP", "SG", "SE", "CH", "AT",
    "CZ", "IT", "ES", "CA", "KZ", "LV", "LT", "EE", "RO", "BG", "MD", "UA", "IN", "KR",
    "HK", "TW", "AU", "BR", "NO", "DK", "BE", "HU", "GR", "IL", "AE",
];

/// Страна узла по имени: флаг-эмодзи → слово-название → 2-буквенный токен.
/// Возвращает (код, подпись группы); для нераспознанных — ("OTHER", «Прочее»).
pub fn country_of(name: &str) -> (String, String) {
    if let Some(code) = flag_code(name) {
        let label = format!("{} {}", flag_emoji(&code), code);
        return (code, label);
    }
    let lower = name.to_lowercase();
    for (word, code) in COUNTRY_WORDS {
        if lower.contains(word) {
            let label = format!("{} {}", flag_emoji(code), code);
            return ((*code).to_string(), label);
        }
    }
    for tok in name.split(|c: char| !c.is_ascii_alphanumeric()) {
        let up = tok.to_ascii_uppercase();
        if up.len() == 2 && COUNTRY_CODES.contains(&up.as_str()) {
            let label = format!("{} {}", flag_emoji(&up), up);
            return (up, label);
        }
    }
    ("OTHER".to_string(), OTHER_COUNTRY.to_string())
}

// ===================== Парсинг URI =====================

fn parse_uri(line: &str) -> Result<Node, String> {
    let (scheme, rest) = line
        .split_once("://")
        .ok_or_else(|| format!("не URI (нет «://»): «{}»", truncate(line, 40)))?;
    match scheme.to_ascii_lowercase().as_str() {
        "vless" => parse_vless(rest),
        "vmess" => parse_vmess(rest),
        "trojan" => parse_trojan(rest),
        "ss" => parse_ss(rest),
        "hysteria2" | "hy2" => parse_hysteria2(rest),
        "tuic" => parse_tuic(rest),
        other => Err(format!("схема «{}» не поддерживается", other)),
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max).collect();
        format!("{}…", t)
    }
}

/// Отделить `#name` и `?query` от основной части URI.
fn split_uri_parts(rest: &str) -> (&str, Vec<(String, String)>, String) {
    let (body, frag) = match rest.split_once('#') {
        Some((b, f)) => (b, percent_decode(f)),
        None => (rest, String::new()),
    };
    let (main, query) = match body.split_once('?') {
        Some((m, q)) => (m, q),
        None => (body, ""),
    };
    (main, query_pairs(query), frag.trim().to_string())
}

/// `userinfo@host:port` → (userinfo, host, port).
fn split_userinfo_hostport(main: &str) -> Result<(&str, String, u16), String> {
    let (userinfo, hostport) = main
        .rsplit_once('@')
        .ok_or_else(|| format!("нет «@» в «{}»", truncate(main, 40)))?;
    let (host, port) = split_host_port(hostport)?;
    Ok((userinfo, host, port))
}

fn split_host_port(s: &str) -> Result<(String, u16), String> {
    if let Some(rest) = s.strip_prefix('[') {
        let end = rest
            .find(']')
            .ok_or_else(|| format!("битый IPv6-адрес «{}»", truncate(s, 40)))?;
        let host = rest[..end].to_string();
        let port_str = rest[end + 1..]
            .strip_prefix(':')
            .ok_or_else(|| format!("не указан порт в «{}»", truncate(s, 40)))?;
        let port = parse_port(port_str)?;
        return Ok((host, port));
    }
    let (host, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("не указан порт в «{}»", truncate(s, 40)))?;
    if host.is_empty() {
        return Err(format!("пустой сервер в «{}»", truncate(s, 40)));
    }
    Ok((host.to_string(), parse_port(port_str)?))
}

/// Порт; для hysteria2-диапазонов («443,5000-6000») берём первый номер.
fn parse_port(s: &str) -> Result<u16, String> {
    let first = s.split([',', '-', '/']).next().unwrap_or("").trim();
    let port: u16 = first
        .parse()
        .map_err(|_| format!("неверный порт «{}»", truncate(s, 20)))?;
    if port == 0 {
        return Err(String::from("порт 0"));
    }
    Ok(port)
}

fn parse_vless(rest: &str) -> Result<Node, String> {
    let (main, q, frag) = split_uri_parts(rest);
    let (userinfo, host, port) = split_userinfo_hostport(main)?;
    let uuid = percent_decode(userinfo);
    if uuid.is_empty() {
        return Err(String::from("vless: пустой uuid"));
    }
    let qget = |k: &str| { let k = k.to_ascii_lowercase(); q.iter().find(|(key, _)| *key == k).map(|(_, v)| v.as_str()) };
    let security = qget("security").unwrap_or("none").to_ascii_lowercase();
    let tls = security == "tls" || security == "reality";
    let mut n = Node {
        name: frag,
        kind: String::from("vless"),
        server: host.clone(),
        port,
        uuid,
        tls,
        ..Default::default()
    };
    n.sni = qget("sni").or_else(|| qget("peer")).unwrap_or(if tls { host.as_str() } else { "" }).to_string();
    n.flow = qget("flow").unwrap_or("").to_string();
    n.network = qget("type").unwrap_or("tcp").to_ascii_lowercase();
    n.ws_path = qget("path").unwrap_or("").to_string();
    n.ws_host = qget("host").unwrap_or("").to_string();
    n.grpc_service = qget("serviceName").unwrap_or("").to_string();
    n.fingerprint = qget("fp").unwrap_or("").to_string();
    if n.network == "xhttp" {
        n.xhttp_path = n.ws_path.clone();
        n.xhttp_host = n.ws_host.clone();
        n.xhttp_mode = qget("mode").unwrap_or("").to_string();
        if let Some(raw) = qget("extra").filter(|v| !v.trim().is_empty()) {
            let extra: serde_json::Value = serde_json::from_str(raw)
                .map_err(|e| format!("vless xhttp: extra не JSON: {}", e))?;
            n.xhttp_extra = Some(extra);
        }
    }
    if security == "reality" {
        n.reality_pbk = qget("pbk").unwrap_or("").to_string();
        n.reality_sid = qget("sid").unwrap_or("").to_string();
        // Инцидент 24.12.26 (paid-3 kaonashi): mihomo с client-fingerprint
        // firefox висит до context deadline exceeded, а chrome/edge/safari/ios
        // проходят. Для Reality нормализуем firefox в chrome, пустой fp — тоже.
        let fp = n.fingerprint.to_ascii_lowercase();
        if fp.is_empty() || fp == "firefox" {
            n.fingerprint = String::from("chrome");
        } else {
            n.fingerprint = fp;
        }
        if n.reality_pbk.is_empty() {
            return Err(String::from("vless reality без pbk"));
        }
    }
    n.alpn = qget("alpn")
        .map(|v| v.split(',').filter(|x| !x.is_empty()).map(String::from).collect())
        .unwrap_or_default();
    n.skip_cert = truthy(qget("allowInsecure")) || truthy(qget("insecure"));
    Ok(n)
}

fn parse_vmess(rest: &str) -> Result<Node, String> {
    let main = rest.split('#').next().unwrap_or(rest);
    let decoded = b64_text(main.trim()).ok_or("vmess: payload не base64")?;
    let v: serde_json::Value = serde_json::from_str(&decoded)
        .map_err(|e| format!("vmess: JSON не разобран: {}", e))?;
    // null/number/bool в vmess-JSON не должны становиться строками "null"
    // (22-ответ, B1: `sni: "null"` ломал TLS-опции узла).
    let get_str = |k: &str| -> String {
        match v.get(k) {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Number(n)) => n.to_string(),
            Some(serde_json::Value::Bool(b)) => b.to_string(),
            Some(serde_json::Value::Null) | None => String::new(),
            Some(other) => other.to_string(),
        }
    };
    let server = get_str("add");
    if server.is_empty() {
        return Err(String::from("vmess: пустой add (сервер)"));
    }
    let port = parse_port(&get_str("port"))?;
    let uuid = get_str("id");
    if uuid.is_empty() {
        return Err(String::from("vmess: пустой id (uuid)"));
    }
    let net = get_str("net").to_ascii_lowercase();
    let tls = get_str("tls").eq_ignore_ascii_case("tls");
    let mut n = Node {
        name: get_str("ps"),
        kind: String::from("vmess"),
        server: server.clone(),
        port,
        uuid,
        alter_id: get_str("aid").parse().unwrap_or(0),
        cipher: get_str("scy"),
        tls,
        network: if net.is_empty() { String::from("tcp") } else { net },
        ..Default::default()
    };
    n.sni = get_str("sni");
    if n.sni.is_empty() && tls {
        n.sni = server;
    }
    n.ws_path = get_str("path");
    n.ws_host = get_str("host");
    n.fingerprint = get_str("fp");
    if n.network == "xhttp" {
        n.xhttp_path = n.ws_path.clone();
        n.xhttp_host = n.ws_host.clone();
        n.xhttp_mode = get_str("mode");
        let raw = get_str("extra");
        if !raw.trim().is_empty() {
            let extra: serde_json::Value = serde_json::from_str(&raw)
                .map_err(|e| format!("vmess xhttp: extra не JSON: {}", e))?;
            n.xhttp_extra = Some(extra);
        }
    }
    let alpn = get_str("alpn");
    if !alpn.is_empty() {
        n.alpn = alpn.split(',').filter(|x| !x.is_empty()).map(String::from).collect();
    }
    if n.network == "grpc" && n.grpc_service.is_empty() {
        n.grpc_service = get_str("path");
    }
    n.skip_cert = get_str("allowInsecure") == "1" || get_str("verify_cert") == "0";
    Ok(n)
}

fn parse_trojan(rest: &str) -> Result<Node, String> {
    let (main, q, frag) = split_uri_parts(rest);
    let (userinfo, host, port) = split_userinfo_hostport(main)?;
    let password = percent_decode(userinfo);
    if password.is_empty() {
        return Err(String::from("trojan: пустой пароль"));
    }
    let qget = |k: &str| { let k = k.to_ascii_lowercase(); q.iter().find(|(key, _)| *key == k).map(|(_, v)| v.as_str()) };
    let mut n = Node {
        name: frag,
        kind: String::from("trojan"),
        server: host.clone(),
        port,
        password,
        tls: true,
        ..Default::default()
    };
    n.sni = qget("sni").or_else(|| qget("peer")).unwrap_or(host.as_str()).to_string();
    n.network = qget("type").unwrap_or("tcp").to_ascii_lowercase();
    n.ws_path = qget("path").unwrap_or("").to_string();
    n.ws_host = qget("host").unwrap_or("").to_string();
    n.grpc_service = qget("serviceName").unwrap_or("").to_string();
    n.fingerprint = qget("fp").unwrap_or("").to_string();
    if n.network == "xhttp" {
        n.xhttp_path = n.ws_path.clone();
        n.xhttp_host = n.ws_host.clone();
        n.xhttp_mode = qget("mode").unwrap_or("").to_string();
        if let Some(raw) = qget("extra").filter(|v| !v.trim().is_empty()) {
            let extra: serde_json::Value = serde_json::from_str(raw)
                .map_err(|e| format!("trojan xhttp: extra не JSON: {}", e))?;
            n.xhttp_extra = Some(extra);
        }
    }
    n.alpn = qget("alpn")
        .map(|v| v.split(',').filter(|x| !x.is_empty()).map(String::from).collect())
        .unwrap_or_default();
    n.skip_cert = truthy(qget("allowInsecure")) || truthy(qget("insecure"));
    Ok(n)
}

fn parse_ss(rest: &str) -> Result<Node, String> {
    let (main, _q, frag) = split_uri_parts(rest);
    // SIP002: userinfo@host:port (userinfo = base64 или plain method:password).
    // Legacy: весь main — base64 от «method:password@host:port».
    let (raw_info, hostport): (String, String) = if main.contains('@') {
        let (ui, hp) = main
            .rsplit_once('@')
            .ok_or_else(|| format!("ss: нет «@» в «{}»", truncate(main, 40)))?;
        (percent_decode(ui), hp.to_string())
    } else {
        let decoded = b64_text(main)
            .ok_or_else(|| String::from("ss: legacy-ссылка не base64"))?;
        let (ui, hp) = decoded
            .rsplit_once('@')
            .ok_or("ss: в legacy base64 нет «password@host:port»")?;
        (ui.to_string(), hp.to_string())
    };
    let (host, port) = split_host_port(&hostport)?;
    let (method, password) = if let Some((m, p)) = raw_info.split_once(':') {
        (m.to_string(), p.to_string())
    } else {
        let decoded = b64_text(&raw_info)
            .ok_or("ss: userinfo не base64 и без «method:password»")?;
        let (m, p) = decoded
            .split_once(':')
            .ok_or("ss: в base64 нет «method:password»")?;
        (m.to_string(), p.to_string())
    };
    if method.is_empty() || password.is_empty() {
        return Err(String::from("ss: пустой метод или пароль"));
    }
    Ok(Node {
        name: frag,
        kind: String::from("ss"),
        server: host,
        port,
        cipher: method,
        password,
        ..Default::default()
    })
}

fn parse_hysteria2(rest: &str) -> Result<Node, String> {
    let (main, q, frag) = split_uri_parts(rest);
    let (userinfo, host, port) = split_userinfo_hostport(main)?;
    let password = percent_decode(userinfo);
    if password.is_empty() {
        return Err(String::from("hysteria2: пустой пароль"));
    }
    let qget = |k: &str| { let k = k.to_ascii_lowercase(); q.iter().find(|(key, _)| *key == k).map(|(_, v)| v.as_str()) };
    let mut n = Node {
        name: frag,
        kind: String::from("hysteria2"),
        server: host.clone(),
        port,
        password,
        tls: true,
        ..Default::default()
    };
    n.sni = qget("sni").or_else(|| qget("peer")).unwrap_or(host.as_str()).to_string();
    n.skip_cert = truthy(qget("insecure")) || truthy(qget("allowInsecure"));
    n.obfs = qget("obfs").unwrap_or("").to_string();
    n.obfs_password = qget("obfs-password")
        .or_else(|| qget("obfs_password"))
        .unwrap_or("")
        .to_string();
    Ok(n)
}

fn parse_tuic(rest: &str) -> Result<Node, String> {
    let (main, q, frag) = split_uri_parts(rest);
    let (userinfo, host, port) = split_userinfo_hostport(main)?;
    let info = percent_decode(userinfo);
    let (uuid, password) = info
        .split_once(':')
        .ok_or("tuic: userinfo должен быть uuid:password")?;
    if uuid.is_empty() || password.is_empty() {
        return Err(String::from("tuic: пустой uuid или пароль"));
    }
    let qget = |k: &str| { let k = k.to_ascii_lowercase(); q.iter().find(|(key, _)| *key == k).map(|(_, v)| v.as_str()) };
    let mut n = Node {
        name: frag,
        kind: String::from("tuic"),
        server: host.clone(),
        port,
        uuid: uuid.to_string(),
        password: password.to_string(),
        tls: true,
        ..Default::default()
    };
    n.sni = qget("sni").or_else(|| qget("peer")).unwrap_or(host.as_str()).to_string();
    n.alpn = qget("alpn")
        .map(|v| v.split(',').filter(|x| !x.is_empty()).map(String::from).collect())
        .unwrap_or_default();
    n.skip_cert = truthy(qget("allow_insecure")) || truthy(qget("insecure"));
    Ok(n)
}

fn query_pairs(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (percent_decode(k).to_lowercase(), percent_decode(v))
        })
        .collect()
}

fn truthy(v: Option<&str>) -> bool {
    matches!(
        v.map(|x| x.trim().to_ascii_lowercase()).as_deref(),
        Some("1") | Some("true") | Some("yes")
    )
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// base64 (standard/url-safe, с паддингом или без) → UTF-8 текст.
fn b64_text(s: &str) -> Option<String> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let unpadded = cleaned.trim_end_matches('=');
    if unpadded.is_empty() {
        return None;
    }
    let bytes = STANDARD_NO_PAD
        .decode(unpadded)
        .or_else(|_| URL_SAFE_NO_PAD.decode(unpadded))
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn unique_name(base: &str, used: &mut HashSet<String>) -> String {
    let base = base.trim();
    let base = if base.is_empty() { "node" } else { base };
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let mut n = 2u32;
    loop {
        let cand = format!("{} #{}", base, n);
        if used.insert(cand.clone()) {
            return cand;
        }
        n += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vmess_uri(payload: serde_json::Value) -> String {
        let raw = serde_json::to_string(&payload).expect("json");
        format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    }

    /// B1: null/number/bool в vmess-JSON не превращаются в строку "null"
    /// (иначе `sni: "null"` ломал TLS-опции узла).
    #[test]
    fn vmess_null_fields_do_not_become_literal_null() {
        let uri = vmess_uri(serde_json::json!({
            "v": "2", "ps": "n", "add": "example.com", "port": 443,
            "id": "11111111-2222-3333-4444-555555555555",
            "net": "ws", "tls": "tls", "sni": null, "path": "/ws", "host": null,
            "aid": 0, "scy": null
        }));
        let node = parse_uri(&uri).expect("vmess");
        assert_eq!(node.sni, "example.com", "пустой sni + tls → сервер, не \"null\"");
        assert_eq!(node.ws_host, "");
        assert_eq!(node.cipher, "");
        assert_eq!(node.alter_id, 0);
        assert_eq!(node.port, 443);
    }

    /// B1: неизвестный транспорт (httpupgrade) — честное предупреждение, а не
    /// молчаливый TCP.
    #[test]
    fn unknown_network_is_reported_as_warning() {
        let uri = vmess_uri(serde_json::json!({
            "add": "example.com", "port": 443,
            "id": "11111111-2222-3333-4444-555555555555", "net": "httpupgrade"
        }));
        let (nodes, warnings) = parse_uri_list(&uri);
        assert_eq!(nodes.len(), 1);
        assert!(
            warnings.iter().any(|w| w.contains("httpupgrade")),
            "warnings={:?}",
            warnings
        );
    }

    /// XHTTP поддержан: vless-URI с path/host/mode/extra конвертируется в
    /// mihomo `network: xhttp` + `xhttp-opts` без предупреждений.
    #[test]
    fn xhttp_vless_converts_to_mihomo_opts() {
        let extra = serde_json::json!({
            "noGRPCHeader": true,
            "xPaddingBytes": "100-1000",
            "scMaxEachPostBytes": "1000000",
            "xmux": {
                "maxConcurrency": "8-16",
                "hMaxRequestTimes": "800-900",
                "hKeepAlivePeriod": 0
            },
            "downloadSettings": {
                "address": "cdn.example.net",
                "port": 443,
                "security": "tls",
                "tlsSettings": { "serverName": "cdn.example.net" },
                "xhttpSettings": { "path": "/dl", "host": "cdn.example.net" }
            }
        });
        let enc = extra.to_string()
            .replace('"', "%22")
            .replace(' ', "%20");
        let uri = format!(
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&sni=example.com&type=xhttp&path=%2Fcf&host=cdn.example.net&mode=auto&extra={}#XHTTP%20NL",
            enc
        );
        let (nodes, warnings) = parse_uri_list(&uri);
        assert!(warnings.is_empty(), "warnings={:?}", warnings);
        assert_eq!(nodes.len(), 1);
        let n = &nodes[0];
        assert_eq!(n.network, "xhttp");
        assert_eq!(n.xhttp_path, "/cf");
        assert_eq!(n.xhttp_host, "cdn.example.net");
        assert_eq!(n.xhttp_mode, "auto");

        let yaml = serde_yaml::to_string(&node_to_yaml(n)).expect("yaml");
        let parsed: serde_yaml::Value = serde_yaml::from_str(&yaml).expect("parse yaml");
        assert_eq!(parsed["name"], "XHTTP NL");
        assert_eq!(parsed["network"], "xhttp");
        let xo = &parsed["xhttp-opts"];
        assert_eq!(xo["path"], "/cf");
        assert_eq!(xo["host"], "cdn.example.net");
        assert_eq!(xo["mode"], "auto");
        assert_eq!(xo["no-grpc-header"], true);
        assert_eq!(xo["x-padding-bytes"], "100-1000");
        assert_eq!(xo["sc-max-each-post-bytes"], "1000000");
        assert_eq!(xo["reuse-settings"]["max-concurrency"], "8-16");
        assert_eq!(xo["reuse-settings"]["h-max-request-times"], "800-900");
        assert_eq!(xo["reuse-settings"]["h-keep-alive-period"], 0);
        let ds = &xo["download-settings"];
        assert_eq!(ds["server"], "cdn.example.net");
        assert_eq!(ds["port"], 443);
        assert_eq!(ds["tls"], true);
        assert_eq!(ds["sni"], "cdn.example.net");
        assert_eq!(ds["path"], "/dl");
        assert_eq!(ds["host"], "cdn.example.net");
    }

    /// XHTTP для vmess и битый extra: без молчаливого TCP и с честной ошибкой.
    #[test]
    fn xhttp_vmess_and_bad_extra_are_honest() {
        let uri = vmess_uri(serde_json::json!({
            "add": "example.com", "port": 443,
            "id": "11111111-2222-3333-4444-555555555555",
            "net": "xhttp", "path": "/vm", "host": "example.com", "mode": "stream-up"
        }));
        let (nodes, warnings) = parse_uri_list(&uri);
        assert!(warnings.is_empty(), "warnings={:?}", warnings);
        assert_eq!(nodes[0].network, "xhttp");
        assert_eq!(nodes[0].xhttp_mode, "stream-up");
        let parsed: serde_yaml::Value =
            serde_yaml::from_str(&serde_yaml::to_string(&node_to_yaml(&nodes[0])).unwrap()).unwrap();
        assert_eq!(parsed["xhttp-opts"]["path"], "/vm");

        let bad = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=xhttp&extra=%7Bbad";
        let (nodes, warnings) = parse_uri_list(bad);
        assert!(nodes.is_empty());
        assert!(
            warnings.iter().any(|w| w.contains("extra не JSON")),
            "warnings={:?}",
            warnings
        );
    }
}
