//! Юнит-тесты чистого конвертера подписок (B1/B2 PRP).

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_yaml::Value;

use crate::subscription::*;

fn parse_one(uri: &str) -> Node {
    let (nodes, warnings) = parse_uri_list(uri);
    assert!(warnings.is_empty(), "неожиданные warnings: {:?}", warnings);
    assert_eq!(nodes.len(), 1, "ожидался один узел из {}", uri);
    nodes.into_iter().next().unwrap()
}

fn yaml_from(uri: &str) -> (Value, ProfileBuild) {
    let decoded = decode_body(uri).expect("decode_body");
    let build = build_profile(&decoded).expect("build_profile");
    let root: Value = serde_yaml::from_str(&build.yaml).expect("yaml");
    (root, build)
}

#[test]
fn vless_reality_fields_are_mapped() {
    let n = parse_one(
        "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&sni=www.microsoft.com&pbk=PUBKEY&sid=abcd&fp=chrome&flow=xtls-rprx-vision&type=tcp#NL%20Amsterdam",
    );
    assert_eq!(n.kind, "vless");
    assert_eq!(n.server, "example.com");
    assert_eq!(n.port, 443);
    assert_eq!(n.uuid, "11111111-1111-1111-1111-111111111111");
    assert!(n.tls);
    assert_eq!(n.sni, "www.microsoft.com");
    assert_eq!(n.reality_pbk, "PUBKEY");
    assert_eq!(n.reality_sid, "abcd");
    assert_eq!(n.fp_or_default(), "chrome");
    assert_eq!(n.flow, "xtls-rprx-vision");
    assert_eq!(n.network, "tcp");
    let y = node_to_yaml(&n);
    assert_eq!(y["type"], "vless");
    assert_eq!(y["reality-opts"]["public-key"], "PUBKEY");
    assert_eq!(y["reality-opts"]["short-id"], "abcd");
    assert_eq!(y["servername"], "www.microsoft.com");
}

#[test]
fn vless_reality_firefox_fingerprint_falls_back_to_chrome() {
    let n = parse_one(
        "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&sni=www.microsoft.com&pbk=PUBKEY&sid=abcd&fp=firefox&flow=xtls-rprx-vision&type=tcp#US",
    );
    assert_eq!(n.fingerprint, "chrome");
    let edge = parse_one(
        "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&sni=www.microsoft.com&pbk=PUBKEY&sid=abcd&fp=edge&flow=xtls-rprx-vision&type=tcp#US%202",
    );
    assert_eq!(edge.fingerprint, "edge");
}

#[test]
fn vless_ws_tls_and_flag_country() {
    let n = parse_one(
        "vless://uuid-ws@ws.example.com:8443?security=tls&type=ws&path=%2Fws&host=cdn.example.com&sni=cdn.example.com#%F0%9F%87%A9%F0%9F%87%AA%20Germany",
    );
    assert_eq!(n.network, "ws");
    assert_eq!(n.ws_path, "/ws");
    assert_eq!(n.ws_host, "cdn.example.com");
    assert_eq!(n.name, "🇩🇪 Germany");
    let y = node_to_yaml(&n);
    assert_eq!(y["network"], "ws");
    assert_eq!(y["ws-opts"]["path"], "/ws");
    assert_eq!(y["ws-opts"]["headers"]["Host"], "cdn.example.com");
    let (code, label) = country_of(&n.name);
    assert_eq!(code, "DE");
    assert_eq!(label, "🇩🇪 DE");
}

#[test]
fn vless_grpc_mapping() {
    let n = parse_one(
        "vless://uuid-grpc@g.example.com:443?security=tls&type=grpc&serviceName=svc&sni=g.example.com#GR%20Athens",
    );
    assert_eq!(n.network, "grpc");
    assert_eq!(n.grpc_service, "svc");
    let y = node_to_yaml(&n);
    assert_eq!(y["network"], "grpc");
    assert_eq!(y["grpc-opts"]["grpc-service-name"], "svc");
    assert_eq!(country_of(&n.name).0, "GR");
}

#[test]
fn vmess_base64_json_is_parsed() {
    let json = r#"{"v":"2","ps":"JP Tokyo","add":"jp.example.com","port":"443","id":"uuid-1","aid":"0","scy":"auto","net":"ws","type":"none","host":"h.example.com","path":"/v","tls":"tls"}"#;
    let uri = format!("vmess://{}", STANDARD.encode(json));
    let n = parse_one(&uri);
    assert_eq!(n.kind, "vmess");
    assert_eq!(n.name, "JP Tokyo");
    assert_eq!(n.server, "jp.example.com");
    assert_eq!(n.port, 443);
    assert_eq!(n.uuid, "uuid-1");
    assert!(n.tls);
    assert_eq!(n.sni, "jp.example.com");
    assert_eq!(n.network, "ws");
    assert_eq!(n.ws_path, "/v");
    let y = node_to_yaml(&n);
    assert_eq!(y["alterId"], 0);
    assert_eq!(y["cipher"], "auto");
    assert_eq!(y["servername"], "jp.example.com");
    assert_eq!(country_of(&n.name).0, "JP");
}

#[test]
fn trojan_password_is_percent_decoded() {
    let n = parse_one("trojan://pass%40word@tr.example.com:443?sni=s.example.com#TR%20Istanbul");
    assert_eq!(n.kind, "trojan");
    assert_eq!(n.password, "pass@word");
    assert_eq!(n.sni, "s.example.com");
    assert!(n.tls);
    assert_eq!(country_of(&n.name).0, "TR");
    let y = node_to_yaml(&n);
    assert_eq!(y["password"], "pass@word");
    assert_eq!(y["sni"], "s.example.com");
}

#[test]
fn ss_sip002_and_legacy_are_parsed() {
    let s = parse_one(&format!(
        "ss://{}@ss.example.com:8388#US%20Node",
        STANDARD.encode("aes-256-gcm:secret")
    ));
    assert_eq!(s.kind, "ss");
    assert_eq!(s.cipher, "aes-256-gcm");
    assert_eq!(s.password, "secret");
    assert_eq!(s.port, 8388);
    assert_eq!(country_of(&s.name).0, "US");

    let legacy = parse_one(&format!(
        "ss://{}#Legacy%20NL",
        STANDARD.encode("chacha20-ietf-poly1305:pass@legacy.example.com:443")
    ));
    assert_eq!(legacy.server, "legacy.example.com");
    assert_eq!(legacy.port, 443);
    assert_eq!(legacy.cipher, "chacha20-ietf-poly1305");
    assert_eq!(legacy.password, "pass");
    assert_eq!(country_of(&legacy.name).0, "NL");
}

#[test]
fn hysteria2_fields_and_obfs() {
    let n = parse_one(
        "hysteria2://secret@hy.example.com:443?sni=hy.example.com&insecure=1&obfs=salamander&obfs-password=op#FI%20Helsinki",
    );
    assert_eq!(n.kind, "hysteria2");
    assert_eq!(n.password, "secret");
    assert!(n.skip_cert);
    assert_eq!(n.obfs, "salamander");
    assert_eq!(n.obfs_password, "op");
    assert_eq!(country_of(&n.name).0, "FI");
    let y = node_to_yaml(&n);
    assert_eq!(y["type"], "hysteria2");
    assert_eq!(y["obfs"], "salamander");
    assert_eq!(y["obfs-password"], "op");
    assert_eq!(y["skip-cert-verify"], true);
}

#[test]
fn tuic_fields() {
    let n = parse_one(
        "tuic://uuid-2:pass@tu.example.com:443?sni=tu.example.com&alpn=h3&allow_insecure=1#SG",
    );
    assert_eq!(n.kind, "tuic");
    assert_eq!(n.uuid, "uuid-2");
    assert_eq!(n.password, "pass");
    assert_eq!(n.alpn, vec!["h3".to_string()]);
    assert!(n.skip_cert);
    let y = node_to_yaml(&n);
    assert_eq!(y["type"], "tuic");
    assert_eq!(y["alpn"][0], "h3");
    assert_eq!(country_of(&n.name).0, "SG");
}

#[test]
fn broken_lines_are_reported_not_swallowed() {
    let text = "\
vless://uuid@ok.example.com:443?security=tls&sni=ok.example.com#NL One
vless://uuid@nohost.example.com
ftp://user:pass@host:21
ss://!!!@h:1
vmess://not-base64
trojan://@h.example.com:443
# комментарий
";
    let (nodes, warnings) = parse_uri_list(text);
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].name, "NL One");
    assert_eq!(warnings.len(), 5, "warnings: {:?}", warnings);
    assert!(warnings.iter().any(|w| w.contains("строка 2")));
    assert!(warnings.iter().any(|w| w.contains("не поддерживается")));
}

#[test]
fn duplicate_names_get_unique_suffixes() {
    let text = "\
vless://u1@a.example.com:443?security=tls&sni=a.example.com#NL%20Node
vless://u2@b.example.com:443?security=tls&sni=b.example.com#NL%20Node
vless://u3@c.example.com:443?security=tls&sni=c.example.com#NL%20Node
";
    let (nodes, warnings) = parse_uri_list(text);
    assert!(warnings.is_empty());
    let names: Vec<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, vec!["NL Node", "NL Node #2", "NL Node #3"]);
}

#[test]
fn decode_body_handles_plain_base64_and_yaml() {
    let list = "vless://u@a.example.com:443?security=tls#NL One";
    assert_eq!(
        decode_body(list).unwrap(),
        DecodedBody::UriList(list.to_string())
    );
    let b64 = STANDARD.encode(list);
    assert_eq!(
        decode_body(&b64).unwrap(),
        DecodedBody::UriList(list.to_string())
    );
    // URL-safe без паддинга.
    let url_safe = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(list);
    assert_eq!(
        decode_body(&url_safe).unwrap(),
        DecodedBody::UriList(list.to_string())
    );
    let yaml = "proxies:\n  - name: x\n    type: ss\nrules:\n  - MATCH,DIRECT\n";
    assert_eq!(
        decode_body(yaml).unwrap(),
        DecodedBody::MihomoYaml(yaml.trim().to_string())
    );
    assert!(decode_body("").is_err());
    assert!(decode_body("   ").is_err());
    assert!(decode_body("просто текст без ссылок").is_err());
    assert!(decode_body(&STANDARD.encode("просто текст")).is_err());
}

#[test]
fn empty_or_unsupported_subscription_is_an_honest_error() {
    let decoded = decode_body("ftp://a:b@h:1\nfoo://bar").unwrap();
    let err = build_profile(&decoded).unwrap_err();
    assert!(err.contains("нет поддерживаемых узлов"), "err = {}", err);
    assert!(err.contains("ftp"), "в ошибке должен быть перечень пропущенных: {}", err);

    let bad_yaml = decode_body("proxies: [1, 2\n").unwrap();
    assert!(build_profile(&bad_yaml).is_err());

    // rules-only без proxies — не профиль: честный отказ ещё на декодировании.
    assert!(decode_body("rules:\n  - MATCH,DIRECT\n").is_err());
    let decoded_yaml = DecodedBody::MihomoYaml("rules:\n  - MATCH,DIRECT\n".into());
    let err2 = build_profile(&decoded_yaml).unwrap_err();
    assert!(err2.contains("без секции proxies"), "err = {}", err2);
}

#[test]
fn generated_profile_matches_paid_countries_contract() {
    let text = "\
vless://u1@a.example.com:443?security=tls&sni=a.example.com#%F0%9F%87%B3%F0%9F%87%B1%20NL%201
vless://u2@b.example.com:443?security=tls&sni=b.example.com#NL%202
vless://u3@c.example.com:443?security=tls&sni=c.example.com#DE%20Berlin
vless://u4@d.example.com:443?security=tls&sni=d.example.com#Mystery%20Node
";
    let (root, build) = yaml_from(text);
    assert_eq!(build.nodes, 4);

    // rules: ровно MATCH,ВЫХОД.
    let rules = root["rules"].as_sequence().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].as_str(), Some("MATCH,ВЫХОД"));
    assert_eq!(
        crate::paid_countries::match_group(&build.yaml).unwrap(),
        Some("ВЫХОД".to_string())
    );

    let proxies = root["proxies"].as_sequence().unwrap();
    assert_eq!(proxies.len(), 4);
    let proxy_names: Vec<&str> = proxies.iter().map(|p| p["name"].as_str().unwrap()).collect();
    assert_eq!(proxy_names, vec!["🇳🇱 NL 1", "NL 2", "DE Berlin", "Mystery Node"]);

    let groups = root["proxy-groups"].as_sequence().unwrap();
    let group_by_name = |name: &str| -> &Value {
        groups
            .iter()
            .find(|g| g["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("нет группы {}", name))
    };
    let nl = group_by_name("🇳🇱 NL");
    // 13-ответ §6: страна — fallback (автопереключение внутри страны), не select.
    assert_eq!(nl["type"], "fallback");
    assert_eq!(nl["url"], "https://www.gstatic.com/generate_204");
    assert_eq!(nl["interval"].as_u64(), Some(180));
    assert_eq!(nl["proxies"][0].as_str(), Some("🇳🇱 NL 1"));
    assert_eq!(nl["proxies"][1].as_str(), Some("NL 2"));

    let de = group_by_name("🇩🇪 DE");
    assert_eq!(de["type"], "fallback");
    assert_eq!(de["proxies"][0].as_str(), Some("DE Berlin"));

    let other = group_by_name("Прочее");
    assert_eq!(other["type"], "fallback");
    assert_eq!(other["proxies"][0].as_str(), Some("Mystery Node"));

    let auto = group_by_name("⚡ Авто");
    assert_eq!(auto["type"], "url-test");
    let auto_members: Vec<&str> = auto["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(auto_members, proxy_names);

    let top = group_by_name("ВЫХОД");
    assert_eq!(top["type"], "select");
    let top_members: Vec<&str> = top["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(top_members, vec!["🇩🇪 DE", "🇳🇱 NL", "Прочее", "⚡ Авто"]);

    // Каждая ссылка группы ведёт к существующему узлу или группе.
    let known: std::collections::HashSet<String> = proxy_names
        .iter()
        .map(|s| s.to_string())
        .chain(groups.iter().filter_map(|g| g["name"].as_str().map(String::from)))
        .collect();
    for g in groups {
        for member in g["proxies"].as_sequence().unwrap() {
            let m = member.as_str().unwrap();
            assert!(
                known.contains(m),
                "группа {} ссылается на неизвестного {}",
                g["name"].as_str().unwrap_or("?"),
                m
            );
        }
    }

    // Группа стран не попадает в саму себя и «ВЫХОД» не внутри стран.
    for g in groups {
        let name = g["name"].as_str().unwrap();
        for member in g["proxies"].as_sequence().unwrap() {
            assert_ne!(member.as_str().unwrap(), name, "группа {} ссылается сама на себя", name);
        }
    }
}

#[test]
fn mihomo_yaml_passthrough_keeps_text() {
    let yaml = "mixed-port: 7890\nproxies:\n  - name: a\n    type: ss\n    server: x\n    port: 1\n    cipher: aes-128-gcm\n    password: p\n";
    let (root, build) = yaml_from(yaml);
    assert_eq!(build.nodes, 1);
    assert!(build.warnings.is_empty());
    assert_eq!(root["proxies"].as_sequence().unwrap().len(), 1);
}

#[test]
fn only_one_country_still_has_auto_and_top() {
    let (root, _) = yaml_from("vless://u@a.example.com:443?security=tls#NL%20One");
    let groups = root["proxy-groups"].as_sequence().unwrap();
    let names: Vec<&str> = groups.iter().map(|g| g["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["🇳🇱 NL", "⚡ Авто", "ВЫХОД"]);
    assert_eq!(groups[2]["proxies"][0].as_str(), Some("🇳🇱 NL"));
    assert_eq!(groups[2]["proxies"][1].as_str(), Some("⚡ Авто"));
}

#[test]
fn generated_profile_passes_mihomo_check() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let bundled = manifest.join("bin").join("mihomo.exe");
    let exe = if bundled.exists() {
        bundled
    } else {
        manifest
            .parent()
            .expect("project root")
            .join("bin")
            .join("mihomo.exe")
    };
    if !exe.exists() {
        eprintln!(
            "SKIP: {} отсутствует — проверка mihomo -t пропущена",
            exe.display()
        );
        return;
    }
    let text = "\
vless://11111111-1111-1111-1111-111111111111@a.example.com:443?security=reality&sni=www.microsoft.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&fp=chrome&flow=xtls-rprx-vision#NL%201
vless://22222222-2222-2222-2222-222222222222@b.example.com:443?security=tls&type=ws&path=%2Fws&host=b.example.com&sni=b.example.com#DE%201
trojan://pass@c.example.com:443?sni=c.example.com#FI%201
vless://44444444-4444-4444-4444-444444444444@g.example.com:443?security=tls&type=xhttp&path=%2Fcf&host=cdn.example.net&mode=auto&extra=%7B%22noGRPCHeader%22%3Atrue%2C%22xPaddingBytes%22%3A%22100-1000%22%2C%22scMaxEachPostBytes%22%3A%221000000%22%2C%22xmux%22%3A%7B%22maxConcurrency%22%3A%228-16%22%2C%22maxConnections%22%3A%220%22%2C%22cMaxReuseTimes%22%3A%220%22%2C%22hMaxRequestTimes%22%3A%22800-900%22%2C%22hMaxReusableSecs%22%3A%221800-3000%22%2C%22hKeepAlivePeriod%22%3A0%7D%2C%22downloadSettings%22%3A%7B%22address%22%3A%22cdn.example.net%22%2C%22port%22%3A443%2C%22security%22%3A%22tls%22%2C%22tlsSettings%22%3A%7B%22serverName%22%3A%22cdn.example.net%22%7D%2C%22xhttpSettings%22%3A%7B%22path%22%3A%22%2Fdl%22%2C%22host%22%3A%22cdn.example.net%22%7D%7D%7D#KZ%201
ss://YWVzLTI1Ni1nY206c2VjcmV0@d.example.com:8388#US%201
hysteria2://pass@e.example.com:443?sni=e.example.com&obfs=salamander&obfs-password=op#SG%201
tuic://33333333-3333-3333-3333-333333333333:pass@f.example.com:443?sni=f.example.com&alpn=h3#JP%201
";
    let (_, build) = yaml_from(text);
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("project root")
        .join("temp");
    std::fs::create_dir_all(&root).expect("temp dir");
    let file = root.join(format!("subscription_mihomo_check_{}.yaml", std::process::id()));
    std::fs::write(&file, &build.yaml).expect("write temp profile");
    let out = std::process::Command::new(&exe)
        .args(["-t", "-f"])
        .arg(&file)
        .output()
        .expect("запуск mihomo -t");
    let _ = std::fs::remove_file(&file);
    assert!(
        out.status.success(),
        "mihomo -t отклонил профиль:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn subscription_url_is_masked_and_only_http_https_allowed() {
    let masked = crate::proxy_core::mask_subscription_url(
        "https://panel.example.com:8443/sub/secret-token?token=abc#frag",
    );
    assert_eq!(masked, "https://panel.example.com:8443/…");
    assert!(!masked.contains("secret-token"));
    assert!(!masked.contains("abc"));
    assert_eq!(
        crate::proxy_core::mask_subscription_url("not a url"),
        "<некорректный URL>"
    );
    assert!(crate::proxy_core::validate_subscription_url("https://panel.example.com/sub").is_ok());
    assert!(crate::proxy_core::validate_subscription_url("http://panel.example.com/sub").is_ok());
    assert!(crate::proxy_core::validate_subscription_url("file:///etc/passwd").is_err());
    assert!(crate::proxy_core::validate_subscription_url("ftp://host/sub").is_err());
    assert!(crate::proxy_core::validate_subscription_url("https://").is_err());
    assert!(crate::proxy_core::validate_subscription_url("").is_err());
}

#[test]
fn country_detection_words_codes_and_fallback() {
    assert_eq!(country_of("Netherlands-1").0, "NL");
    assert_eq!(country_of("Нидерланды 2").0, "NL");
    assert_eq!(country_of("node-fr-01").0, "FR");
    assert_eq!(country_of("random-node").0, "OTHER");
    assert_eq!(country_of("random-node").1, "Прочее");
    assert_eq!(country_of("🇺🇸 USA").0, "US");
}

impl Node {
    fn fp_or_default(&self) -> String {
        if self.fingerprint.is_empty() {
            "none".to_string()
        } else {
            self.fingerprint.clone()
        }
    }
}
