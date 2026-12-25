//! Генераторы конфигов каналов AWG и Proton-over-AWG (шаблоны defaults/, SSOT).
//! Эталоны — проверенные живьём 20.11.26 конфиги (temp/proton_test/): awg_hel.yaml
//! (порт 7908, ютуб 15-18 МБ/с на HEL-эндпоинтах) и proton_over_awg.yaml (7909,
//! loc=NL). Квирки (НЕ УБИРАТЬ — каждая обойдена кровью):
//!  - i1 — ШАБЛОН-НОТАЦИЯ warpscout `<b 0x..><r N>`: mihomo v1.19.34 (amnezia
//!    device_v1) парсит i1 только как junk-генератор через ParseTagJunkGenerator;
//!    голый hex mihomo отвергает («IPC error -22: invalid i1: empty input»);
//!  - НЕ добавлять remote-dns-resolve/dns ВНУТРЬ wireguard-outbound: userspace
//!    L3-стек AWG домены сам не резолвит (проверено 20.11: dns resolve failed);
//!    warpscout-шаблон это поле несёт — генератор его НЕ копирует;
//!  - DoH только top-level: голый udp 8.8.8.8:53 от Дом.ру травит ютуб-домены;
//!  - allowed-ips '0.0.0.0/0' + persistent-keepalive 25 — как в эталоне.

use std::path::PathBuf;

use crate::awg::AwgAccount;
use crate::proxy_core;
use crate::reserve::WgCreds;

/// i1 junk-генератор QUIC (warpscout find-junk; проверен 20.11.26 — ютуб жив).
const I1_QUIC: &str = "<b 0xc00000000101220000405b487778fe500caf8501eb7e9fae869cc97d2febfd><r 23><b 0x19fa2f32358494c5a515120377dca785caf32f83f63776d910e64e95210ee313><r 16>";

// Junk-константы amnezia — как в проверенном awg_hel.yaml (эталон, не менять).
const AWG_JC: u32 = 6;
const AWG_JMIN: u32 = 10;
const AWG_JMAX: u32 = 50;
const AWG_S1: u32 = 0;
const AWG_S2: u32 = 0;
const AWG_H1: u32 = 1;
const AWG_H2: u32 = 2;
const AWG_H3: u32 = 3;
const AWG_H4: u32 = 4;

/// Лимит эндпоинтов в конфиге. Замер 28.11.26 по всем 19 bundled-эндпоинтам:
/// живой РОВНО ОДИН — `162.159.192.62:4500` (colo=HEL, googlevideo 204);
/// остальные 18 на этот момент дают DME/мёртвый. При потолке 6 живой HEL-эндпоинт
/// (6-й в bundled-списке) едва попадал — подняли до 19, чтобы шортлист входил
/// целиком и fallback сам находил живой. Проба на каждом — googlevideo/204.
const MAX_AWG_ENDPOINTS: usize = 19;

/// Парсинг списка эндпоинтов: строки `ip:port`, пустые и #-комментарии пропускаются,
/// мусорные строки отбрасываются (порт не число / пустой ip).
pub(crate) fn parse_endpoints(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| match l.rsplit_once(':') {
            Some((ip, port)) => !ip.is_empty() && port.parse::<u16>().is_ok(),
            None => false,
        })
        .map(|l| l.to_string())
        .collect()
}

/// Параметры AmneziaWG v3 / v3.1 (поля `amnezia-wg-option` mihomo v1.19.34,
/// типы сверены через `mihomo -t`). Пустой/None — legacy v1/v1.5, как раньше.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct AwgV3Options {
    pub s3: u32,
    pub s4: u32,
    pub header_protection_key: String,
    pub content_padding_addition: String,
    pub random_trailers: bool,
    pub disable_cookies: bool,
}

fn yaml_double_quoted(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{}\"", escaped)
}

fn awg_amnezia_option_block(v3: Option<&AwgV3Options>) -> String {
    let mut b = format!(
        "    amnezia-wg-option:\n      jc: {jc}\n      jmin: {jmin}\n      jmax: {jmax}\n      s1: {s1}\n      s2: {s2}\n      h1: {h1}\n      h2: {h2}\n      h3: {h3}\n      h4: {h4}\n      i1: {i1}\n",
        jc = AWG_JC,
        jmin = AWG_JMIN,
        jmax = AWG_JMAX,
        s1 = AWG_S1,
        s2 = AWG_S2,
        h1 = AWG_H1,
        h2 = AWG_H2,
        h3 = AWG_H3,
        h4 = AWG_H4,
        i1 = I1_QUIC,
    );
    if let Some(v3) = v3 {
        b.push_str("      version: 3\n");
        b.push_str(&format!("      s3: {}\n", v3.s3));
        b.push_str(&format!("      s4: {}\n", v3.s4));
        if !v3.header_protection_key.is_empty() {
            b.push_str(&format!(
                "      header-protection-key: {}\n",
                yaml_double_quoted(&v3.header_protection_key)
            ));
        }
        if !v3.content_padding_addition.is_empty() {
            b.push_str(&format!(
                "      content-padding-addition: {}\n",
                yaml_double_quoted(&v3.content_padding_addition)
            ));
        }
        if v3.random_trailers {
            b.push_str("      random-trailers: true\n");
        }
        if v3.disable_cookies {
            b.push_str("      disable-cookies: true\n");
        }
    }
    b
}

fn awg_outbound_with_v3(
    idx: usize,
    ep: &str,
    account: &AwgAccount,
    v3: Option<&AwgV3Options>,
) -> Option<String> {
    let (server, port) = ep.rsplit_once(':')?;
    Some(format!(
        "  - name: \"AWG {idx}\"\n    type: wireguard\n    private-key: {pk}\n    ip: {ip}\n    peers:\n      - server: {server}\n        port: {port}\n        public-key: {peer}\n        allowed-ips: ['0.0.0.0/0']\n        persistent-keepalive: 25\n{opt}    udp: true\n",
        idx = idx,
        pk = account.private_key,
        ip = account.ipv4,
        server = server,
        port = port,
        peer = account.peer_public_key,
        opt = awg_amnezia_option_block(v3),
    ))
}

/// Один AWG-outbound (формат — точная копия проверенного awg_hel.yaml).
fn awg_outbound(idx: usize, ep: &str, account: &AwgAccount) -> Option<String> {
    awg_outbound_with_v3(idx, ep, account, None)
}

/// Публичный рендер AWG-outbound с опциональным AmneziaWG v3-блоком —
/// заготовка для `proxy-channels-core` (случайные порты/параметры снаружи).
pub fn render_awg_outbound(
    idx: usize,
    ep: &str,
    account: &AwgAccount,
    v3: Option<&AwgV3Options>,
) -> Option<String> {
    awg_outbound_with_v3(idx, ep, account, v3)
}

/// PROTON-outbound (формат — точная копия проверенного proton_over_awg.yaml):
/// UDP-в-UDP через dialer-proxy на группу AWG — без TCP-in-TCP meltdown.
fn proton_outbound(c: &WgCreds) -> String {
    let mut s = format!(
        "  - name: PROTON\n    type: wireguard\n    server: {server}\n    port: {port}\n    private-key: \"{pk}\"\n    public-key: \"{pub_}\"\n    ip: {addr}\n    mtu: 1280\n    udp: true\n    dialer-proxy: \"AWG WARP\"\n",
        server = c.server,
        port = c.port,
        pk = c.private_key,
        pub_ = c.public_key,
        addr = c.address,
    );
    if let Some(psk) = &c.psk {
        s.push_str(&format!("    preshared-key: \"{}\"\n", psk));
    }
    s
}

/// Блок proxies: N AWG-outbound'ов (общие ключи учётки, разные server/port) +
/// опциональный PROTON. MAX_AWG_ENDPOINTS — жёсткий потолок.
pub(crate) fn build_proxies_block(
    endpoints: &[String],
    account: &AwgAccount,
    proton: Option<&WgCreds>,
) -> Result<String, String> {
    if endpoints.is_empty() {
        return Err(String::from("Список AWG-эндпоинтов пуст"));
    }
    let mut block = String::new();
    for (i, ep) in endpoints.iter().take(MAX_AWG_ENDPOINTS).enumerate() {
        match awg_outbound(i + 1, ep, account) {
            Some(b) => block.push_str(&b),
            None => {
                return Err(format!("Кривая строка эндпоинта (ожидался ip:port): {}", ep));
            }
        }
    }
    if let Some(c) = proton {
        block.push_str(&proton_outbound(c));
    }
    Ok(block)
}

/// Строка members для fallback-группы: `["AWG 1", "AWG 2", ...]`.
pub(crate) fn group_members(n: usize) -> String {
    let items: Vec<String> = (1..=n).map(|i| format!("\"AWG {}\"", i)).collect();
    format!("[{}]", items.join(", "))
}

/// Сборка полного конфига: транспортные блоки шаблона, затем trace и входящий
/// трафик в собственный канал. Это не доменная выборка: программы/браузеры
/// выбирают канал до поступления пакетов в mihomo.
fn assemble(
    tpl: &str,
    proxies_block: &str,
    members: &str,
    target: &str,
) -> Result<String, String> {
    let out = tpl
        .replace("__PROXIES_BLOCK__", proxies_block)
        .replace("__GROUP_MEMBERS__", members)
        .replace("__CHANNEL_TARGET__", target);
    let mut lines: Vec<String> = out.lines().map(|l| l.to_string()).collect();
    let Some(ri) = lines.iter().position(|l| l.trim() == "rules:") else {
        return Err(format!("Шаблон AWG: не найдена секция rules (target {})", target));
    };
    let trace = format!("DOMAIN,www.cloudflare.com,{}", target);
    let first = lines
        .get(ri + 1)
        .map(|line| line.trim())
        .ok_or_else(|| format!("Шаблон AWG: пустая секция rules (target {})", target))?;
    if first != format!("- {}", trace) {
        return Err(format!("Шаблон AWG: первое правило — не trace канала (target {})", target));
    }
    lines.truncate(ri);
    lines.push(String::from("rules:"));
    lines.push(format!("  - {}", trace));
    lines.push(format!("  - MATCH,{}", target));
    Ok(lines.join("\n") + "\n")
}

/// Конфиг AWG-канала → proxy_dir/awg_profile.yaml.
pub fn generate_awg_config() -> Result<PathBuf, String> {
    let account = crate::awg::load_account()
        .ok_or_else(|| String::from("Нет AWG-учётки — нажми «Зарегистрировать» в карточке канала"))?;
    let endpoints = crate::awg::current_endpoints()?;
    let block = build_proxies_block(&endpoints, &account, None)?;
    let tpl = include_str!("../defaults/awg_template.yaml");
    let n = endpoints.len().min(MAX_AWG_ENDPOINTS);
    let text = assemble(tpl, &block, &group_members(n), "AWG WARP")?;
    write_profile(proxy_core::proxy_dir().join("awg_profile.yaml"), &text)
}

/// Конфиг Proton-over-AWG → proxy_dir/pawg_profile.yaml. Требует и AWG-учётку
/// (такси-слой), и WG-креды Proton (туннель).
pub fn generate_pawg_config() -> Result<PathBuf, String> {
    let creds_id = crate::reserve::creds_ids()
        .into_iter()
        .find(|id| crate::reserve::has_wg_creds_id(id))
        .ok_or_else(|| String::from("Нет WG-кредов Proton — сначала настрой Запасной канал"))?;
    generate_pawg_config_for(&creds_id, &proxy_core::proxy_dir().join("pawg_profile.yaml"))
}

/// Конфиг PAWG-ячейки: AWG-учётка общая (такси-слой) + конкретные WG-креды
/// Proton по id записи реестра. Файл кладётся в `proxy/instances/<id>/pawg.yaml`
/// — ячейки не перетирают конфиги друг друга.
pub fn generate_pawg_config_for(creds_id: &str, out_path: &std::path::Path) -> Result<PathBuf, String> {
    let account = crate::awg::load_account()
        .ok_or_else(|| String::from("Нет AWG-учётки — Proton-over-AWG строится поверх AWG-канала"))?;
    let creds = crate::reserve::load_creds_by_id(creds_id)
        .ok_or_else(|| format!("WG-креды «{}» не найдены — выбери другую запись или импортируй .conf", creds_id))?;
    let endpoints = crate::awg::current_endpoints()?;
    let block = build_proxies_block(&endpoints, &account, Some(&creds))?;
    let tpl = include_str!("../defaults/awg_template.yaml");
    let n = endpoints.len().min(MAX_AWG_ENDPOINTS);
    let text = assemble(tpl, &block, &group_members(n), "PROTON")?;
    write_profile(out_path.to_path_buf(), &text)
}

fn write_profile(path: PathBuf, text: &str) -> Result<PathBuf, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("не создать {}: {}", parent.display(), e))?;
    }
    // Атомарная замена (P2, 02-ответ спеца): оборванная запись оставляла
    // полу-конфиг, и следующий старт mihomo падал на битом YAML.
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)
        .map_err(|e| format!("не записать {}: {}", tmp.display(), e))?;
    crate::atomic_file::replace(&tmp, &path)?;
    Ok(path)
}

/// Текстовый гейт AWG-конфига перед стартом mihomo (образец validate_reserve_config):
/// порт SSOT, amnezia-блок и шаблон-нотация i1 на месте, плейсхолдеров нет,
/// remote-dns-resolve внутрь outbound не просочился.
pub fn validate_awg_config() -> Result<PathBuf, String> {
    let path = proxy_core::proxy_dir().join("awg_profile.yaml");
    let text = std::fs::read_to_string(&path)
        .map_err(|_| format!("Нет awg-профиля {} — сгенерируй конфиг канала", path.display()))?;
    check_awg_text(
        &path.display().to_string(),
        &text,
        false,
        proxy_core::PROXY_PORT,
    )?;
    Ok(path)
}

/// Текстовый гейт pawg-конфига: то же + dialer-proxy и PROTON-outbound.
pub fn validate_pawg_config() -> Result<PathBuf, String> {
    validate_pawg_config_at(&proxy_core::proxy_dir().join("pawg_profile.yaml"))
}

/// Текстовый гейт pawg-конфига по конкретному пути (конфиг ячейки).
pub fn validate_pawg_config_at(path: &std::path::Path) -> Result<PathBuf, String> {
    let path = path.to_path_buf();
    let text = std::fs::read_to_string(&path)
        .map_err(|_| format!("Нет pawg-профиля {} — сгенерируй конфиг канала", path.display()))?;
    check_awg_text(
        &path.display().to_string(),
        &text,
        true,
        proxy_core::PROXY_PORT,
    )?;
    Ok(path)
}

fn check_awg_text(
    display: &str,
    text: &str,
    with_proton: bool,
    expected_port: u16,
) -> Result<(), String> {
    // Все проверки — только по реальному YAML: полные строки-комментарии
    // отрезаются перед contains. Шаблон сам несёт доку-комментарий «НЕ
    // добавлять remote-dns-resolve…» и «плейсхолдеры __...__» — contains по
    // сырому тексту ловил собственную доку шаблона и гарантированно валил
    // каждый свежий профиль (инцидент 22.11.26: awg/pawg невозможно включить).
    let code = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    if !code.contains(&format!("mixed-port: {}", expected_port)) {
        return Err(format!(
            "{}: ожидался mixed-port: {} — файл не тот?",
            display, expected_port
        ));
    }
    for marker in ["type: wireguard", "amnezia-wg-option:", "i1: <b 0x"] {
        if !code.contains(marker) {
            return Err(format!("{}: нет маркера «{}» — конфиг не AWG-профиля", display, marker));
        }
    }
    if code.contains("remote-dns-resolve") {
        return Err(format!(
            "{}: remote-dns-resolve внутри AWG-outbound ломает канал (dns resolve failed) — перегенерируй конфиг",
            display
        ));
    }
    if code.contains("__") {
        return Err(format!(
            "{}: остались плейсхолдеры — учётка/эндпоинты подставились не полностью",
            display
        ));
    }
    if with_proton {
        for marker in ["dialer-proxy: \"AWG WARP\"", "name: PROTON", "mtu: 1280"] {
            if !code.contains(marker) {
                return Err(format!("{}: нет маркера «{}» — PROTON-outbound не на месте", display, marker));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Фейковая учётка для тестов генераторов: ключи-заглушки (валидная длина
    // b64, содержимое — мусор). Секретов в тестах быть не должно.
    fn dummy_account() -> AwgAccount {
        AwgAccount {
            id: String::from("test-id"),
            token: String::from("fake-token"),
            private_key: String::from("qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq="),
            peer_public_key: String::from("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="),
            ipv4: String::from("172.16.0.2"),
            ipv6: String::new(),
            source: String::from("test"),
        }
    }

    fn dummy_creds() -> WgCreds {
        WgCreds {
            private_key: String::from("rrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrrr="),
            public_key: String::from("sssssssssssssssssssssssssssssssssssssssssss="),
            server: String::from("185.107.56.22"),
            port: 51820,
            address: String::from("10.2.0.2/32"),
            keepalive: 25,
            psk: None,
        }
    }

    #[test]
    fn test_parse_endpoints_filters_junk() {
        let text = "# комментарий\n8.39.125.77:4500\n\nмусор\n8.39.125.77:abc\n:2408\n  8.47.69.204:500  \n";
        let v = parse_endpoints(text);
        assert_eq!(v, vec![
            String::from("8.39.125.77:4500"),
            String::from("8.47.69.204:500"),
        ]);
    }

    #[test]
    fn test_proxies_block_two_outbounds() {
        let eps = vec![
            String::from("8.39.125.77:4500"),
            String::from("162.159.192.62:1701"),
        ];
        let block = build_proxies_block(&eps, &dummy_account(), None).unwrap();
        assert!(block.contains("name: \"AWG 1\""));
        assert!(block.contains("name: \"AWG 2\""));
        assert!(!block.contains("AWG 3"));
        // шаблон-нотация i1 жива, udp на месте
        assert!(block.contains("i1: <b 0x"));
        assert!(block.contains("udp: true"));
        // отступы yaml: ровно 4 пробела у полей (инцидент \x20-продолжений), не 5
        assert!(block.contains("\n    type: wireguard"));
        assert!(!block.contains("\n     type"));
        // квирка: remote-dns-resolve внутрь AWG не едет
        assert!(!block.contains("remote-dns-resolve"));
        // ключи учётки подставились
        assert!(block.contains("private-key: qqqqqq"));
        assert!(block.contains("server: 8.39.125.77"));
        assert!(block.contains("port: 4500"));
        // разные эндпоинты — разные порты в пирах
        assert!(block.contains("port: 1701"));
    }

    #[test]
    fn test_proxies_block_proton() {
        let eps = vec![String::from("8.39.125.77:4500")];
        let block = build_proxies_block(&eps, &dummy_account(), Some(&dummy_creds())).unwrap();
        assert!(block.contains("name: PROTON"));
        assert!(block.contains("dialer-proxy: \"AWG WARP\""));
        assert!(block.contains("mtu: 1280"));
        assert!(block.contains("ip: 10.2.0.2/32"));
        assert!(block.contains("server: 185.107.56.22"));
        assert!(block.contains("port: 51820"));
        // psk отсутствует — preshared-key не пишется
        assert!(!block.contains("preshared-key"));
    }

    #[test]
    fn test_proxies_block_empty_endpoints_is_error() {
        let res = build_proxies_block(&[], &dummy_account(), None);
        assert!(res.is_err());
    }

    #[test]
    fn test_group_members_flow() {
        assert_eq!(group_members(2), String::from("[\"AWG 1\", \"AWG 2\"]"));
        assert_eq!(group_members(1), String::from("[\"AWG 1\"]"));
    }

    #[test]
    fn test_proxies_block_caps_at_max() {
        // Эндпоинтов больше потолка → в блоке ровно MAX, лишние не попадают.
        let eps: Vec<String> = (1..=30).map(|i| format!("10.0.0.{}:4500", i)).collect();
        let block = build_proxies_block(&eps, &dummy_account(), None).unwrap();
        assert!(block.contains(&format!("name: \"AWG {}\"", MAX_AWG_ENDPOINTS)));
        assert!(!block.contains(&format!("name: \"AWG {}\"", MAX_AWG_ENDPOINTS + 1)));
    }

    // Регрессия 28.11.26: bundled-шортлист (19 эндпоинтов) обязан входить ЦЕЛИКОМ —
    // при старом потолке 6 живой HEL-эндпоинт (162.159.192.62:4500, №6 в списке)
    // едва попадал, а при добавлении новых выше него — выпадал вовсе.
    #[test]
    fn test_bundled_endpoints_fit_entirely() {
        let text = include_str!("../defaults/awg_endpoints.txt");
        let eps = parse_endpoints(text);
        assert!(eps.len() <= MAX_AWG_ENDPOINTS,
            "bundled-шортлист {} эндпоинтов не влезает в потолок {} — подними MAX_AWG_ENDPOINTS",
            eps.len(), MAX_AWG_ENDPOINTS);
        let block = build_proxies_block(&eps, &dummy_account(), None).unwrap();
        assert!(block.contains(&format!("name: \"AWG {}\"", eps.len())));
    }

    #[test]
    fn test_assemble_routes_awg_and_pawg_to_their_own_target() {
        let eps = vec![String::from("8.39.125.77:4500")];
        let tpl = include_str!("../defaults/awg_template.yaml");
        let awg_block = build_proxies_block(&eps, &dummy_account(), None).unwrap();
        let awg = assemble(tpl, &awg_block, &group_members(1), "AWG WARP").unwrap();
        let pawg = assemble_pawg_like("");
        for (text, target) in [(&awg, "AWG WARP"), (&pawg, "PROTON")] {
            assert!(text.contains(&format!("  - DOMAIN,www.cloudflare.com,{}", target)));
            assert!(text.contains(&format!("  - MATCH,{}", target)));
            assert!(!text.contains("  - MATCH,DIRECT"));
            assert!(!text.contains("__CHANNEL_TARGET__"));
        }
        assert!(!awg.contains("  - MATCH,PROTON"));
        assert!(!pawg.contains("  - MATCH,AWG WARP"));
    }

    #[test]
    fn test_assemble_rejects_missing_or_wrong_trace_rule() {
        let err = assemble("mixed-port: 7897\n", "x", "[]", "AWG WARP").unwrap_err();
        assert!(err.contains("rules"));
        let err = assemble("rules:\n  - MATCH,DIRECT\n", "x", "[]", "PROTON").unwrap_err();
        assert!(err.contains("trace"));
    }

    // Собранный из РЕАЛЬНОГО шаблона профиль (с докой-комментарием «НЕ
    // добавлять remote-dns-resolve…» и «плейсхолдеры __...__» в шапке)
    // обязан проходить валидацию. Инцидент 22.11.26: contains по сырому
    // тексту ловил эти комментарии и awg/pawg нельзя было включить.
    fn assemble_pawg_like(block_tail: &str) -> String {
        let eps = vec![String::from("8.39.125.77:4500")];
        let mut block = build_proxies_block(&eps, &dummy_account(), Some(&dummy_creds())).unwrap();
        block.push_str(block_tail);
        assemble(
            include_str!("../defaults/awg_template.yaml"),
            &block,
            &group_members(1),
            "PROTON",
        )
        .expect("реальный PAWG-шаблон должен собираться")
    }

    #[test]
    fn test_check_awg_text_template_comments_do_not_fail() {
        let text = assemble_pawg_like("");
        check_awg_text("тест", &text, true, proxy_core::PROXY_PORT)
            .expect("дока-комментарии шаблона не должны валить валидацию awg/pawg");
    }

    #[test]
    fn test_check_awg_text_catches_real_remote_dns_resolve() {
        let text = assemble_pawg_like("\n    remote-dns-resolve: true");
        let err = check_awg_text("тест", &text, true, proxy_core::PROXY_PORT).unwrap_err();
        assert!(err.contains("remote-dns-resolve"), "ловим только РЕАЛЬНЫЙ ключ, не комментарий: {}", err);
    }

    #[test]
    fn test_check_awg_text_catches_placeholder_in_code() {
        let text = assemble_pawg_like("\n    private-key: __PRIVATE_KEY__");
        let err = check_awg_text("тест", &text, true, proxy_core::PROXY_PORT).unwrap_err();
        assert!(err.contains("плейсхолдеры"), "{}", err);
    }

    #[test]
    fn test_check_awg_text_expected_port_is_parameterized() {
        let text = assemble_pawg_like("");
        // Тот же профиль с чужим mixed-port обязан быть отклонён.
        let err = check_awg_text("тест", &text, true, 17897).unwrap_err();
        assert!(err.contains("17897"), "{}", err);
        let custom = text.replace(
            &format!("mixed-port: {}", proxy_core::PROXY_PORT),
            "mixed-port: 17897",
        );
        check_awg_text("тест", &custom, true, 17897)
            .expect("проверка должна смотреть переданный expected_port");
    }

    #[test]
    fn test_awg_v3_option_rendered_only_when_requested() {
        let eps = vec![String::from("8.39.125.77:4500")];
        let legacy = build_proxies_block(&eps, &dummy_account(), None).unwrap();
        assert!(!legacy.contains("version: 3"));
        assert!(!legacy.contains("random-trailers"));
        assert!(!legacy.contains("header-protection-key"));

        let v3 = AwgV3Options {
            s3: 7,
            s4: 9,
            header_protection_key: String::from(
                // base64-ключ (32 байта): mihomo валидирует его формат при старте.
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            content_padding_addition: String::from("<b 0x00><r 4>"),
            random_trailers: true,
            disable_cookies: true,
        };
        let block = render_awg_outbound(1, &eps[0], &dummy_account(), Some(&v3))
            .expect("v3 outbound");
        assert!(block.contains("      version: 3\n"));
        assert!(block.contains("      s3: 7\n"));
        assert!(block.contains("      s4: 9\n"));
        assert!(block.contains("      header-protection-key: \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"\n"));
        assert!(block.contains("      content-padding-addition: \"<b 0x00><r 4>\"\n"));
        assert!(block.contains("      random-trailers: true\n"));
        assert!(block.contains("      disable-cookies: true\n"));
        // YAML обязан быть валидным и содержать v3-поля в amnezia-wg-option.
        let parsed: serde_yaml::Value = serde_yaml::from_str(&block).expect("yaml v3");
        let opt = &parsed[0]["amnezia-wg-option"];
        assert_eq!(opt["version"], 3);
        assert_eq!(opt["s3"], 7);
        assert_eq!(opt["s4"], 9);
        assert_eq!(opt["header-protection-key"], "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        assert_eq!(opt["content-padding-addition"], "<b 0x00><r 4>");
        assert_eq!(opt["random-trailers"], true);
        assert_eq!(opt["disable-cookies"], true);
        // i1 и legacy-поля не потеряны.
        assert!(opt["i1"].as_str().unwrap_or("").starts_with("<b 0x"));
        assert_eq!(opt["jc"], AWG_JC);
    }
}
