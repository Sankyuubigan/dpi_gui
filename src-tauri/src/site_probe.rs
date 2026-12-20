//! Сетевой слой проверки домена: собирает факты (DNS, DoH, TCP, HTTPS, порт 80)
//! и передаёт их в чистую классификацию [`crate::site_verdict`].
//!
//! Модуль ничего не решает сам — вся логика вердиктов и подсказок живёт там.
//! Здесь важна только честность сбора: канал ответа помечен, и провалившийся
//! резолвер не исчезает молча (core rules §2.2).

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use reqwest::blocking::Client;

use crate::diagnostics_probe::{
    body_looks_like_blockpage, body_looks_region_restricted, classify_reqwest_err, dns_multi,
    is_stub_ip, resolve_doh_all, tcp_connect, DnsInfo, DohAnswers, HttpResult,
};
use crate::cert_info::{tls_cert_info, CertInfo};
use crate::probe_budget::StageBudget;
use crate::site_verdict::{
    classify, explain, hosts_lines, http_result_note, refine_with_isp_redirect, CauseContext,
    DohFailLayer, ProbeFacts, Verdict,
};

/// Сколько адресов одного хоста пробуем подряд.
const MAX_IPS: usize = 3;

/// Какой канал разрешения дал адрес, по которому удалось достучаться до сервера.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum IpSource {
    /// Адрес из системного DNS (UDP:53) — может быть подменён.
    SystemDns,
    /// Адрес из защищённого канала (DoH) — проверенный.
    Doh,
}

/// Итог проверки домена: факты + их интерпретация.
#[derive(Debug)]
pub struct DomainProbe {
    pub host: String,
    pub dns: DnsInfo,
    pub primary_ips: Vec<String>,
    /// Адреса, найденные через DoH (проверенный канал). Адреса-прокси-шлюзы
    /// самих DoH-сервисов сюда НЕ попадают — они в `doh_gateway_ips`.
    pub doh_ips: Vec<String>,
    /// Собственные адреса DoH-сервисов, отданные в ответе вместо адреса сайта.
    /// Не участвуют ни в пробах, ни в вердикте, ни в hosts-советах: проба через
    /// такой SNI-прокси может дать HTTP 200, а браузер пользователя по нему
    /// сайт не откроет (кейс openrouter.ai / dns.comss.one).
    pub doh_gateway_ips: Vec<(String, String)>,
    /// Карта «адрес из `doh_ips` → сервисы DoH, которые его вернули».
    /// Пусто при пустом `doh_ips`. Нужна отчёту: адрес, который отдал
    /// только один сервис и которого нет у системного DNS, — кандидат
    /// «прокси-шлюз» этого сервиса, а не адрес самого сайта.
    pub doh_ip_services: Vec<(String, Vec<String>)>,
    /// Адрес, по которому сервер ответил на TCP:443.
    pub working_ip: Option<String>,
    /// Какой канал разрешения дал `working_ip`.
    pub working_ip_source: Option<IpSource>,
    /// Реальный результат HTTPS через `working_ip`. Именно он, а не текст
    /// примечания, решает, можно ли назвать адрес рабочим.
    pub working_http: Option<HttpResult>,
    pub http_note: String,
    pub verdict: Verdict,
    /// Рабочее имя с префиксом `www.`, если apex не отвечает, а `www` отвечает.
    pub www_host: Option<String>,
    pub www_ips: Vec<String>,
    /// Готовый URL, который точно открывается (только при `Verdict::WwwOnly`).
    pub www_url: Option<String>,
    /// Хост, на который провайдер подменил редирект вместо ответа сервера.
    /// Заполняется только при `Verdict::IspBlockRedirect`.
    pub isp_redirect: Option<String>,
    /// Доказательства перехвата UDP:53 (расхождение системного DNS с DoH).
    /// `None` означает «перехват не обнаружен» либо «DoH недоступен и
    /// сравнивать не с чем» — в обоих случаях отчёт обязан это оговорить.
    pub dns_spoofed: Option<String>,
    /// GeoDNS-арбитраж (кейс cdn-zcode.z.ai 28.10.26): наборы системного DNS
    /// и DoH не пересекаются, но системный адрес доказанно отдаёт валидный
    /// сертификат сайта — расхождение легитимно (CDN-балансировщик отдаёт
    /// каждому резолверу свой набор эджей), НЕ подмена. Текст обоснования
    /// для отчёта; None = арбитраж не срабатывал.
    pub geo_dns_note: Option<String>,
    /// Почему не сработал хотя бы один DoH-сервис (пусто — все ответили).
    pub doh_failures: Vec<String>,
    /// Проба «большим ClientHello» по рабочему адресу (инцидент 31.10.26,
    /// opencode): Some(true) — сайт открывается классическим TLS, но большой
    /// ClientHello (~1.7 КБ, постквантовые клиенты с X25519MLKEM768) молча
    /// дропается провайдером; Some(false) — большой ClientHello тоже
    /// проходит; None — проба не проводилась (сайт не открылся
    /// классическим TLS, рабочего адреса нет).
    pub big_ch_dropped: Option<bool>,
    /// Альтернативный адрес, на котором большой ClientHello проходит
    /// (заполняется только при `big_ch_dropped == Some(true)`).
    pub big_ch_working_ip: Option<String>,
    /// Разбор причины и подсказки.
    pub diagnosis: Option<crate::site_verdict::Diagnosis>,
}

fn dedup_ips(addrs: impl Iterator<Item = IpAddr>) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for s in addrs.map(|a| a.to_string()) {
        if seen.insert(s.clone()) {
            out.push(s);
        }
    }
    out
}

/// Регистрируемый домен: последние две метки (`example.co.uk` схлопывается
/// частично, но для сравнения «свой домен vs чужой» этого достаточно).
pub(crate) fn registrable_domain(host: &str) -> String {
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    if labels.len() <= 2 {
        return host.to_ascii_lowercase();
    }
    labels[labels.len() - 2..].join(".").to_ascii_lowercase()
}

/// Разделяет адреса DoH на «адреса сайта» и «адреса-прокси-шлюзы сервисов».
///
/// Шлюз — адрес из ответа DoH, совпавший с собственной A-записью какого-то
/// DoH-сервиса: проба через такой SNI-прокси может вернуть HTTP 200, а браузер
/// пользователя по нему сайт не откроет (кейс openrouter.ai: 80.74.30.162 —
/// инфраструктура dns.comss.one). Чистая функция — покрыта юнит-тестами.
fn split_doh_ips(
    doh_addr_ips: &[IpAddr],
    primary_ips: &[String],
    gateway_owner: &dyn Fn(&IpAddr) -> Option<String>,
) -> (Vec<String>, Vec<(String, String)>) {
    let primary_set: HashSet<&String> = primary_ips.iter().collect();
    let mut site_ips: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut gateways: Vec<(String, String)> = Vec::new();
    let mut gw_seen: HashSet<String> = HashSet::new();

    for ip in doh_addr_ips {
        let s = ip.to_string();
        if let Some(owner) = gateway_owner(ip) {
            if primary_set.contains(&s) {
                // Шлюз совпал с системным адресом — отдельной строкой не дублируем.
                continue;
            }
            if gw_seen.insert(s.clone()) {
                gateways.push((s, owner));
            }
            continue;
        }
        if seen.insert(s.clone()) {
            site_ips.push(s);
        }
    }
    (site_ips, gateways)
}

/// Сверка системного DNS (UDP:53) с DoH: доказательство перехвата UDP:53 и
/// проверенные адреса для подмены.
///
/// UDP:53 перехватывается по дороге, и подменённый ответ ничем не отличается от
/// настоящего по форме — единственный способ это заметить: сравнить с ответом
/// по защищённому каналу.
///
/// Возвращает пару `(причина подмены, проверенные адреса)`. Причина `None`
/// означает «перехвата не видно» **или** «DoH недоступен»; во втором случае
/// отчёт обязан сказать, что сравнение не проводилось, а не «цензуры нет».
fn detect_udp_spoofing(dns: &DnsInfo, doh_ips: &[IpAddr]) -> Option<String> {
    if doh_ips.is_empty() {
        return None;
    }
    let doh: HashSet<IpAddr> = doh_ips.iter().copied().collect();
    let sys: HashSet<IpAddr> = dns.system.iter().copied().collect();

    let list = |set: &HashSet<IpAddr>| {
        let mut v: Vec<String> = set.iter().map(|i| i.to_string()).collect();
        v.sort();
        v.join(", ")
    };

    if sys.is_empty() {
        return Some(format!(
            "системный DNS не вернул адрес, а DoH-резолверы вернули: {}",
            list(&doh)
        ));
    }
    if doh.is_disjoint(&sys) {
        return Some(format!(
            "системный DNS вернул {}, DoH-резолверы — {} (пересечений нет)",
            list(&sys),
            list(&doh)
        ));
    }
    None
}

/// Заметка об арбитраже GeoDNS — единый текст для отчёта (SSOT).
pub(crate) const GEO_DNS_NOTE: &str = "системный DNS и DoH вернули разные наборы адресов, но адрес из системного DNS отвечает валидным сертификатом сайта: это GeoDNS/CDN-балансировщик (каждому резолверу — свой набор эджей), а не подмена DNS";

/// Сколько системных адресов параллельно проверяем сертификатом в арбитраже.
const GEO_DNS_PROBE_MAX: usize = 4;

/// HTTP-результат, возможный ТОЛЬКО поверх завершённого TLS-рукопожатия с
/// валидным сертификатом домена: `http_via_ip` строит reqwest-клиент без
/// `danger_accept_invalid_certs`, ошибки сертификата уходят в `BadCert`.
/// Цензор не может предъявить валидный сертификат чужого домена — такой ответ
/// доказывает, что адрес принадлежит настоящему эджу сайта.
fn served_over_valid_cert(r: &HttpResult) -> bool {
    matches!(
        r,
        HttpResult::Ok(_)
            | HttpResult::Forbidden(_)
            | HttpResult::BlockPage
            | HttpResult::ServiceRestrict
            // Unverified — тоже живой ответ поверх валидного сертификата
            // (JS-оболочка): адрес принадлежит настоящему эджу сайта.
            | HttpResult::Unverified
    )
}

/// Параллельная проверка: отвечает ли хотя бы один адрес из системного DNS
/// валидным сертификатом домена. Нужна, когда первая проба системного канала
/// неубедительна (RST/таймаут/BadCert на первом эдже — остальные могут жить).
fn system_ips_serve_valid_cert(host: &str, ips: &[String]) -> bool {
    use std::sync::mpsc;
    let candidates: Vec<IpAddr> = ips
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .filter(|a| !is_stub_ip(a))
        .take(GEO_DNS_PROBE_MAX)
        .collect();
    let (tx, rx) = mpsc::channel::<bool>();
    let mut spawned = 0usize;
    for ip in candidates {
        let tx = tx.clone();
        let host = host.to_string();
        std::thread::spawn(move || {
            let _ = tx.send(served_over_valid_cert(&http_via_ip(&host, ip, 443)));
        });
        spawned += 1;
    }
    drop(tx);
    for _ in 0..spawned {
        match rx.recv() {
            Ok(true) => return true,
            Ok(false) => {}
            Err(_) => break,
        }
    }
    false
}

/// Арбитраж «пересечений нет» (вызов в `probe_domain_with_doh`): возвращает
/// (dns_spoofed после арбитража, заметка для отчёта). Чистая обёртка над
/// [`arbitrate_geo_dns_with`] — та существует ради юнит-тестов без сети.
fn arbitrate_geo_dns(
    host: &str,
    spoofed: Option<String>,
    sys: &ProbeOutcome,
    primary_ips: &[String],
) -> (Option<String>, Option<String>) {
    arbitrate_geo_dns_with(host, spoofed, sys, primary_ips, &system_ips_serve_valid_cert)
}

/// Вариант с инъекцией альтернативной пробы — под юнит-тесты без сети.
///
/// Расхождение наборов системного DNS и DoH само по себе — ещё не подмена.
/// GeoDNS/GSLB-балансировщики CDN (кейс cdn-zcode.z.ai 28.10.26: CNAME
/// `*.w.cdngslb.com`) отдают каждому резолверу СВОЙ набор эджей, и пустое
/// пересечение законно. Доказательство «это не цензор» — валидный сертификат
/// сайта по системному адресу; без него расхождение остаётся подозрением.
fn arbitrate_geo_dns_with(
    host: &str,
    spoofed: Option<String>,
    sys: &ProbeOutcome,
    primary_ips: &[String],
    alt_probe: &dyn Fn(&str, &[String]) -> bool,
) -> (Option<String>, Option<String>) {
    let Some(reason) = spoofed else {
        return (None, None);
    };
    // HTTP-ответ по системному адресу уже получен — сертификат там валиден.
    if sys.http.as_ref().is_some_and(|r| served_over_valid_cert(r)) {
        return (None, Some(GEO_DNS_NOTE.to_string()));
    }
    if alt_probe(host, primary_ips) {
        return (None, Some(GEO_DNS_NOTE.to_string()));
    }
    (Some(reason), None)
}

/// Хост редиректа, на который провайдер подменил ответ вместо ответа сервера.
///
/// Операторы блокировки отвечают на порту 80 раньше, чем запрос дойдёт до
/// сервера: подставляют `302` на страницу РКН (`lawfilter.ertelecom.ru` и
/// подобные). По HTTPS такого ответа нет — там соединение просто рвут, поэтому
/// без этой пробы причина блокировки остаётся нераспознанной.
///
/// Легальный редирект `apex -> www` остаётся внутри того же регистрируемого
/// домена и подменой не считается.
fn probe_isp_redirect(host: &str, ip: IpAddr) -> Option<String> {
    let client = Client::builder()
        // Редирект не следуем: нам нужен сам заголовок Location.
        .redirect(reqwest::redirect::Policy::none())
        .resolve(host, SocketAddr::new(ip, 80))
        .timeout(Duration::from_secs(6))
        .build()
        .ok()?;

    let resp = client.get(format!("http://{}/", host)).send().ok()?;
    let status = resp.status().as_u16();
    if !(300..=399).contains(&status) {
        return None;
    }
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)?
        .to_str()
        .ok()?;
    let target = url::Url::parse(location).ok()?;
    let target_host = target.host_str()?.to_string();

    if registrable_domain(&target_host) == registrable_domain(host) {
        return None;
    }
    Some(format!("{} -> {}", host, target_host))
}

/// Параллельная проба ISP-редиректа по всем кандидатам сразу (последовательный
/// перебор мёртвых адресов тянул до 6 с на каждый). Выбирается первый по
/// порядку адресов найденный редирект — как у прежнего `find_map`.
fn isp_redirect_parallel(host: &str, primary: &[String], doh: &[String]) -> Option<String> {
    use std::sync::mpsc;
    let ips: Vec<IpAddr> = primary
        .iter()
        .chain(doh.iter())
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .filter(|i| !is_stub_ip(i))
        .take(4)
        .collect();
    let (tx, rx) = mpsc::channel::<(usize, Option<String>)>();
    for (idx, ip) in ips.iter().enumerate() {
        let tx = tx.clone();
        let host = host.to_string();
        let ip = *ip;
        std::thread::spawn(move || {
            let _ = tx.send((idx, probe_isp_redirect(&host, ip)));
        });
    }
    drop(tx);
    let mut slots: Vec<Option<Option<String>>> = (0..ips.len()).map(|_| None).collect();
    for _ in 0..ips.len() {
        if let Ok((idx, r)) = rx.recv() {
            slots[idx] = Some(r);
        }
    }
    slots.into_iter().flatten().flatten().next()
}

/// Фолбэк-проба обычного HTTP (порт 80) по проверенным DoH-адресам: жив ли
/// транспорт до настоящего адреса, когда HTTPS/TLS из приложения не открыл
/// сайт. Достаточно самого факта осмысленного HTTP-ответа (1xx–4xx):
/// редиректы ищет отдельно [`probe_isp_redirect`], здесь это не дублируется.
/// Любой 5xx считаем «ответили, но ошибка» — подсказку «транспорт жив» такое
/// не даёт (заглушки ТСПУ тоже умеют отвечать 503).
fn probe_alive_over_http80(host: &str, ips: &[String]) -> bool {
    use std::sync::mpsc;
    // Пробы параллельны: важен только факт «транспорт жив», а не порядок —
    // последовательный скан мёртвых адресов тянул до 5 с на каждый.
    // rx.recv() не зависает: каждый HTTP-клиент ограничен своим таймаутом 5 с.
    let (tx, rx) = mpsc::channel::<bool>();
    let mut spawned = 0usize;
    for ip in ips.iter().filter_map(|s| s.parse::<IpAddr>().ok()) {
        if is_stub_ip(&ip) {
            continue;
        }
        let tx = tx.clone();
        let host = host.to_string();
        std::thread::spawn(move || {
            let alive = (|| {
                let Ok(client) = Client::builder()
                    .resolve(&host, SocketAddr::new(ip, 80))
                    .timeout(Duration::from_secs(5))
                    .build()
                else {
                    return false;
                };
                match client.get(format!("http://{}/", host)).send() {
                    Ok(resp) => (100..=499).contains(&resp.status().as_u16()),
                    Err(_) => false,
                }
            })();
            let _ = tx.send(alive);
        });
        spawned += 1;
    }
    drop(tx);
    for _ in 0..spawned {
        match rx.recv() {
            Ok(true) => return true,
            Ok(false) => {}
            Err(_) => break,
        }
    }
    false
}

/// Порог видимого текста (байт UTF-8), ниже которого живая 2xx/3xx-страница
/// считается JS-оболочкой → `HttpResult::Unverified`. Замер 08.11.26 ДО
/// прогона: welcome-оболочка aistudio = 36, google.com = 827, github.com =
/// 6800. Пересмотр порога — отдельная задача; подгонка после живых прогонов
/// запрещена (core rules §1.11).
const UNVERIFIED_MIN_VISIBLE: usize = 200;

/// Длина видимого текста страницы (байты UTF-8): содержимое `<script>` и
/// `<style>` вырезается вместе с блоками, теги вырезаются, whitespace не
/// считается. Детектор намеренно грубый и общий: у SPA-оболочки видимого
/// текста — десятки байт, у контентной страницы — сотни и больше (запас
/// до порога ≥4x). Регистронезависимость тегов обеспечена входным
/// lowercase'ом (`http_via_ip` режет детекторы по одному lowercase-телу).
pub fn visible_text_len(page: &str) -> usize {
    let low = page.to_lowercase();
    let mut visible = 0usize;
    let mut in_tag = false;
    let mut in_script = false;
    let mut in_style = false;
    let mut i = 0usize;
    while i < low.len() {
        let rest = &low[i..];
        // Открывающие блоки: содержимое до закрывающего тега не видно.
        if !in_tag && rest.starts_with("<script") {
            in_script = true;
            in_tag = true;
            i += 7;
            continue;
        }
        if !in_tag && rest.starts_with("<style") {
            in_style = true;
            in_tag = true;
            i += 6;
            continue;
        }
        // Закрывающие теги блоков: сами теги тоже не видимый текст.
        if rest.starts_with("</script") {
            in_script = false;
            in_tag = true;
            i += 8;
            continue;
        }
        if rest.starts_with("</style") {
            in_style = false;
            in_tag = true;
            i += 7;
            continue;
        }
        // i всегда на границе символа: старт границей, шаг — len_utf8.
        let ch = low[i..].chars().next().unwrap_or('\u{fffd}');
        i += ch.len_utf8();
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag && !in_script && !in_style && !ch.is_whitespace() => {
                visible += ch.len_utf8();
            }
            _ => {}
        }
    }
    visible
}

/// HTTPS-запрос к конкретному адресу: адрес подставляется на уровне сокета,
/// имя домена остаётся в SNI и в проверке сертификата. Публично и с явным
/// портом: используется также IP-режимом анализа (ip_probe SNI-эксперимент) —
/// дубль reqwest-клиента для него запрещён (SSOT).
pub fn http_via_ip(host: &str, ip: IpAddr, port: u16) -> HttpResult {
    let url = if port == 443 {
        format!("https://{}/", host)
    } else {
        format!("https://{}:{}/", host, port)
    };
    let client = match Client::builder()
        .resolve(host, SocketAddr::new(ip, port))
        .timeout(Duration::from_secs(6))
        .build()
    {
        Ok(c) => c,
        Err(e) => return HttpResult::Other(format!("не удалось создать клиент: {}", e)),
    };
    let mut req = client.get(&url);
    // Кукисы из браузера (PRP 08.11.26): пробы идут с сессией юзера —
    // сайты за логином перестают выглядеть «заблокированными без причины».
    if let Some(cookie) = crate::browser_cookies::cookies_header_for(host) {
        req = req.header(reqwest::header::COOKIE, cookie);
    }
    match req.send() {
        Ok(resp) => {
            let status = resp.status().as_u16();
            // Голый 403/451 — отказ самого сервера (часто гео-блок),
            // страница блокировки — только при маркерах подмены в теле.
            if status == 403 || status == 451 {
                return HttpResult::Forbidden(status);
            }
            if (200..=399).contains(&status) {
                let body = resp.text().unwrap_or_default();
                let low = body.to_lowercase();
                if body_looks_like_blockpage(&low) {
                    HttpResult::BlockPage
                } else if body_looks_region_restricted(&low) {
                    // Живой HTTP-ответ, но сам сервис сообщает об ограничении
                    // (регион источника). Сеть в порядке — вердикт «открыт»
                    // тут был бы ложью (кейс AI-студий).
                    HttpResult::ServiceRestrict
                } else if visible_text_len(&low) < UNVERIFIED_MIN_VISIBLE {
                    // Живая страница без видимого контента: JS-оболочка SPA.
                    // Ограничение AI-студий рисуется после входа в аккаунт —
                    // анонимная проба его не видит; «открыт» здесь — вывод от
                    // отсутствия доказательств (кейс aistudio 08.11.26).
                    HttpResult::Unverified
                } else {
                    HttpResult::Ok(status)
                }
            } else {
                HttpResult::Ok(status)
            }
        }
        Err(e) => classify_reqwest_err(&e),
    }
}

/// SSOT-проба с TLS-щупом: при BadCert достаёт сертификат сервера
/// (issuer/CN/SANs — [`crate::cert_info`]), чтобы отчёт отличал заглушку
/// цензора от настоящего сервера, у которого нет сертификата для имени
/// (кейс apex googlevideo.com 11.11.26). `None` — щуп не состоялся (честно:
/// заметка остаётся без добавки).
pub fn http_via_ip_with_cert(host: &str, ip: IpAddr, port: u16) -> (HttpResult, Option<CertInfo>) {
    let r = http_via_ip(host, ip, port);
    if port != 443 || !matches!(r, HttpResult::BadCert) {
        return (r, None);
    }
    (r, tls_cert_info(ip, host))
}

/// Добавка к заметке пробы: факты сертификата в квадратных скобках при
/// состоявшемся щупе; без него заметка без добавки — не выдумываем.
fn with_cert(note: String, cert: Option<&CertInfo>) -> String {
    match cert {
        Some(c) => format!("{} [{}]", note, c),
        None => note,
    }
}

/// Ответ одной пробы: дошёл ли TCP, какой адрес ответил и что на нём с HTTPS.
#[derive(Debug, Clone)]
struct ProbeOutcome {
    tcp_ok: bool,
    ip: Option<String>,
    http: Option<HttpResult>,
    note: String,
    any_reset: bool,
}

impl ProbeOutcome {
    fn dead(note: String) -> Self {
        ProbeOutcome {
            tcp_ok: false,
            ip: None,
            http: None,
            note,
            any_reset: false,
        }
    }
}

/// Пробует TCP:443 по списку адресов и делает HTTPS-запрос по каждому
/// ответившему — до первого открывшего сайт. Адреса-заглушки (0.0.0.0 и т.п.)
/// пропускаются до счётчика `MAX_IPS`: пробовать их — ложь в отчёте.
fn probe_host_at(host: &str, ips: &[String], budget: StageBudget) -> ProbeOutcome {
    let mut tcp_only: Option<(String, HttpResult, Option<CertInfo>)> = None;
    let mut any_reset = false;

    // Кандидаты: валидные адреса без заглушек, лимит MAX_IPS.
    let candidates: Vec<IpAddr> = ips
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok())
        .filter(|a| !is_stub_ip(a))
        .take(MAX_IPS)
        .collect();

    // TCP- и HTTP-пробы — параллельно: раньше HTTP шёл по одному IP (до 3 ×
    // 6 с на канал; сайт с дропом TLS горел полные 6 с на каждый адрес —
    // инцидент 09.11.26). Порядок выбора «первого рабочего IP» сохранён.
    let tcp = tcp_scan_parallel(&candidates);
    for res in tcp.iter() {
        if res == "RST/REFUSED" {
            any_reset = true;
        }
    }
    let success: Vec<IpAddr> = candidates
        .iter()
        .copied()
        .zip(tcp.iter())
        .filter(|(_, res)| res.as_str() == "Success")
        .map(|(ip, _)| ip)
        .collect();
    let http_slots = http_probe_slots_parallel(host, &success, budget);
    for (ip, slot) in success.iter().copied().zip(http_slots) {
        // Unverified — Open-эквивалент по транспорту (анализ-путь): адрес
        // реально отдаёт живую страницу, но доступность после входа не
        // подтверждена — заметка скажет об этом честно.
        let Some((r, cert)) = slot else { continue }; // бюджет кончился — адрес не проверен
        if matches!(r, HttpResult::Ok(_) | HttpResult::Unverified) {
            return ProbeOutcome {
                tcp_ok: true,
                ip: Some(ip.to_string()),
                note: with_cert(
                    format!("HTTPS через {}: {}", ip, substitution_note(&r)),
                    cert.as_ref(),
                ),
                http: Some(r),
                any_reset,
            };
        }
        if tcp_only.is_none() {
            tcp_only = Some((ip.to_string(), r, cert));
        }
    }

    match tcp_only {
        Some((ip, r, cert)) => {
        let note = with_cert(
            format!("HTTPS через {}: {}", ip, http_result_note(&r)),
            cert.as_ref(),
        );
        ProbeOutcome {
            tcp_ok: true,
            ip: Some(ip),
            note,
            http: Some(r),
            any_reset,
        }
    }
        None => ProbeOutcome {
            // Честность note (core §1.9): RST — это «ответили сбросом», а не
            // «не ответили»; any_reset обязан дойти до вердикта, чтобы тот не
            // называл TCP-блокировку «обрывом TLS» (инцидент 10.11.26).
            tcp_ok: false,
            ip: None,
            http: None,
            note: if any_reset {
                "TCP:443 не открылся ни по одному адресу: подключение активно сбрасывается (RST/отказ)"
                    .to_string()
            } else {
                "ни один IP не ответил на TCP:443".to_string()
            },
            any_reset,
        },
    }
}

/// Параллельный TCP-скан: результат в том же порядке, что и входные адреса.
/// Каждый поток гарантированно завершается (`tcp_connect` ограничен таймаутом),
/// поэтому `rx.recv()` не может зависнуть.
pub fn tcp_scan_parallel(ips: &[IpAddr]) -> Vec<String> {
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel::<(usize, String)>();
    for (idx, ip) in ips.iter().enumerate() {
        let tx = tx.clone();
        let ip = *ip;
        std::thread::spawn(move || {
            let _ = tx.send((idx, tcp_connect(ip, 443)));
        });
    }
    drop(tx);
    let mut slots: Vec<Option<String>> = (0..ips.len()).map(|_| None).collect();
    for _ in 0..ips.len() {
        if let Ok((idx, res)) = rx.recv() {
            slots[idx] = Some(res);
        }
    }
    slots
        .into_iter()
        .map(|s| s.unwrap_or_else(|| "Timeout".to_string()))
        .collect()
}

/// Параллельные HTTPS-пробы по списку адресов: поток на адрес, сбор по
/// recv_timeout с дедлайном из бюджета. Результат в порядке входных адресов;
/// неуспевшие (исчерпан бюджет / нажата «Стоп») — `None`. Висящие потоки не
/// join-им (прецедент `run_with_timeout`): клиент ограничен 6-секундным
/// таймаутом и завершится сам, без следа в отчёте.
fn http_probe_slots_parallel(
    host: &str,
    ips: &[IpAddr],
    budget: StageBudget,
) -> Vec<Option<(HttpResult, Option<CertInfo>)>> {
    use std::sync::mpsc;
    let (tx, rx) = mpsc::channel::<(usize, HttpResult, Option<CertInfo>)>();
    for (idx, ip) in ips.iter().enumerate() {
        let tx = tx.clone();
        let host = host.to_string();
        let ip = *ip;
        std::thread::spawn(move || {
            let (res, cert) = http_via_ip_with_cert(&host, ip, 443);
            let _ = tx.send((idx, res, cert));
        });
    }
    drop(tx);
    let mut slots: Vec<Option<(HttpResult, Option<CertInfo>)>> =
        (0..ips.len()).map(|_| None).collect();
    let deadline = Instant::now() + budget.left();
    for _ in 0..ips.len() {
        if budget.stopped() {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match rx.recv_timeout(deadline - now) {
            Ok((idx, res, cert)) => slots[idx] = Some((res, cert)),
            Err(_) => break,
        }
    }
    slots
}

/// Обёртка для интеграционных тестов: одна DoH-загрузка + проба. В проде не
/// используется — `analyzer.rs` зовёт `resolve_doh_answers` + `probe_domain_with_doh`
/// ради SSOT одной загрузки, поэтому функция живёт только под cfg(test)
/// (иначе — dead_code warning в release-сборке).
#[cfg(test)]
pub fn probe_domain(host: &str) -> DomainProbe {
    let doh_answers = resolve_doh_all(host);
    probe_domain_with_doh(host, &doh_answers, StageBudget::new(Duration::from_secs(60)))
}

/// Единая точка загрузки DoH-ответов для анализа (дверь модуля): одна
/// загрузка расходуется и на пробу домена, и на «подмену DNS».
pub fn resolve_doh_answers(host: &str) -> DohAnswers {
    resolve_doh_all(host)
}

/// Вариант [`probe_domain`] с уже загруженными DoH-ответами: одна загрузка
/// на анализ расходуется и на пробу домена, и на «подмену DNS» (SSOT,
/// минус лишний DoH-проход с его 9-секундным дедлайном).
///
/// `budget` — остаток общего бюджета чистого окна: по исчерпанию переборы
/// IP прекращаются, непроверенное помечается честно (см. [`StageBudget`]).
pub fn probe_domain_with_doh(
    host: &str,
    doh_answers: &DohAnswers,
    budget: StageBudget,
) -> DomainProbe {
    let dns = dns_multi(host);

    // Адреса из защищённого канала. Это единственный источник проверенных
    // адресов: именно по ним проверяется, открывается ли сайт «настоящий».
    let doh_addr_ips = doh_answers.all_ips();
    let doh_failures = doh_answers.failures();

    let spoofed_raw = detect_udp_spoofing(&dns, &doh_addr_ips);

    let is_www = host.starts_with("www.");
    let www_host = if is_www {
        host.to_string()
    } else {
        format!("www.{}", host)
    };

    let primary_ips = dedup_ips(dns.system.iter().copied());
    // Адреса из DoH вычитаем из системных: один и тот же адрес не имеет смысла
    // проверять дважды — он и так проверен тем же HTTPS-запросом.
    let (doh_ips, doh_gateway_ips) = split_doh_ips(
        &doh_addr_ips,
        &primary_ips,
        &|ip| doh_answers.gateway_owner(ip),
    );
    // Карта «адрес → сервисы» — строится из фактических ответов сервисов
    // (без повторных запросов), для честной адресной таблицы отчёта.
    let doh_ip_services = doh_answers.services_map(&doh_ips);

    // Проба по адресам из системного DNS.
    let sys_probe = probe_host_at(host, &primary_ips, budget);

    // Проба по адресам из DoH. Именно она ломает ложный вывод «сертификат не
    // совпал»: на подменённом адресе лежит чужой сервер, на проверенном — сайт.
    let doh_probe = if doh_ips.is_empty() {
        ProbeOutcome::dead("DoH не вернул адресов, отличных от системного DNS".to_string())
    } else {
        probe_host_at(host, &doh_ips, budget)
    };

    // GeoDNS-арбитраж «пересечений нет» (кейс cdn-zcode.z.ai 28.10.26):
    // GeoDNS/GSLB-балансировщики CDN отдают каждому резолверу свой набор
    // эджей, и пустое пересечение законно. Подмена остаётся вердиктом только
    // когда ни один системный адрес не отдал валидный сертификат сайта.
    let (dns_spoofed, geo_dns_note) =
        arbitrate_geo_dns(host, spoofed_raw, &sys_probe, &primary_ips);

    // Пробуем вариант с `www.`: у сайта может быть рабочее имя только с этим
    // префиксом, а apex без него не отвечает.
    let (www_ips, www_url, www_ok) = if is_www {
        (primary_ips.clone(), None, false)
    } else {
        let www_dns = dns_multi(&www_host);
        let ips = dedup_ips(www_dns.system.iter().copied());
        let w = probe_host_at(&www_host, &ips, budget);
        let ok = matches!(w.http, Some(HttpResult::Ok(_)));
        (ips, ok.then(|| format!("https://{}/", www_host)), ok)
    };

    let any_reset = sys_probe.any_reset || doh_probe.any_reset;

    // DoH вернул только те же адреса, что системный DNS: проверять отдельно
    // нечего, а системный адрес тем самым проверен защищённым каналом.
    // Без этого флага одинаковый 403 с единственного адреса было бы не с чем
    // сравнить — и гео-блок снова выдавался бы за «страницу провайдера».
    let doh_agrees = !doh_addr_ips.is_empty() && doh_ips.is_empty();

    let facts = ProbeFacts {
        dns_spoofed: dns_spoofed.is_some(),
        system_http: sys_probe.http.clone(),
        doh_http: doh_probe.http.clone(),
        doh_agrees,
        any_tcp_ok: sys_probe.tcp_ok || doh_probe.tcp_ok,
        any_reset,
        www_ok,
    };

    let base_verdict = classify(&facts);

    // Рабочий адрес и результат HTTPS по нему берём из канала, который
    // реально открыл сайт. Приоритет у DoH: адрес системного DNS при
    // доказанной подмене недостоверен.
    let (working_ip, working_ip_source, working_http, http_note) = pick_working(
        &facts,
        sys_probe.ip.clone(),
        &sys_probe,
        doh_probe.ip.clone(),
        &doh_probe,
    );

    // Проба «большим ClientHello» (инцидент 31.10.26, opencode): сайт может
    // открываться классическому TLS-клиенту и одновременно молча дропаться
    // для постквантовых (Bun/Node 24+/свежий Chromium, X25519MLKEM768,
    // пакет ~1.7 КБ). Смысл есть только когда сайт реально открылся —
    // иначе судить о «работе» нечего. Проба идёт сырым сокетом через тот
    // же путь, что и трафик реального клиента, — winws видит её так же.
    let (big_ch_dropped, big_ch_working_ip) = match (&working_ip, &working_http) {
        (Some(ip), Some(HttpResult::Ok(_))) => {
            // Кандидаты альтернативных адресов: сначала проверенный DoH,
            // потом системные.
            let mut cands = doh_ips.clone();
            cands.extend(primary_ips.iter().cloned());
            let c = crate::big_ch::check_domain(host, ip, &cands);
            (Some(c.dropped), c.working_ip)
        }
        _ => (None, None),
    };

    // Проба порта 80: ловим подмену редиректа провайдером. Запускаем только
    // когда HTTPS не дал рабочего ответа — при живом сайте она ничего не скажет
    // и лишь замедлит проверку. Пробы параллельны, выбирается первый по
    // порядку адресов редирект (семантика прежнего find_map сохранена).
    let isp_redirect: Option<String> = if base_verdict != Verdict::Open {
        isp_redirect_parallel(host, &primary_ips, &doh_ips)
    } else {
        None
    };

    let verdict = refine_with_isp_redirect(base_verdict, isp_redirect.as_deref());

    // Фолбэк HTTP:80 (кейс turboimagehost: подмена доказана, но HTTPS по
    // DoH-адресам из приложения не прошёл): проверяем по порту 80 те же
    // DoH-адреса. Осмысленный ответ — доказательство «транспорт до
    // настоящего адреса жив, режется TLS/SNI»; вердикт это не меняет
    // (остаётся DnsBlocked), но текст честно называет лечение через обход.
    let doh_opened = matches!(doh_probe.http, Some(HttpResult::Ok(_)));
    let doh_http80_hint =
        dns_spoofed.is_some() && !doh_opened && probe_alive_over_http80(host, &doh_ips);

    // DoH-адреса, которые нельзя спрятать (core §2.2), если приложение их
    // HTTPS-пробой не подтвердило: уходят в отчёт как КАНДИДАТЫ с причиной.
    let doh_candidates: Vec<String> = if doh_opened { Vec::new() } else { doh_ips.clone() };
    let probe_fail_note: Option<String> = if doh_opened {
        None
    } else {
        match &doh_probe.http {
            Some(r) => Some(http_result_note(r)),
            // TCP до DoH-адресов не дошёл: причина — исход из сетевых проб.
            None => (!doh_probe.note.is_empty()).then(|| doh_probe.note.clone()),
        }
    };

    // Адрес для подсказки «записать в hosts»: только проверенный (DoH) и
    // только если сайт через него действительно открылся (HTTP Ok).
    // Без проверки Ok сюда попадал адрес с отказом/RST — и отчёт советовал
    // hosts, по которому сайт не открывается.
    let doh_working_ip = match (working_ip_source, &working_http) {
        (Some(IpSource::Doh), Some(HttpResult::Ok(_))) => working_ip.as_deref(),
        _ => None,
    };

    let apex_ip = primary_ips.first().cloned();
    // SSOT уровня отказа HTTPS-пробы: вердикт не имеет права утверждать
    // больше, чем показала проба (инцидент 10.11.26 — «TLS обрывается» при
    // так и не открывшемся TCP:443). Слой осмыслен при doh_http80_hint=true:
    // пустой список DoH-адресов подсказку по порту 80 не даёт вовсе.
    let doh_fail_layer = match &doh_probe.http {
        None => DohFailLayer::TcpDead {
            any_reset: doh_probe.any_reset,
        },
        Some(HttpResult::Rst | HttpResult::Tls) => DohFailLayer::HandshakeBroken,
        Some(_) => DohFailLayer::Unconfirmed,
    };
    let diagnosis = explain(
        verdict,
        &CauseContext {
            host,
            www_url: www_url.as_deref(),
            apex_ip: apex_ip.as_deref(),
            dns_spoofed: dns_spoofed.is_some(),
            doh_working_ip,
            same_host_alt_ip_works: matches!(doh_probe.http, Some(HttpResult::Ok(_))),
            isp_redirect: isp_redirect.as_deref(),
            doh_http80_hint,
            doh_fail_layer,
            doh_candidates,
            probe_fail_note,
        },
    );

    DomainProbe {
        host: host.to_string(),
        dns,
        primary_ips,
        doh_ips,
        doh_gateway_ips,
        doh_ip_services,
        working_ip,
        working_ip_source,
        working_http,
        http_note,
        verdict,
        www_host: if is_www { None } else { Some(www_host) },
        www_ips,
        www_url,
        isp_redirect,
        dns_spoofed,
        geo_dns_note,
        doh_failures,
        big_ch_dropped,
        big_ch_working_ip,
        diagnosis: Some(diagnosis),
    }
}

/// Выбирает адрес, который реально открывает сайт, и результат HTTPS по нему.
///
/// Приоритет у DoH-канала: при доказанной подмене DNS адрес из системного
/// резолвера заведомо не принадлежит сайту, даже если TCP:443 там отвечает.
fn pick_working(
    facts: &ProbeFacts,
    sys_ip: Option<String>,
    sys: &ProbeOutcome,
    doh_ip: Option<String>,
    doh: &ProbeOutcome,
) -> (Option<String>, Option<IpSource>, Option<HttpResult>, String) {
    if sys_ip.is_none() && doh_ip.is_none() {
        return (None, None, None, sys.note.clone());
    }

    let doh_is_working = matches!(doh.http, Some(HttpResult::Ok(_)));
    let sys_is_working = matches!(sys.http, Some(HttpResult::Ok(_)));

    if doh_is_working || (sys_is_working && !facts.dns_spoofed) {
        if doh_is_working {
            return (
                doh_ip.clone(),
                Some(IpSource::Doh),
                doh.http.clone(),
                doh.note.clone(),
            );
        }
        return (
            sys_ip.clone(),
            Some(IpSource::SystemDns),
            sys.http.clone(),
            sys.note.clone(),
        );
    }

    // Сайт не открылся нигде: показываем адрес, на котором был контакт, но
    // вместе с его реальным результатом — вызывающий слой обязан сказать, что
    // этот адрес сайт НЕ открывает.
    match (doh_ip.is_some(), sys_ip.is_some()) {
        (true, true) => (
            sys_ip.clone(),
            Some(IpSource::SystemDns),
            sys.http.clone(),
            format!("{}; {}", sys.note, doh.note),
        ),
        (true, false) => (doh_ip.clone(), Some(IpSource::Doh), doh.http.clone(), doh.note.clone()),
        _ => (
            sys_ip.clone(),
            Some(IpSource::SystemDns),
            sys.http.clone(),
            sys.note.clone(),
        ),
    }
}

/// Результат проверки «подмены DNS» через один DoH-сервис.
/// Сервис пытается вернуть настоящий рабочий IP в обход отравленного DNS.
#[derive(Debug)]
pub struct DnsSubstitution {
    pub service: String,
    pub resolved: Vec<String>,
    /// Реально «рабочий» IP — HTTPS через него открылся (`http_ok == true`).
    /// Если `http_ok == false`, тут может лежать кандидат, прошедший только TCP:443.
    pub working_ip: Option<String>,
    pub http_note: String,
    /// HTTPS-проба через `working_ip` реально вернула OK. От этого зависит,
    /// можно ли советовать подмену в hosts (иначе RST — hosts бесполезен).
    pub http_ok: bool,
    /// Типизированный результат HTTPS-пробы (если она состоялась): Ok/Unverified
    /// при `http_ok == true`, иначе конкретный отказ (Forbidden/BlockPage/RST…).
    /// `None` — HTTPS-проба не состоялась (ошибка DoH, TCP-молчание, бюджет).
    pub http: Option<HttpResult>,
}

/// Экспорт HTTPS-пробы по конкретному IP (для hosts-фичи: проверяем, что
/// сайт реально открывается через выбранный адрес после записи в hosts).
pub fn probe_https_by_ip(host: &str, ip: IpAddr) -> HttpResult {
    http_via_ip(host, ip, 443)
}

/// Проверка «подмены DNS»: резолв домена через DoH-сервисы и поиск рабочего IP.
/// Если системный/публичный UDP-DNS отравлен, эти сервисы могут вернуть
/// настоящий адрес, и сайт откроется через подмену.
///
/// * `probe_http` — делать ли полную HTTPS-пробу первого рабочего IP
///   (для главного домена да/для долгого перебора — нет).
pub fn check_dns_substitution(
    host: &str,
    probe_http: bool,
    budget: StageBudget,
) -> Vec<DnsSubstitution> {
    let answers = resolve_doh_all(host);
    dns_substitutions_from(host, &answers, probe_http, budget)
}

/// Разбор «подмены DNS» от уже загруженных DoH-ответов. Сервисы разбираются
/// ПАРАЛЛЕЛЬНО (поток на сервис): последовательный перебор на сайтах с дропом
/// TLS жёг 6 с × IP на каждый сервис — до 300+ с суммарно (инцидент 09.11.26).
/// Порядок результатов — исходный порядок `answers.answers`; сервисы, не
/// уложившиеся в бюджет, получают честную пометку «не проверено».
pub fn dns_substitutions_from(
    host: &str,
    answers: &DohAnswers,
    probe_http: bool,
    budget: StageBudget,
) -> Vec<DnsSubstitution> {
    use std::sync::mpsc;

    enum Job {
        /// Собственный адрес сервиса (SNI-прокси) — не решение: проба через
        /// него может дать 200, а сайт в браузере по нему не откроется.
        /// Чистый вердикт без сети, считается сразу.
        Gateway(DnsSubstitution),
        Real {
            service: String,
            real_ips: Vec<IpAddr>,
            error: Option<String>,
        },
    }

    let jobs: Vec<Job> = answers
        .answers
        .iter()
        .map(|a| {
            let only_gateway = !a.ips.is_empty()
                && a.ips.iter().all(|ip| answers.gateway_owner(ip).is_some());
            if only_gateway {
                Job::Gateway(DnsSubstitution {
                    service: a.service.clone(),
                    resolved: vec![],
                    working_ip: None,
                    http_note: format!(
                        "сервис отдал собственный адрес-шлюз ({}) — это не адрес сайта",
                        a.ips
                            .iter()
                            .take(3)
                            .map(|i| i.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    http_ok: false,
                    http: None,
                })
            } else {
                let real_ips: Vec<IpAddr> = a
                    .ips
                    .iter()
                    .copied()
                    .filter(|ip| answers.gateway_owner(ip).is_none())
                    .collect();
                Job::Real {
                    service: a.service.clone(),
                    real_ips,
                    error: a.error.clone(),
                }
            }
        })
        .collect();

    if budget.stopped() || jobs.is_empty() {
        // Бюджета нет: каждому «настоящему» сервису — честная пометка
        // (шлюз-only вердикты чистые, они не сетевые).
        return jobs
            .into_iter()
            .map(|job| match job {
                Job::Gateway(sub) => sub,
                Job::Real { service, real_ips, .. } => DnsSubstitution {
                    service,
                    resolved: real_ips
                        .iter()
                        .filter(|ip| !is_stub_ip(ip))
                        .take(4)
                        .map(|i| i.to_string())
                        .collect(),
                    working_ip: None,
                    http_note: "не проверено: не хватило бюджета окна".to_string(),
                    http_ok: false,
                    http: None,
                },
            })
            .collect();
    }

    let (tx, rx) = mpsc::channel::<(usize, DnsSubstitution)>();
    let mut spawns = 0usize;
    for (idx, job) in jobs.iter().enumerate() {
        let Job::Real {
            service,
            real_ips,
            error,
        } = job
        else {
            continue;
        };
        let tx = tx.clone();
        let host = host.to_string();
        let service = service.clone();
        let real_ips = real_ips.clone();
        let error = error.clone();
        let budget = budget; // Copy
        spawns += 1;
        std::thread::spawn(move || {
            let sub = summarize_substitution(&host, &service, &real_ips, error, probe_http, budget);
            let _ = tx.send((idx, sub));
        });
    }
    drop(tx);

    let mut slots: Vec<Option<DnsSubstitution>> = (0..jobs.len()).map(|_| None).collect();
    let deadline = Instant::now() + budget.left();
    for _ in 0..spawns {
        if budget.stopped() {
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match rx.recv_timeout(deadline - now) {
            Ok((idx, sub)) => slots[idx] = Some(sub),
            Err(_) => break,
        }
    }

    jobs.into_iter()
        .zip(slots)
        .map(|(job, slot)| match slot {
            Some(sub) => sub,
            None => match job {
                Job::Gateway(sub) => sub,
                Job::Real { service, real_ips, .. } => DnsSubstitution {
                    service,
                    resolved: real_ips
                        .iter()
                        .filter(|ip| !is_stub_ip(ip))
                        .take(4)
                        .map(|i| i.to_string())
                        .collect(),
                    working_ip: None,
                    http_note: "не проверено: не хватило бюджета окна".to_string(),
                    http_ok: false,
                    http: None,
                },
            },
        })
        .collect()
}

/// Сведение одного DoH-ответа в строку отчёта. TCP-скан и HTTPS-пробы живых
/// адресов — параллельные (порядок «первого рабочего» — исходный); по
/// исчерпанию бюджета непроверенные адреса честно пропускаются.
fn summarize_substitution(
    host: &str,
    service: &str,
    ips: &[IpAddr],
    error: Option<String>,
    probe_http: bool,
    budget: StageBudget,
) -> DnsSubstitution {
    if let Some(e) = error {
        return DnsSubstitution {
            service: service.to_string(),
            resolved: vec![],
            working_ip: None,
            http_note: format!("ошибка DoH: {}", e),
            http_ok: false,
            http: None,
        };
    }

    let display: Vec<String> = ips
        .iter()
        .filter(|ip| !is_stub_ip(ip))
        .take(4)
        .map(|i| i.to_string())
        .collect();
    // TCP-живые адреса (без заглушек): HTTPS пробуем по КАЖДОМУ, а не только
    // по первому TCP-ответившему — там могла быть заглушка/битый IP, и отчёт
    // врал «не помогла», хотя следующий адрес сайт открывал (кейс
    // openrouter.ai). TCP-скан и HTTPS — параллельные.
    let candidates: Vec<IpAddr> = ips
        .iter()
        .filter(|ip| !is_stub_ip(ip))
        .take(6)
        .copied()
        .collect();
    let tcp = tcp_scan_parallel(&candidates);
    let live: Vec<IpAddr> = candidates
        .iter()
        .copied()
        .zip(tcp.iter())
        .filter(|(_, res)| res.as_str() == "Success")
        .map(|(ip, _)| ip)
        .collect();

    let Some(first) = live.first().copied() else {
        return DnsSubstitution {
            service: service.to_string(),
            resolved: display,
            working_ip: None,
            http_note: "ни один IP из подмены не ответил на TCP:443".to_string(),
            http_ok: false,
            http: None,
        };
    };

    if !probe_http {
        // Лёгкий прогон (список dns_fail): HTTPS не гоняем, поэтому честно
        // помечаем как непроверенный — http_ok=true тут была ложью
        // (core rules §2.2): TCP:443 отвечает и у заглушек цензора.
        return DnsSubstitution {
            service: service.to_string(),
            resolved: display,
            working_ip: Some(first.to_string()),
            http_note: format!("TCP:443 отвечает ({}) — HTTPS не проверен", first),
            http_ok: false,
            http: None,
        };
    }

    let http_slots = http_probe_slots_parallel(host, &live, budget);
    let mut last_note = String::new();
    let mut last_http: Option<HttpResult> = None;
    for (ip, slot) in live.iter().copied().zip(http_slots) {
        // Unverified — Open-эквивалент по транспорту (анализ-путь): подмена
        // DNS сработала, но страница — оболочка (заметка substitution_note).
        let Some((http, cert)) = slot else { continue }; // бюджет кончился — адрес не проверен
        if matches!(http, HttpResult::Ok(_) | HttpResult::Unverified) {
            return DnsSubstitution {
                service: service.to_string(),
                resolved: display,
                working_ip: Some(ip.to_string()),
                http_note: with_cert(
                    format!("HTTPS через {}: {}", ip, substitution_note(&http)),
                    cert.as_ref(),
                ),
                http_ok: true,
                http: Some(http),
            };
        }
        if last_note.is_empty() {
            last_note = with_cert(
                format!("HTTPS через {}: {}", ip, substitution_note(&http)),
                cert.as_ref(),
            );
            last_http = Some(http);
        }
    }

    DnsSubstitution {
        service: service.to_string(),
        resolved: display,
        working_ip: Some(first.to_string()),
        http_note: if last_note.is_empty() {
            // Все HTTPS-пробы не уложились в бюджет — не выдаём пустоту за факт.
            "HTTPS не проверен: не хватило бюджета окна".to_string()
        } else {
            last_note
        },
        http_ok: false,
        http: last_http,
    }
}

/// Человекочитаемый текст результата HTTP-пробы. Публичный SSOT формулировок:
/// dns_pick переиспользует его же в заметках проб (одни слова — один смысл).
pub fn substitution_note(r: &HttpResult) -> String {
    match r {
        HttpResult::Ok(code) => format!("HTTP {}", code),
        HttpResult::BlockPage => "страница блокировки".to_string(),
        HttpResult::Forbidden(code) => format!("отказ сервера HTTP {}", code),
        HttpResult::ServiceRestrict => {
            "страница отдалась, но сервис сообщает об ограничении (регион)".to_string()
        }
        HttpResult::Unverified => {
            "страница без видимого контента (JS-оболочка) — доступность после входа не подтверждена"
                .to_string()
        }
        HttpResult::Tls => "TLS сломан".to_string(),
        HttpResult::BadCert => "SSL-сертификат невалиден".to_string(),
        HttpResult::Rst => "RST — TCP:443 открыт, но HTTPS рвётся (DPI по SNI)".to_string(),
        HttpResult::Timeout => "таймаут".to_string(),
        HttpResult::Dns => "DNS-ошибка".to_string(),
        HttpResult::Other(m) => m.clone(),
    }
}

/// Готовые строки для файла hosts по проверенному адресу. Пустой список
/// означает «адреса нет, писать нечего» — вызывающий код обязан это учесть.
/// Адрес отдаётся только если сайт через него реально открылся (HTTP Ok):
/// hosts для адреса с отказом/RST — ложь.
pub fn hosts_entries(probe: &DomainProbe) -> Vec<String> {
    let ip = match (probe.working_ip_source, &probe.working_http) {
        (Some(IpSource::Doh), Some(HttpResult::Ok(_))) => probe.working_ip.as_deref(),
        _ => None,
    };
    hosts_lines(&probe.host, ip)
}

/// Факт о записи в системном hosts для анализируемого домена: закреплённый IP
/// и результат HTTPS-пробы через него. Мотивация (кейс 30.10.26): пробы анализа
/// резолвят DNS мимо hosts (trust-dns по nameserver'ам), а браузер юзера — ПО
/// hosts; закреплённый и умерший IP был невидим анализу, хотя именно он ломал
/// сайт («прописали IP — он умер»).
#[derive(Debug, Clone, PartialEq)]
pub struct HostsPin {
    pub domain: String,
    pub ip: String,
    pub http: HttpResult,
    /// Запись помечена меткой приложения (`# ProxyHydra`, старые `# DPI_GUI`
    /// тоже наши). Только такие умеет удалять чистильщик
    /// `hosts::remove_hosts_entry`; ручные он не трогает —
    /// от этого флага зависит честность «найденного решения».
    pub dpi_gui: bool,
}

/// Сломана ли запись hosts для юзера: «сайт через запись не открывается».
/// Единый критерий для отчёта и решения (SSOT): любой ответ кроме живого
/// HTTP — запись не работает (RST/таймаут — адрес мёртв; отказ/страница
/// блокировки — адрес жив, но сайт через него не открыть).
pub fn hosts_pin_is_broken(http: &HttpResult) -> bool {
    // Unverified — транспортно живая запись (Open-эквивалент): адрес отвечает
    // живой страницей, но доступность после входа не подтверждена. Считать
    // её «МЁРТВОЙ» — ложь в отчёте о закреплениях.
    !matches!(http, HttpResult::Ok(_) | HttpResult::Unverified)
}

/// Пробы закреплённых в hosts адресов домена (IP берутся из hosts-карты
/// `hosts::load_hosts_map`). Проба та же, что у кнопки «В hosts + тест»
/// ([`probe_https_by_ip`]): соединение по IP с SNI домена.
pub fn probe_hosts_pins(host: &str, ips: &[String]) -> Result<Vec<HostsPin>, String> {
    // Метка приложения решает, сможет ли чистильщик удалить запись: ручные
    // строки он не трогает (hosts::remove_hosts_entry). Ошибка чтения hosts
    // честно проваливается наверх, а не превращает все записи в «ручные».
    let marked = crate::hosts::dpi_gui_mapped_ips(host)?;
    Ok(ips.iter()
        .map(|ip| {
            let http = match ip.parse::<std::net::IpAddr>() {
                Ok(addr) => probe_https_by_ip(host, addr),
                Err(_) => HttpResult::Other(format!("«{}» — не похоже на IP-адрес", ip)),
            };
            HostsPin {
                domain: host.to_string(),
                ip: ip.clone(),
                http,
                dpi_gui: marked.contains(ip),
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// with_cert (PRP 11.11.26): без щупа заметка не меняется (не выдумываем
    /// факты), с щупом — issuer/CN/SANs в квадратных скобках.
    #[test]
    fn with_cert_appends_issuer_details_and_none_keeps_base() {
        let base = "HTTPS через 142.250.1.1: SSL-сертификат невалиден".to_string();
        assert_eq!(with_cert(base.clone(), None), base);
        let cert = CertInfo {
            issuer_cn: "WR2".into(),
            issuer_o: "Google Trust Services".into(),
            subject_cn: "*.googlevideo.com".into(),
            sans: vec!["*.googlevideo.com".into()],
        };
        let s = with_cert(base, Some(&cert));
        assert!(
            s.contains("SSL-сертификат невалиден [issuer=\"Google Trust Services (WR2)\""),
            "got: {s}"
        );
        assert!(s.contains("sans=\"*.googlevideo.com\""), "got: {s}");
    }

    /// Параллельный разбор подмены DNS сохраняет исходный порядок сервисов
    /// (поток на сервис, сбор по индексам) — инцидент 09.11.26.
    #[test]
    fn dns_substitutions_from_keeps_service_order() {
        let answers = DohAnswers {
            answers: vec![
                crate::diagnostics_probe::DohAnswer {
                    service: "aaa-first.test".into(),
                    ips: vec!["127.0.0.1".parse().unwrap()],
                    error: None,
                },
                crate::diagnostics_probe::DohAnswer {
                    service: "bbb-second.test".into(),
                    ips: vec!["127.0.0.2".parse().unwrap()],
                    error: None,
                },
                crate::diagnostics_probe::DohAnswer {
                    service: "ccc-third.test".into(),
                    error: Some("таймаут".into()),
                    ips: vec![],
                },
            ],
            ..Default::default()
        };
        let subs = dns_substitutions_from(
            "example.test",
            &answers,
            false,
            StageBudget::new(Duration::from_secs(60)),
        );
        let names: Vec<&str> = subs.iter().map(|s| s.service.as_str()).collect();
        assert_eq!(
            names,
            vec!["aaa-first.test", "bbb-second.test", "ccc-third.test"]
        );
    }

    /// Исчерпанный бюджет: «настоящие» сервисы получают честную пометку
    /// «не проверено», а чистый шлюз-only вердикт (он не сетевой) сохраняется.
    #[test]
    fn dns_substitutions_from_marks_budget_exhausted() {
        let gw_ip: IpAddr = "203.0.113.1".parse().unwrap();
        let answers = DohAnswers {
            answers: vec![
                crate::diagnostics_probe::DohAnswer {
                    service: "gateway.test".into(),
                    ips: vec![gw_ip],
                    error: None,
                },
                crate::diagnostics_probe::DohAnswer {
                    service: "real.test".into(),
                    ips: vec!["203.0.113.10".parse().unwrap()],
                    error: None,
                },
            ],
            own_ips: vec![("gateway.test".to_string(), vec![gw_ip])],
            ..Default::default()
        };
        // Бюджет, исчерпанный ДО старта разбора.
        let dead = StageBudget::new(Duration::ZERO);
        assert!(dead.stopped());
        let subs = dns_substitutions_from("example.test", &answers, true, dead);

        assert_eq!(subs.len(), 2);
        // Шлюз-only: чистый вердикт без сети остаётся.
        assert_eq!(subs[0].service, "gateway.test");
        assert!(subs[0].http_note.contains("адрес-шлюз"));
        // Настоящий сервис: никакой выдумки — только честная пометка.
        assert_eq!(subs[1].service, "real.test");
        assert_eq!(subs[1].working_ip, None);
        assert!(!subs[1].http_ok);
        assert!(subs[1].http_note.contains("не проверено"));
        assert!(subs[1].http_note.contains("бюджета"));
    }

    /// Merged-ответы (объединение двух фаз DoH-резолва: без обхода и с обходом)
    /// не теряют сервисы, ответившие только в одной фазе: разбор подмены DNS
    /// идёт по ВСЕМ сервисам merged, у каждого — честная пометка при пустом
    /// бюджете, типизированной пробы нет (HTTPS не состоялась).
    #[test]
    fn dns_substitutions_from_merged_answers_keeps_both_phases() {
        // merge_doh_answers: «a» жил только без обхода, «b» — только с обходом.
        let off = crate::diagnostics_probe::DohAnswers {
            answers: vec![crate::diagnostics_probe::DohAnswer {
                service: "a-off.test".into(),
                ips: vec!["203.0.113.20".parse().unwrap()],
                error: None,
            }],
            ..Default::default()
        };
        let on = crate::diagnostics_probe::DohAnswers {
            answers: vec![crate::diagnostics_probe::DohAnswer {
                service: "b-on.test".into(),
                ips: vec!["203.0.113.21".parse().unwrap()],
                error: None,
            }],
            ..Default::default()
        };
        let merged = crate::diagnostics_probe::merge_doh_answers(&off, &on);
        assert_eq!(merged.answers.len(), 2, "ни один сервис фаз не теряется");

        // Пустой бюджет — разбор без сети, все строки с честной пометкой.
        let dead = StageBudget::new(Duration::ZERO);
        let subs = dns_substitutions_from("example.test", &merged, true, dead);
        let names: Vec<&str> = subs.iter().map(|s| s.service.as_str()).collect();
        assert_eq!(names, vec!["a-off.test", "b-on.test"]);
        for s in &subs {
            assert!(!s.http_ok);
            assert!(s.http_note.contains("не проверено"), "{}", s.http_note);
            assert!(s.http.is_none(), "HTTPS не состоялась — типизированного результата нет");
        }
    }

    /// Детектор JS-оболочки: у SPA-оболочки видимого текста — десятки байт,
    /// у контентной страницы — сотни и больше (порог UNVERIFIED_MIN_VISIBLE;
    /// замер 08.11.26: aistudio=36, google=827, github=6800).
    #[test]
    fn visible_text_len_distinguishes_shell_from_content() {
        // Контентная страница: весь текст вне тегов виден.
        let content = format!(
            "<html><body><p>Добро пожаловать на наш сайт — {}</p></body></html>",
            "т".repeat(300)
        );
        assert!(visible_text_len(&content) >= UNVERIFIED_MIN_VISIBLE);
        // SPA-оболочка: десятки килобайт JS/CSS, видимого текста почти нет.
        let shell = format!(
            "<html><head><script>var x=\"{}\";</script><style>body{{color:red}}</style></head><body><div id=\"root\"></div><script>boot();</script></body></html>",
            "a".repeat(60000)
        );
        assert!(visible_text_len(&shell) < UNVERIFIED_MIN_VISIBLE);
        // Содержимое script/style не считается даже в кириллице.
        let cyr = format!("<script>/* {} */</script>", "я".repeat(500));
        assert_eq!(visible_text_len(&cyr), 0);
    }

    /// Регистр тегов не важен (lowercase делает детектор), кириллица в
    /// видимом тексте считается по байтам UTF-8: «Привет, мир!» = 20 байт.
    #[test]
    fn visible_text_len_handles_case_and_cyrillic() {
        let page = "<SCRIPT>var x=1;</SCRIPT><P>Привет, мир!</P>";
        let len = visible_text_len(page);
        assert!(len > 0 && len < 30, "visible={}", len);
        assert_eq!(visible_text_len(""), 0);
    }

    #[test]
    fn registrable_domain_ignores_www_and_case() {
        assert_eq!(registrable_domain("www.nnmclub.to"), "nnmclub.to");
        assert_eq!(registrable_domain("NNMClub.TO"), "nnmclub.to");
        // A block page lives in a different registrable domain — that is the signal.
        assert_ne!(
            registrable_domain("nnmclub.to"),
            registrable_domain("lawfilter.ertelecom.ru")
        );
    }

    /// Системный DNS вернул отравленный адрес, DoH — настоящий: это подмена.
    #[test]
    fn disjoint_system_and_doh_is_spoofing() {
        let mut dns = DnsInfo::new();
        dns.system = vec!["188.186.154.88".parse().unwrap()];
        let doh: Vec<IpAddr> = vec!["104.21.95.93".parse().unwrap(), "172.67.144.20".parse().unwrap()];
        let s = detect_udp_spoofing(&dns, &doh);
        let text = s.expect("расхождение обязано быть замечено");
        assert!(text.contains("188.186.154.88"), "{}", text);
    }

    /// Пересечение адресов — норма для крупных CDN, цензура тут ни при чём.
    #[test]
    fn overlapping_system_and_doh_is_not_spoofing() {
        let mut dns = DnsInfo::new();
        dns.system = vec!["104.21.95.93".parse().unwrap()];
        let doh: Vec<IpAddr> = vec![
            "104.21.95.93".parse().unwrap(),
            "172.67.144.20".parse().unwrap(),
        ];
        assert!(detect_udp_spoofing(&dns, &doh).is_none());
    }

    /// DoH недоступен — это не «цензуры нет» и не «подмена доказана».
    #[test]
    fn empty_doh_gives_no_spoof_claim() {
        let mut dns = DnsInfo::new();
        dns.system = vec!["1.2.3.4".parse().unwrap()];
        assert!(detect_udp_spoofing(&dns, &[]).is_none());
    }

    #[test]
    fn empty_system_dns_with_doh_answers_is_spoofing() {
        let dns = DnsInfo::new();
        let doh: Vec<IpAddr> = vec!["1.2.3.4".parse().unwrap()];
        assert!(detect_udp_spoofing(&dns, &doh).is_some());
    }

    #[test]
    fn dedup_ips_removes_repeats() {
        let ips = dedup_ips(
            vec![
                "1.2.3.4".parse().unwrap(),
                "1.2.3.4".parse().unwrap(),
                "5.6.7.8".parse().unwrap(),
            ]
            .into_iter(),
        );
        assert_eq!(ips, vec!["1.2.3.4".to_string(), "5.6.7.8".to_string()]);
    }

    /// Кейс openrouter.ai: адрес dns.comss.one (80.74.30.162) уходит в шлюзы,
    /// адреса сайта остаются в основном списке.
    #[test]
    fn split_doh_ips_separates_gateway_from_site() {
        let doh_addrs: Vec<IpAddr> = vec![
            "80.74.30.162".parse().unwrap(),
            "104.18.2.115".parse().unwrap(),
            "80.74.30.162".parse().unwrap(), // дубль шлюза
        ];
        let primary = vec!["104.18.3.115".to_string()];
        let owner = |ip: &IpAddr| {
            if ip.to_string() == "80.74.30.162" {
                Some("dns.comss.one".to_string())
            } else {
                None
            }
        };
        let (site, gateways) = split_doh_ips(&doh_addrs, &primary, &owner);
        assert_eq!(site, vec!["104.18.2.115".to_string()]);
        assert_eq!(
            gateways,
            vec![("80.74.30.162".to_string(), "dns.comss.one".to_string())],
            "дубль шлюза не дублируется"
        );
    }

    /// Шлюз, совпавший с системным адресом, не дублируется отдельной строкой:
    /// он уже показан в списке системных.
    #[test]
    fn split_doh_ips_gateway_matching_system_is_not_duplicated() {
        let doh_addrs: Vec<IpAddr> = vec!["80.74.30.162".parse().unwrap()];
        let primary = vec!["80.74.30.162".to_string()];
        let owner =
            |ip: &IpAddr| (ip.to_string() == "80.74.30.162").then(|| "dns.comss.one".to_string());
        let (site, gateways) = split_doh_ips(&doh_addrs, &primary, &owner);
        assert!(site.is_empty());
        assert!(gateways.is_empty());
    }

    /// Реальный пользовательский случай целиком: системный DNS отравлен, DoH
    /// вернул рабочий адрес, в отчёте нет вранья.
    #[test]
    fn poisoned_case_reports_hosts_lines_from_doh() {
        let dns = DnsInfo {
            system: vec!["188.186.154.88".parse().unwrap()],
            ..DnsInfo::new()
        };
        let probe = DomainProbe {
            host: "nnmclub.to".to_string(),
            dns,
            primary_ips: vec!["188.186.154.88".to_string()],
            doh_ips: vec!["104.21.95.93".to_string()],
            doh_gateway_ips: vec![],
            doh_ip_services: vec![(
                "104.21.95.93".to_string(),
                vec!["dns.comss.one".to_string()],
            )],
            working_ip: Some("104.21.95.93".to_string()),
            working_ip_source: Some(IpSource::Doh),
            working_http: Some(HttpResult::Ok(200)),
            http_note: "HTTPS через 104.21.95.93: HTTP 200".to_string(),
            verdict: Verdict::Open,
            www_host: Some("www.nnmclub.to".to_string()),
            www_ips: vec![],
            www_url: None,
            isp_redirect: None,
            dns_spoofed: Some("системный DNS вернул 188.186.154.88, DoH-резолверы — 104.21.95.93 (пересечений нет)".to_string()),
            geo_dns_note: None,
            doh_failures: vec!["dns.dns-ai.ru: HTTP 505".to_string()],
            big_ch_dropped: None,
            big_ch_working_ip: None,
            diagnosis: None,
        };
        assert_eq!(
            hosts_entries(&probe),
            vec![
                "104.21.95.93 nnmclub.to".to_string(),
                "104.21.95.93 www.nnmclub.to".to_string()
            ]
        );
    }

    /// Адрес из системного DNS при доказанной подмене писать в hosts нельзя:
    /// он принадлежит чужому серверу.
    #[test]
    fn hosts_entries_never_uses_system_dns_ip() {
        let probe = DomainProbe {
            host: "example.com".to_string(),
            dns: DnsInfo::new(),
            primary_ips: vec!["188.186.154.88".to_string()],
            doh_ips: vec![],
            doh_gateway_ips: vec![],
            doh_ip_services: vec![],
            working_ip: Some("188.186.154.88".to_string()),
            working_ip_source: Some(IpSource::SystemDns),
            working_http: Some(HttpResult::BadCert),
            http_note: "HTTPS через 188.186.154.88: SSL-сертификат невалиден".to_string(),
            verdict: Verdict::DnsBlocked,
            www_host: None,
            www_ips: vec![],
            www_url: None,
            isp_redirect: None,
            dns_spoofed: Some("расхождение".to_string()),
            geo_dns_note: None,
            doh_failures: vec![],
            big_ch_dropped: None,
            big_ch_working_ip: None,
            diagnosis: None,
        };
        assert!(hosts_entries(&probe).is_empty());
    }

    /// GeoDNS-арбитраж (кейс cdn-zcode.z.ai 28.10.26): расхождение наборов
    /// системного DNS и DoH при валидном сертификате на системном адресе —
    /// НЕ подмена. Все ветки — на синтетических данных, без сети.
    #[test]
    fn geo_dns_arbitration_requires_valid_cert_proof() {
        let reason = Some(
            "системный DNS вернул 1.1.1.1, DoH-резолверы — 2.2.2.2 (пересечений нет)".to_string(),
        );
        let no_alt = |_host: &str, _ips: &[String]| false;

        // Расхождения нет — арбитраж ничего не меняет и альтернативу не пробует.
        let called = std::cell::Cell::new(false);
        let (spoofed, note) = arbitrate_geo_dns_with(
            "cdn.example.com",
            None,
            &ProbeOutcome::dead("нет пробы".to_string()),
            &[],
            &|_, _| {
                called.set(true);
                true
            },
        );
        assert!(spoofed.is_none() && note.is_none() && !called.get());

        // Системный канал уже ответил поверх валидного сертификата (голый 403
        // CDN-эджа): GeoDNS доказан, альтернативная проба не требуется.
        let sys = ProbeOutcome {
            tcp_ok: true,
            ip: Some("47.246.2.186".to_string()),
            http: Some(HttpResult::Forbidden(403)),
            note: String::new(),
            any_reset: false,
        };
        let called = std::cell::Cell::new(false);
        let (spoofed, note) = arbitrate_geo_dns_with(
            "cdn.example.com",
            reason.clone(),
            &sys,
            &["47.246.2.186".to_string()],
            &|_, _| {
                called.set(true);
                false
            },
        );
        assert!(!called.get(), "сертификат уже доказан первой пробой");
        assert!(spoofed.is_none());
        assert!(note.as_deref().unwrap().contains("GeoDNS"), "{}", note.unwrap());

        // Первая проба неубедительна (RST на первом эдже), но другой системный
        // адрес отдал валидный сертификат — расхождение легитимно.
        let sys_rst = ProbeOutcome {
            tcp_ok: true,
            ip: Some("43.109.100.192".to_string()),
            http: Some(HttpResult::Rst),
            note: String::new(),
            any_reset: true,
        };
        let (spoofed, note) = arbitrate_geo_dns_with(
            "cdn.example.com",
            reason.clone(),
            &sys_rst,
            &["43.109.100.192".to_string(), "47.246.2.186".to_string()],
            &|_, _| true,
        );
        assert!(spoofed.is_none() && note.is_some());

        // Доказательств GeoDNS нет (ни один системный адрес не отвечает
        // валидным сертификатом) — расхождение остаётся подозрением на подмену.
        let (spoofed, note) =
            arbitrate_geo_dns_with("poisoned.example.com", reason, &sys_rst, &["6.6.6.6".to_string()], &no_alt);
        assert!(spoofed.is_some() && note.is_none());
    }

    /// Ответ, возможный только поверх валидного сертификата, и ответы,
    /// сертификат не доказывающие (классификация reqwest-ошибок — SSOT
    /// classify_err_text: сертификатные уходят в BadCert).
    #[test]
    fn served_over_valid_cert_truth_table() {
        assert!(served_over_valid_cert(&HttpResult::Ok(200)));
        assert!(served_over_valid_cert(&HttpResult::Ok(302)));
        assert!(served_over_valid_cert(&HttpResult::Forbidden(403)));
        assert!(served_over_valid_cert(&HttpResult::BlockPage));
        assert!(served_over_valid_cert(&HttpResult::ServiceRestrict));
        assert!(!served_over_valid_cert(&HttpResult::BadCert));
        assert!(!served_over_valid_cert(&HttpResult::Rst));
        assert!(!served_over_valid_cert(&HttpResult::Tls));
        assert!(!served_over_valid_cert(&HttpResult::Timeout));
        assert!(!served_over_valid_cert(&HttpResult::Dns));
        assert!(!served_over_valid_cert(&HttpResult::Other("x".into())));
    }

    #[test]
    #[ignore = "requires network"]
    fn live_probe_google() {
        let p = probe_domain("google.com");
        assert_eq!(p.verdict, Verdict::Open, "probe: {:?}", p);
    }

    /// Кейс cdn-zcode.z.ai (28.10.26): GeoDNS/GSLB-домен Alibaba CDN. Системный
    /// DNS и DoH отдают РАЗНЫЕ наборы эджей, но все легитимные (валидный
    /// сертификат *.z.ai). Вердикт не имеет права быть DnsBlocked: расхождение
    /// наборов на GSLB — норма, а не подмена. Запуск:
    /// `cargo test live_probe_geodns -- --ignored --nocapture`.
    #[test]
    #[ignore = "requires network"]
    fn live_probe_geodns_cdn_zcode() {
        let p = probe_domain("cdn-zcode.z.ai");
        println!("verdict: {:?}", p.verdict);
        println!("system ips: {:?}", p.primary_ips);
        println!("doh ips: {:?}", p.doh_ips);
        println!("spoofed: {:?}", p.dns_spoofed);
        println!("geo note: {}", p.geo_dns_note.is_some());
        assert!(
            !matches!(p.verdict, Verdict::DnsBlocked),
            "GeoDNS-домен нельзя звать подменой DNS: {:?}",
            p
        );
        // Если наборы и сейчас не пересекаются, арбитраж обязан оставить
        // обоснование GeoDNS и НЕ помечать системный DNS подменённым.
        let doh: std::collections::HashSet<&String> = p.doh_ips.iter().collect();
        let sys: std::collections::HashSet<&String> = p.primary_ips.iter().collect();
        if !doh.is_empty() && !sys.is_empty() && doh.is_disjoint(&sys) {
            assert!(p.geo_dns_note.is_some(), "расхождение без арбитража: {:?}", p);
            assert!(p.dns_spoofed.is_none(), "{:?}", p);
        }
    }

    /// Проверка на реальной сети: домен из известного случая отравления DNS.
    /// Запускается вручную: `cargo test live_probe_poisoned -- --ignored`.
    #[test]
    #[ignore = "requires network"]
    fn live_probe_poisoned_domain() {
        let p = probe_domain("nnmclub.to");
        println!("verdict: {:?}", p.verdict);
        println!("system ips: {:?}", p.primary_ips);
        println!("doh ips: {:?}", p.doh_ips);
        println!("spoofed: {:?}", p.dns_spoofed);
        println!("working: {:?} via {:?}", p.working_ip, p.working_ip_source);
        println!("doh failures: {:?}", p.doh_failures);
        // На этой машине системный DNS отдаёт подменённый адрес, поэтому
        // либо вердикт Open (сайт открылся по DoH-адресу), либо DnsBlocked.
        assert!(
            matches!(p.verdict, Verdict::Open | Verdict::DnsBlocked),
            "неожиданный вердикт: {:?}",
            p
        );
    }

    /// Живой замер скачальных rr*-хостов googlevideo (кейс yt-dlp 11.11.26:
    /// фрагменты 0-13 скачались за ~10-20 с, поток стабильно умирал на
    /// фрагменте 13/14 у двух разных CDN-хостов). Замеряем СЛОЙ СОЕДИНЕНИЯ
    /// (системный DNS + TCP + TLS + ответ края) в текущем состоянии сети
    /// (как есть: при включённом winws проба идёт через desync) — mid-flow
    /// порог этим тестом не воспроизводится. Ассерты структурные.
    #[test]
    #[ignore = "requires network"]
    fn live_probe_googlevideo_rr_hosts() {
        use std::net::ToSocketAddrs;
        let hosts = [
            "rr8---sn-xguxaxjvh-bvwe.googlevideo.com",
            "rr3---sn-ixh7yn7e.googlevideo.com",
        ];
        for host in hosts {
            let mut ips: Vec<IpAddr> = (host, 443u16)
                .to_socket_addrs()
                .expect("системный DNS обязан резолвить rr*-хост — yt-dlp резолвит им же")
                .map(|a| a.ip())
                .collect();
            ips.sort();
            ips.dedup();
            eprintln!("[live-rr] {host}: системный DNS -> {} адресов", ips.len());
            assert!(!ips.is_empty(), "{host}: системный DNS не дал адресов");
            for ip in ips.into_iter().take(4) {
                let (res, cert) = http_via_ip_with_cert(host, ip, 443);
                eprintln!("[live-rr] {host} через {ip}: {res:?} cert={cert:?}");
            }
        }
    }

    /// Сколько реально отвечают DoH-сервисы из списка — проверка самого списка,
    /// чтобы молча отвалившийся резолвер не остался в коде навсегда.
    #[test]
    #[ignore = "requires network"]
    fn live_doh_resolvers_availability() {
        let answers = resolve_doh_all("example.com");
        for a in &answers.answers {
            println!(
                "{}: {} {:?}",
                a.service,
                a.ips.len(),
                a.error.as_deref().unwrap_or("ok")
            );
        }
        assert!(!answers.all_ips().is_empty(), "ни один DoH не ответил");
    }
}