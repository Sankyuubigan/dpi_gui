use std::net::IpAddr;
use std::path::PathBuf;

use crate::analyzer_probe::Classification;
use crate::bypass_lists;
use crate::diagnostics_probe::{DnsState, HttpResult};
use crate::site_probe::{self, IpSource};
use crate::site_verdict::Verdict as SiteVerdict;

/// Дополнительная информация для отчёта, не связанная с классификацией доменов.
pub struct ReportMeta {
    pub target_url: String,
    pub discovered: Vec<String>,
    pub bypass_on: bool,
    /// Обход был временно выключен для повторной пробы (двухфазный анализ).
    pub bypass_toggled: bool,
    /// Сообщение о результате авто-восстановления обхода после анализа (если было).
    pub restore_note: Option<String>,
    /// В браузере фиксировались обрывы (LoadingFailed) — возможен трафик по IP/WebSocket.
    pub had_browser_failures: bool,
    /// Диагностика главного домена (DNS/рабочий IP/первопричина).
    pub main_probe: Option<site_probe::DomainProbe>,
    /// Автопроверка «подмены DNS» для главного домена (пусто, если сайт открывается).
    pub main_dns_sub: Vec<site_probe::DnsSubstitution>,
    /// Та же проверка С ВКЛЮЧЁННЫМ обходом (фаза ON): DoH-сервисы резолвятся
    /// и в чистом окне, и с обходом (РКН блокирует сами DoH — без обхода часть
    /// списка горит таймаутами), подмена идёт по merged-ответам. Пусто, если
    /// сайт открывается, вердикт GeoBlocked/ServiceRestricted или обход не
    /// включался.
    pub main_dns_sub_on: Vec<site_probe::DnsSubstitution>,
    /// Проверка подмены DNS для доменов из списка «не резолвится» (до 5).
    pub dns_fail_sub: Vec<(String, Vec<site_probe::DnsSubstitution>)>,
    /// Разбор первопричины недоступности главного домена: разновидность 403,
    /// транспорт-блок цензором + скан CIDR Cloudflare (Заполнен, когда сайт
    /// не открывается: см. `ip_range_scan::block_diagnose`).
    pub block_scan: Option<crate::ip_range_scan::BlockScanReport>,
    /// Загруженные домены списков обхода. SSOT: один `load_bypass_domains`
    /// на анализ (в `analyzer.rs`), и отчёт, и решение потребляют эту карту —
    /// иначе они расходились (кейс vercel 27.10.26: отчёт печатал «уже покрыт»,
    /// а итог звал «добавить в обход»).
    pub bypass_map: bypass_lists::BypassMap,
    /// Эффективные списки ИСКЛЮЧЕНИЙ (юзерский list-exclude.txt + дефолтный
    /// default-exclude.txt). SSOT: одна загрузка на анализ. Решение (decide)
    /// не советует покрытые исключениями ни в обход (в winws исключения
    /// проверяются раньше include-листов — nfq/hostlist.c), ни повторно
    /// в исключения.
    pub exclude_set: std::collections::HashSet<String>,
    /// Записи ТОЛЬКО юзерского списка исключений (list-exclude.txt, без
    /// дефолтного default-exclude.txt). SSOT: одна загрузка на анализ.
    /// Решение (decide) советует удалять из исключений только то, что
    /// реально есть в редактируемом файле: дефолтный перегенерируется при
    /// каждом старте, удалять из него бессмысленно (инцидент 31.10.26).
    pub user_exclude_entries: std::collections::HashSet<String>,
    /// Записи системного hosts для главного домена и результат HTTPS-пробы
    /// через каждый закреплённый IP (кейс 30.10.26: прописали IP — он умер,
    /// а анализ этого не видел: резолвит мимо hosts, браузер — по hosts).
    pub hosts_pins: Vec<site_probe::HostsPin>,
    /// Контрольная проба главного домена С включённым обходом (кейс Patreon
    /// 01.11.26): фактовые пробы идут в чистом окне и честно видят RST (DPI),
    /// а отказ самого сайта (гео-блок/WAF, у Cloudflare — ошибка 1009)
    /// проявляется только с обходом — как в браузере юзера. None — проба не
    /// выполнялась (обход не включался / нет настоящего DoH-адреса / вердикт
    /// GeoBlocked|ServiceRestricted уже получен в чистом окне).
    pub bypass_on_http: Option<(IpAddr, HttpResult)>,
}

/// Путь к пользовательскому general-листу (для подсказок «добавьте в обход»).
fn general_list_path() -> String {
    crate::config::get_app_dir()
        .join("lists")
        .join("list-general.txt")
        .to_string_lossy()
        .replace("\\", "/")
}

fn is_builtin(p: &PathBuf) -> bool {
    // Дефолтные (системные) списки живут в lists/defaults/ — их нельзя
    // советовать редактировать юзеру.
    p.to_string_lossy().replace("\\", "/").contains("defaults/")
}

/// Имя главного домена из пробы (для заголовков секций).
impl ReportMeta {
    pub fn main_host_name(&self) -> String {
        self.main_probe
            .as_ref()
            .map(|p| p.host.clone())
            .unwrap_or_default()
    }
}

/// Адреса главного домена, которые разрешаются и так (системный DNS + DoH
/// главного пробника). hosts-пин такого адреса ничего не добавляет: имя уже
/// резолвится в тот же узел, проблема — в достижимости, а не в имени
/// (инцидент 12.11.26: анализ продал hosts-пин GGC-узла googlevideo, который
/// DNS отдаёт и сейчас; concurrent-проба через него же была «таймаут»).
/// SSOT для решения («Починить сайт») и отчёта — иначе они расходились бы.
pub fn already_resolvable_ips(meta: &ReportMeta) -> Vec<String> {
    let Some(p) = &meta.main_probe else {
        return Vec::new();
    };
    p.primary_ips
        .iter()
        .chain(p.doh_ips.iter())
        .cloned()
        .collect()
}

pub fn build_report(meta: &ReportMeta, c: &Classification) -> String {
    let mut log = String::new();
    log.push_str(&format!("=== АНАЛИЗ ДОМЕНОВ: {} ===\n\n", meta.target_url));

    // Диагноз идёт ПЕРВЫМ: пользователь должен сразу понять причину, а не
    // продираться через детали, чтобы её найти.
    write_diagnosis(&mut log, meta, c);

    // Факты по главному домену (DNS, IP, матрица проб).
    write_main_domain(&mut log, meta);

    // Закреплённые в hosts адреса главного домена и живость каждого — факт,
    // который раньше был невидим анализу (браузер ходит по hosts мимо DNS).
    write_hosts_pins(&mut log, meta);

    // Автопроверка подмены DNS — если обычный DNS отравлен и сайт не открывается.
    write_dns_substitution(&mut log, meta);

    // Разбор блока сервера/IP/CDN главного домена (403-разновидности, скан CIDR).
    write_block_scan(&mut log, meta);

    log.push_str(&format!(
        "Обход (winws) активен: {}\n",
        if meta.bypass_on { "ДА" } else { "НЕТ" }
    ));
    if !meta.bypass_on {
        log.push_str("⚠️ Обход ВЫКЛЮЧЕН. Чтобы найти домены, которые ломает обход, ВКЛЮЧИТЕ профиль обхода и запустите анализ снова.\n");
    }
    if meta.bypass_toggled {
        log.push_str("ℹ️ Обход был временно выключен для повторной проверки (сравнение «с обходом / без обхода»).\n");
    }
    if let Some(note) = &meta.restore_note {
        log.push_str(&format!("{}\n", note));
    }
    log.push_str(&format!("🔎 Обнаружено доменов: {}\n\n", meta.discovered.len()));

    // === Домены, которые НУЖНО добавить в обход (general-лист) ===
    write_need_bypass(&mut log, meta, c);

    // === Домены, которые ЛОМАЕТ обход (в исключения) ===
    write_bypass_breaks(&mut log, meta, c);

    // === Домены, недоступные при выключенном обходе (причина не установлена) ===
    write_broken(&mut log, meta, c);

    // === Домены сайта, уже внесённые в обход ===
    write_already_in_bypass(&mut log, meta, c);

    // === Возможно заблокированы на уровне РФ (DNS) ===
    if !c.dns_fail.is_empty() {
        log.push_str("⚠️ ВОЗМОЖНО ЗАБЛОКИРОВАНЫ НА УРОВНЕ РФ (ошибка DNS):\n");
        for h in &c.dns_fail {
            log.push_str(&format!("  - {}\n", h));
        }
        if !meta.dns_fail_sub.is_empty() {
            log.push_str("  Проверка подмены DNS (DoH: xbox-dns.ru, geohide.ru):\n");
            for (h, subs) in &meta.dns_fail_sub {
                let ok = subs.iter().find(|s| s.http_ok);
                match ok {
                    Some(s) => log.push_str(&format!(
                        "    {} → подмена через {} нашла КАНДИДАТА (IP {} отвечает на TCP:443, HTTPS не проверен — гарантии, что сайт откроется, нет)\n",
                        h,
                        s.service,
                        s.working_ip.as_ref().unwrap_or(&"-".to_string())
                    )),
                    None => log.push_str(&format!(
                        "    {} → подмена IP не нашла (домен реально не резолвится)\n",
                        h
                    )),
                }
            }
        }
        log.push('\n');
    }

    log.push_str(&format!(
        "✅ Доступные (не требуют исключений): {}\n\n",
        c.ok.len()
    ));

    log.push_str("📋 Полный список обнаруженных доменов:\n");
    if meta.discovered.is_empty() {
        log.push_str("  - (не удалось обнаружить ни одного домена — возможно, сайт недоступен целиком)\n");
    } else {
        for h in &meta.discovered {
            log.push_str(&format!("  - {}\n", h));
        }
    }

    // Общая заметка про трафик по голым IP / WebSocket.
    if meta.had_browser_failures && c.need_bypass.is_empty() && c.bypass_breaks.is_empty() {
        log.push_str("\nℹ️ В браузере были обрывы соединений, но домены-кандидаты не выявлены. Часть трафика сайта может идти по прямым IP-адресам или WebSocket — такой трафик обход по списку доменов (hostlist) не покрывает.\n");
    }

    log.push_str("\n💡 СОВЕТ: домены из списка 🛡️ добавьте в список обхода (general-лист). Домены из списка ❌ («ломает обход») внесите в список исключений. Домены из списка 🗑️ удаляйте из обхода только если они помечены «ЛОМАЕТ САЙТ».");

    log
}

fn write_diagnosis(log: &mut String, meta: &ReportMeta, c: &Classification) {
    let probe = match &meta.main_probe {
        Some(p) => p,
        None => return,
    };

    // АРБИТРАЖ (кейс sostav.ru): классификация доказала «сайт работает без
    // обхода, с обходом обрывается». Это первопричина для пользователя — его
    // браузер ходит С обходом. Фактовая диагностика (probe_domain), собранная
    // в чистом окне, при этом честно видит «ДОСТУПЕН» — но печатать её
    // верхней строкой значило бы сказать пользователю с включённым профилем
    // «сайт работает», что для него ложь.
    let main_broken_by_bypass = meta.bypass_on
        && c.bypass_breaks.iter().any(|(h, _)| h == &probe.host);
    if main_broken_by_bypass {
        let broken = &probe.host;
        log.push_str(&format!(
            "🚫 ВЕРОЯТНАЯ ПРИЧИНА (САЙТ ЛОМАЕТ ВКЛЮЧЁННЫЙ ОБХОД):\n"
        ));
        log.push_str(&format!(
            "  Домен «{broken}» открывается БЕЗ обхода, но с включённым профилем winws соединение обрывается.\n"
        ));
        log.push_str(
            "  DNS и сервер здесь ни при чём — текущий профиль обхода ломает этот сайт.\n",
        );
        log.push_str("\n  ✅ ЧТО СДЕЛАТЬ:\n");
        log.push_str("     • Добавьте домен в список исключений (list-exclude.txt) — кнопка «Починить сайт» ниже сделает это автоматически.\n");
        log.push_str("\n  ❌ ЧТО НЕ ПОМОЖЕТ:\n");
        log.push_str("     • Ни hosts, ни смена DNS, ни подбор IP: без обхода сайт и так открывается.\n\n");
        return;
    }

    // Если сайт открыт — короткий подтверждающий блок. Но ЧЕСТНЫЙ:
    // «доступен» означает «страница отдалась», а не «сервис работоспособен»,
    // и в отчёте обязана быть адресная таблица — за ней юзер и приходит
    // (кейс AI-студий: данные собирались, но прятались от пользователя).
    if probe.verdict == SiteVerdict::Open {
        // Фильтр «больших ClientHello» (инцидент 31.10.26, opencode): сайт
        // классически открыт, но постквантовый ClientHello (~1.7 КБ) провайдер
        // молча дропает. Печатать здесь безусловное «в порядке» — ложь: у
        // реального клиента (Bun/Node/свежий Chromium) сайт мёртв.
        if probe.big_ch_dropped == Some(true) {
            log.push_str(&format!(
                "⚠️ САЙТ «{}» ОТКРЫВАЕТСЯ ТОЛЬКО КЛАССИЧЕСКОМУ TLS-КЛИЕНТУ:\n",
                probe.host
            ));
            log.push_str("  фильтр провайдера молча дропает большие ClientHello (~1.7 КБ —\n");
            log.push_str("  постквантовые клиенты: Bun, Node 24+, свежий Chromium с X25519MLKEM768).\n");
            log.push_str("  Классическая проба проходит, а реальный клиент (opencode, CLI на\n");
            log.push_str("  Bun/Node) висит до таймаута (ECONNRESET уже после обрыва).\n");
            log.push_str("\n  ✅ ЧТО СДЕЛАТЬ:\n");
            log.push_str("     • Добавьте домен в список обхода — десинк (multisplit) раздробит\n");
            log.push_str("       большое рукопожатие, и фильтр размера перестанет срабатывать.\n");
            if let Some(ip) = &probe.big_ch_working_ip {
                log.push_str(&format!(
                    "     • Альтернатива: hosts-запись {ip} → {} — адрес проверен пробой\n       большим ClientHello, фильтр размера на него не действует.\n",
                    probe.host
                ));
            }
            log.push_str("\n  ❌ ЧТО НЕ ПОМОЖЕТ:\n");
            log.push_str("     • hosts на родной/DoH-адрес: адрес лежит в том же отфильтрованном диапазоне.\n");
            log.push_str("     • Смена DNS: дело не в DNS — пакет дропается по размеру.\n\n");
            write_address_table(log, probe);
            return;
        }
        log.push_str(&format!(
            "✅ САЙТ «{}» ДОСТУПЕН — домен и сеть в порядке ({}).\n\n",
            probe.host, probe.http_note
        ));
        write_address_table(log, probe);
        log.push_str(
            "  ℹ️ Проверено открытие самой страницы. Часть сервисов (AI-платформы, хостинги,\n  соцсети) ограничивает доступ ВНУТРИ страницы или по региону клиента — одним\n  GET-запросом это не видно. Если сайт фактически не работает при «ДОСТУПЕН» —\n  попробуйте VPN (смена исходного IP), а не смену DNS/hosts.\n\n",
        );
        return;
    }

    // КОНТРОЛЬ С ОБХОДОМ (кейс Patreon 01.11.26): чистое окно видит RST (DPI
    // режет TLS) и зовёт это DNS/DPI-блоком. Но гео-блок сайта проявляется
    // только С обходом — TLS проходит, и сервер отвечает отказом сам. Проба
    // шла в рабочем состоянии обхода, как у браузера юзера, поэтому её отказ
    // сайта — вердикт для пользователя: транспорт чинить нечего, нужен VPN.
    // BlockPage не считаем отказом сайта: маркеры в теле — страница оператора,
    // а не сервера (иная причина и иной совет).
    if let Some((ip, r)) = &meta.bypass_on_http {
        if matches!(r, HttpResult::Forbidden(_) | HttpResult::ServiceRestrict) {
            log.push_str(&format!(
                "🌍 ВЕРОЯТНАЯ ПРИЧИНА (САЙТ «{}» САМ ОГРАНИЧИВАЕТ — ГЕО-БЛОК/WAF):\n",
                probe.host
            ));
            log.push_str(&format!(
                "  Контрольная проба с включённым обходом по настоящему адресу {}: {}.\n",
                ip,
                site_probe::substitution_note(r)
            ));
            log.push_str(
                "  TLS до сайта проходит (DPI не режет), но сервер сам отвечает отказом:\n",
            );
            log.push_str(
                "  владелец запретил ваш регион/сеть источника. У Cloudflare это ошибка\n",
            );
            log.push_str("  1009 «Access denied» с Ray ID — смотрите её на странице ошибки.\n");
            log.push_str("\n  ✅ ЧТО СДЕЛАТЬ:\n");
            log.push_str(
                "     • Используйте VPN/прокси (смена исходного IP) — единственное, что\n",
            );
            log.push_str("       помогает при отказе самого сайта.\n");
            log.push_str("\n  ❌ ЧТО НЕ ПОМОЖЕТ:\n");
            log.push_str(
                "     • Смена DNS и hosts: адреса настоящие, сайт доступен — отказывает он сам.\n",
            );
            log.push_str(
                "     • Настройка профиля обхода: TLS уже проходит, дело не в цензоре.\n\n",
            );
            return;
        }
    }

    let diag = match &probe.diagnosis {
        Some(d) => d,
        None => return,
    };

    let icon = match probe.verdict {
        SiteVerdict::WwwOnly => "🌐",
        SiteVerdict::DnsBlocked => "🔒",
        SiteVerdict::IpReset => "🚫",
        SiteVerdict::TlsBroken | SiteVerdict::BadCert => "🔐",
        SiteVerdict::BlockPage => "⛔",
        SiteVerdict::GeoBlocked | SiteVerdict::ServiceRestricted => "🌍",
        _ => "⚠️",
    };

    log.push_str(&format!(
        "{} ВЕРОЯТНАЯ ПРИЧИНА ({}):\n",
        icon,
        probe.verdict.verdict_name()
    ));
    log.push_str(&format!("  {}\n", diag.probable_cause));

    // Что делать.
    if !diag.do_this.is_empty() {
        log.push_str("\n  ✅ ЧТО СДЕЛАТЬ:\n");
        for a in &diag.do_this {
            log.push_str(&format!("     • {}\n", a));
        }
    }

    // Что НЕ поможет — экономит юзеру время на бесполезные действия.
    if !diag.wont_help.is_empty() {
        log.push_str("\n  ❌ ЧТО НЕ ПОМОЖЕТ:\n");
        for a in &diag.wont_help {
            log.push_str(&format!("     • {}\n", a));
        }
    }
    log.push('\n');
}

/// Адресная таблица главного домена — печатается при ЛЮБОМ вердикте,
/// включая «Open» (кейс AI-студии: все данные собирались, но отчёт их
/// прятал). Строится ТОЛЬКО из полей `DomainProbe` — списки адресов
/// повторно не собираются (SSOT; core §2.2: молчаливое сокрытие адресов
/// запрещено).
fn write_address_table(log: &mut String, probe: &site_probe::DomainProbe) {
    log.push_str(&format!("  📊 АДРЕСНАЯ ТАБЛИЦА «{}»:\n", probe.host));

    let sys = if probe.primary_ips.is_empty() {
        "(нет)".to_string()
    } else {
        probe.primary_ips.join(", ")
    };
    log.push_str(&format!("    системный DNS (UDP:53): {}\n", sys));

    if probe.doh_ips.is_empty() {
        if !probe.doh_failures.is_empty() {
            log.push_str(
                "    через DoH: ни один сервис не ответил (причины — см. замечание выше)\n",
            );
        }
    } else if probe.doh_ip_services.is_empty() {
        // Крайний случай: адреса есть, а подписей сервисов нет — адреса всё
        // равно обязаны печататься (молчаливое сокрытие запрещено, core §2.2).
        log.push_str(&format!(
            "    через DoH: {} (сервис-источник не определён)\n",
            probe.doh_ips.join(", ")
        ));
    } else {
        for (ip, svcs) in &probe.doh_ip_services {
            match svcs.len() {
                // Адрес не нашёлся ни в одном «ответе с профилем» — не рисуем
                // пустую строку (адрес попал в doh_ips без сервиса).
                0 => log.push_str(&format!("    через DoH: {}\n", ip)),
                // Адрес отдал ТОЛЬКО один сервис, системный DNS его не знает:
                // типовой признак «обходного» DoH-шлюза (кейс AI-сервисов).
                1 => log.push_str(&format!(
                    "    через DoH: {} ← отдал только сервис «{}» (другие резолверы этот адрес не вернули): возможно, прокси-шлюз сервиса, а не адрес сайта\n",
                    ip, svcs[0]
                )),
                _ => log.push_str(&format!(
                    "    через DoH: {} (сервисы: {})\n",
                    ip,
                    svcs.join(", ")
                )),
            }
        }
    }

    // GeoDNS-арбитраж: расхождение наборов доказано легитимным (site_probe).
    // Молчание здесь читалось бы как «перехвата не было», а наборы различались.
    if let Some(note) = &probe.geo_dns_note {
        log.push_str(&format!("    ℹ️ {}\n", note));
    }

    // Рабочий адрес: тот, через который реально прошла HTTPS-проба
    // (собран в site_probe::pick_working).
    match &probe.working_ip {
        Some(ip) => {
            let src = match probe.working_ip_source {
                Some(IpSource::Doh) => "DoH",
                Some(IpSource::SystemDns) => "системный DNS",
                None => "?",
            };
            log.push_str(&format!(
                "    HTTPS-проба прошла через: {} (источник: {})\n",
                ip, src
            ));
            // Рецепт «Open»-через-одиночный-сервис: браузер получает тот же
            // маршрут, только включив этот DoH; hosts тут временное лечение.
            if probe.verdict == SiteVerdict::Open {
                let solo = probe
                    .doh_ip_services
                    .iter()
                    .filter(|(i, _)| i.as_str() == ip.as_str())
                    .find(|(_, s)| s.len() == 1);
                if let Some((_, svcs)) = solo {
                    log.push_str(&format!(
                        "    💡 Сайт открылся через адрес DoH-сервиса «{}»: чтобы браузер шёл тем же путём — включите этот DoH-сервис в браузере/Windows. Запись такого адреса в hosts сработает лишь до смены шлюза — постоянной её делать нельзя.\n",
                        svcs[0]
                    ));
                }
            }
        }
        None => log.push_str("    HTTPS-проба прошла через: не определялась\n"),
    }

    if let Some(wh) = &probe.www_host {
        if !probe.www_ips.is_empty() {
            log.push_str(&format!("    www «{}»: {}\n", wh, probe.www_ips.join(", ")));
        }
    }
    log.push('\n');
}

/// Блок «Закреплено в hosts»: записи системного hosts для главного домена и
/// результат HTTPS-пробы через каждый закреплённый IP. Печатается только при
/// наличии записей — их отсутствие норма, а не событие (молчание честно).
/// Блок обязан печататься при ЛЮБОМ вердикте: закреплённый мёртвый IP ломает
/// сайт юзера даже когда DNS-путь (который пробует анализ) открыт.
fn write_hosts_pins(log: &mut String, meta: &ReportMeta) {
    if meta.hosts_pins.is_empty() {
        return;
    }
    let host = &meta.hosts_pins[0].domain;
    log.push_str(&format!("📌 ЗАКРЕПЛЕНО В HOSTS ({}):\n", host));
    log.push_str("    Браузер идёт по этим адресам НАПРЯМУЮ, минуя DNS (пробы анализа резолвят мимо hosts).\n");
    for pin in &meta.hosts_pins {
        let note = crate::site_verdict::http_result_note(&pin.http);
        if !site_probe::hosts_pin_is_broken(&pin.http) {
            match &pin.http {
                HttpResult::Ok(code) => {
                    log.push_str(&format!("  ✅ {} — запись живая (HTTP {})\n", pin.ip, code));
                }
                _ => {
                    // Unverified (JS-оболочка): запись транспортно живая —
                    // звать её мёртвой ложь, но и «живой на 100%» тоже.
                    log.push_str(&format!(
                        "  ⚪ {} — {} — запись транспортно живая, но страница без видимого контента: доступность после входа не подтверждена\n",
                        pin.ip, note
                    ));
                }
            }
        } else {
            match &pin.http {
                HttpResult::BlockPage | HttpResult::Forbidden(_) | HttpResult::ServiceRestrict => {
                    log.push_str(&format!(
                        "  ⚠️ {} — {} — сайт через запись НЕ открывается: запись бесполезна, уберите её или замените живым адресом\n",
                        pin.ip, note
                    ));
                }
                _ if pin.dpi_gui => {
                    log.push_str(&format!(
                        "  ❌ {} — {} — запись ведёт на МЁРТВЫЙ адрес: домен будет падать, пока запись не убрать («Убрать» на вкладке «Починка сайтов») или не заменить живым\n",
                        pin.ip, note
                    ));
                }
                _ => {
                    // Ручная запись (без метки приложения): чистильщик её не тронет,
                    // совет «Убрать»/«Починить сайт» был бы ложным обещанием
                    // (кейс 05.11.26 web.telegram.org).
                    log.push_str(&format!(
                        "  ❌ {} — {} — запись ведёт на МЁРТВЫЙ адрес, и она РУЧНАЯ (без метки приложения): приложение её не удалит — уберите строку «{} {}» из hosts вручную (блокнот от администратора) или замените живым адресом («В hosts + тест»)\n",
                        pin.ip, note, pin.ip, pin.domain
                    ));
                }
            }
        }
    }
    log.push('\n');
}

fn write_main_domain(log: &mut String, meta: &ReportMeta) {
    let probe = match &meta.main_probe {
        Some(p) => p,
        None => return,
    };

    if probe.verdict == SiteVerdict::Open {
        return;
    }

    let icon = match probe.verdict {
        SiteVerdict::WwwOnly => "🌐",
        SiteVerdict::DnsBlocked => "🔒",
        SiteVerdict::IpReset => "🚫",
        SiteVerdict::TlsBroken => "🔐",
        SiteVerdict::BadCert => "🔐",
        SiteVerdict::BlockPage => "⛔",
        SiteVerdict::GeoBlocked | SiteVerdict::ServiceRestricted => "🌍",
        _ => "⚠️",
    };
    log.push_str(&format!(
        "{} ГЛАВНЫЙ ДОМЕН «{}» НЕ ОТКРЫВАЕТСЯ.\n",
        icon, probe.host
    ));

    // DNS-строка: различаем «NXDOMAIN», «резолвер не ответил» и реальный список IP,
    // иначе пустой публичный резолвер читается как отсутствие домена.
    //
    // Строки 1.1.1.1 / 8.8.8.8 идут ТОЖЕ по UDP:53, что и системный DNS, то есть
    // по тому же перехватываемому каналу. При доказанной подмене их ответ —
    // такой же подменённый, и показывать его без пометки значит выдать его за
    // ответ Cloudflare/Google.
    let untrusted = if probe.dns_spoofed.is_some() {
        "  (UDP:53 перехвачен — ответ недостоверен)"
    } else {
        ""
    };
    let sys = dns_label(&probe.dns.system, probe.dns.system_state);
    let cf = dns_label(&probe.dns.cloudflare, probe.dns.cloudflare_state);
    let gg = dns_label(&probe.dns.google, probe.dns.google_state);
    log.push_str(&format!("  DNS (система):      {}{}\n", sys, untrusted));
    log.push_str(&format!("  DNS (1.1.1.1):      {}{}\n", cf, untrusted));
    log.push_str(&format!("  DNS (8.8.8.8):      {}{}\n", gg, untrusted));
    // Сверка системного DNS с защищённым каналом (DoH) — единственный
    // достоверный способ заметить подмену UDP:53. Она возможна только когда
    // DoH реально ответил: иначе «расхождений не найдено» было бы ложью
    // (не сравнивали — а не «проверили и чисто»).
    let dns_state = match &probe.dns_spoofed {
        Some(_) => "ОБНАРУЖЕНА ПОДМЕНА DNS (см. строку ниже)".to_string(),
        None if probe.geo_dns_note.is_some() => {
            "системный DNS и DoH вернули разные наборы адресов — GeoDNS/CDN, подмены нет (обоснование — в адресной таблице)".to_string()
        }
        None if probe.doh_ips.is_empty() && !probe.doh_failures.is_empty() => {
            "сравнение с DoH невозможно: ни один DoH-сервис не ответил — о подмене судить нельзя".to_string()
        }
        None => "расхождений системного DNS с DoH не найдено".to_string(),
    };
    log.push_str(&format!("  DNS-цензура:        {}\n", dns_state));
    if let Some(spoof) = &probe.dns_spoofed {
        log.push_str(&format!("  ⚠️ UDP:53 перехвачен: {}\n", spoof));
        log.push_str("     адреса из строки «DNS (система)» и из «IP apex» недостоверны\n");
    }
    // GeoDNS-арбитраж: расхождение наборов доказано легитимным (site_probe).
    // Обоснование — рядом со строкой DNS-цензура: адресная таблица печатается
    // только для вердикта Open, а GeoDNS-домен может быть и не Open (кейс
    // cdn-zcode.z.ai: GSLB-наборы различаются, а корень CDN отвечает 403).
    if let Some(note) = &probe.geo_dns_note {
        log.push_str(&format!("  ℹ️ {}\n", note));
    }
    // Публичные резолверы 1.1.1.1/8.8.8.8 тоже ходят по UDP:53 и тоже могут
    // отличаться от системного — по честности (кейс openrouter: система
    // 104.18.x против 1.1.1.1 8.6.x). Это предупреждение, а не диагноз:
    // различать подмену и гео-CDN по одной сверке нельзя.
    if probe.dns_spoofed.is_none()
        && matches!(probe.dns.system_state, DnsState::Ok)
        && !probe.dns.system.is_empty()
    {
        let sys: std::collections::HashSet<_> = probe.dns.system.iter().collect();
        let cf: std::collections::HashSet<_> = probe.dns.cloudflare.iter().collect();
        let gg: std::collections::HashSet<_> = probe.dns.google.iter().collect();
        if (!probe.dns.cloudflare.is_empty() && cf.is_disjoint(&sys))
            || (!probe.dns.google.is_empty() && gg.is_disjoint(&sys))
        {
            log.push_str("  ⚠️ Ответы публичных резолверов (1.1.1.1/8.8.8.8) отличаются от системного — это признак подмены UDP:53 либо гео-раздачи CDN, точную причину по одной сверке назвать нельзя\n");
        }
    }
    if !probe.dns.err.is_empty() {
        log.push_str(&format!("  ⚠️ DNS: {}\n", probe.dns.err));
    }

    // Подмена редиректа провайдером — самый точный признак блокировки.
    if let Some(isp) = &probe.isp_redirect {
        log.push_str(&format!("  🚫 Подмена ответа оператором: {}\n", isp));
    }

    // Apex и www — РАЗНЫЕ строки: их различие и есть главная подсказка.
    let prim = if probe.primary_ips.is_empty() {
        "(пусто)".to_string()
    } else {
        probe.primary_ips.join(", ")
    };
    log.push_str(&format!("  IP apex (системный DNS): {}\n", prim));
    // Проверенные адреса из защищённого канала — именно их имеет смысл
    // прописывать в hosts, и именно они отличают «подменённый адрес» от
    // настоящего. Для каждого адреса — его источник (кто из DoH-сервисов
    // его отдал), как требует адресная таблица: молчаливое сокрытие
    // происхождения адреса запрещено (core §2.2).
    if !probe.doh_ips.is_empty() {
        let labeled = probe
            .doh_ips
            .iter()
            .map(|ip| {
                let svcs: &[String] = probe
                    .doh_ip_services
                    .iter()
                    .find(|(i, _)| i.as_str() == ip.as_str())
                    .map(|(_, s)| s.as_slice())
                    .unwrap_or(&[]);
                match svcs.len() {
                    0 => ip.clone(),
                    1 => format!("{} ← «{}» (возможно, прокси-шлюз)", ip, svcs[0]),
                    _ => format!("{} ({})", ip, svcs.join(", ")),
                }
            })
            .collect::<Vec<_>>()
            .join("; ");
        log.push_str(&format!("  IP через DoH (проверенные): {}\n", labeled));
    }
    // Собственные адреса DoH-сервисов (прокси-шлюзы). Скрывать их нельзя
    // (core §2.2), но называть адресами сайта — тоже: они не открывают сайт
    // в браузере, их запись в hosts была ложным решением (кейс openrouter.ai).
    if !probe.doh_gateway_ips.is_empty() {
        let gateways = probe
            .doh_gateway_ips
            .iter()
            .map(|(ip, owner)| format!("{} ← собственный адрес «{}»", ip, owner))
            .collect::<Vec<_>>()
            .join("; ");
        log.push_str(&format!(
            "  ⚠️ Адреса-шлюзы DoH-сервисов (это НЕ адреса сайта, в hosts не писать): {}\n",
            gateways
        ));
    }
    // www-имя строится добавлением префикса и может не существовать вовсе
    // (кейс 05.11.26: «www.web.telegram.org»). Пустой резолв — печатать
    // нечего: «не резолвится — не отвечает» шум, а «Имя для доступа» на
    // несуществующее имя — ложь.
    if let Some(wh) = &probe.www_host {
        if !probe.www_ips.is_empty() {
            let status = match &probe.www_url {
                Some(u) => format!("ОТКРЫВАЕТСЯ: {}", u),
                None => "не отвечает".to_string(),
            };
            log.push_str(&format!(
                "  IP www (системный DNS):  {} — {}\n",
                probe.www_ips.join(", "),
                status
            ));
            log.push_str(&format!("  Имя для доступа:        {}\n", wh));
        }
    }

    log.push_str(&format!("  Соединение главного IP:    {}\n", probe.http_note));
    log.push_str(&working_ip_line(probe));
    if !probe.doh_failures.is_empty() {
        // Короткая сводка вместо голых io-протоколов (core §2.2): имя сервиса
        // и сжатая причина на одну строку; длинные тексты-истории не выплёскиваем.
        let brief: Vec<String> = probe
            .doh_failures
            .iter()
            .map(|f| {
                let mut s: String = f.chars().take(72).collect();
                if f.chars().count() > 72 {
                    s.push('…');
                }
                s
            })
            .collect();
        log.push_str(&format!("  ℹ️ Не ответили DoH-сервисы: {}\n", brief.join("; ")));
    }

    log.push('\n');
}

/// Строка про адрес, по которому удалось достучаться до сервера.
///
/// Название строки обязано соответствовать факту. Раньше адрес с живым TCP:443,
/// но рвущимся HTTPS печатался как «Рабочий IP (сайт открывается)» — это была
/// прямая ложь: при `BadCert`/`Rst`/таймауте сайт через этот адрес НЕ
/// открывается. Решение принимается по фактическому `HttpResult`, а не по
/// разбору текста примечания.
fn working_ip_line(probe: &site_probe::DomainProbe) -> String {
    let ip = match &probe.working_ip {
        Some(ip) => ip,
        None => return "  Рабочий IP:          не найден\n".to_string(),
    };
    let source = match probe.working_ip_source {
        Some(IpSource::Doh) => " (найден через DoH)",
        Some(IpSource::SystemDns) => " (из системного DNS)",
        None => "",
    };
    match &probe.working_http {
        // Единственный случай, когда адрес честно называется рабочим.
        Some(HttpResult::Ok(code)) => format!(
            "  Рабочий IP:          {}{} (сайт открывается, HTTP {})\n",
            ip, source, code
        ),
        Some(HttpResult::BadCert) => format!(
            "  IP с открытым TCP:443: {}{} (сертификат не принадлежит домену сайта: по HTTPS отвечал посторонний сервер — сайт НЕ открывается)\n",
            ip, source
        ),
        Some(HttpResult::Rst) => format!(
            "  IP с открытым TCP:443: {}{} (HTTPS рвётся — сайт НЕ открывается)\n",
            ip, source
        ),
        Some(HttpResult::Tls) => format!(
            "  IP с открытым TCP:443: {}{} (TLS-рукопожатие рвётся — сайт НЕ открывается)\n",
            ip, source
        ),
        Some(HttpResult::Timeout) => format!(
            "  IP с открытым TCP:443: {}{} (таймаут — сайт не проверен)\n",
            ip, source
        ),
        Some(HttpResult::BlockPage) => format!(
            "  IP с открытым TCP:443: {}{} (отдаёт страницу блокировки)\n",
            ip, source
        ),
        Some(HttpResult::Forbidden(code)) => format!(
            "  IP с открытым TCP:443: {}{} (сервер отказывает: HTTP {} — возможно, региональное ограничение, проверьте через VPN)\n",
            ip, source, code
        ),
        Some(HttpResult::ServiceRestrict) => {
            format!(
                "  IP с живым HTTP: {}{} (страница отдалась, но сервис сам сообщает об ограничении по региону — «открывается» лишь формально)\n",
                ip, source
            )
        }
        Some(HttpResult::Unverified) => {
            format!(
                "  IP с живым HTTP: {}{} (страница без видимого контента — JS-оболочка; доступность после входа в аккаунт не подтверждена)\n",
                ip, source
            )
        }
        Some(HttpResult::Dns) => format!(
            "  IP с открытым TCP:443: {}{} (DNS-ошибка при обращении)\n",
            ip, source
        ),
        Some(HttpResult::Other(m)) => format!(
            "  IP с открытым TCP:443: {}{} (ошибка: {} — сайт НЕ открывается)\n",
            ip, source, m
        ),
        // TCP отвечает, но HTTPS-запрос не выполнялся: утверждать нечего.
        None => format!(
            "  IP с открытым TCP:443: {}{} (HTTPS не проверен)\n",
            ip, source
        ),
    }
}

/// Текст состояния DNS-резолвера для отчёта.
fn dns_label(ips: &[std::net::IpAddr], state: DnsState) -> String {
    use std::net::IpAddr;
    match state {
        DnsState::Nxdomain => "NXDOMAIN — такого домена не существует".to_string(),
        DnsState::Unreachable => "резолвер не ответил (UDP:53 заблокирован или таймаут)".to_string(),
        DnsState::Ok if ips.is_empty() => "ответ пустой".to_string(),
        DnsState::Ok => ips.iter().map(|i: &IpAddr| i.to_string()).collect::<Vec<_>>().join(", "),
    }
}

/// Секция разбора блока сервера/IP главного домена. Тексты берутся из
/// ЕДИНОГО места — `ip_range_scan::build_report_lines` (как и hosts-строки
/// выше берутся из `site_probe::hosts_entries`).
fn write_block_scan(log: &mut String, meta: &ReportMeta) {
    let Some(report) = &meta.block_scan else {
        return;
    };
    log.push('\n');
    for line in crate::ip_range_scan::build_report_lines(&meta.main_host_name(), report) {
        log.push_str(&line);
        log.push('\n');
    }
    log.push('\n');
}

fn write_dns_substitution(log: &mut String, meta: &ReportMeta) {
    if meta.main_dns_sub.is_empty() && meta.main_dns_sub_on.is_empty() {
        return;
    }
    let probe = meta.main_probe.as_ref();

    log.push_str("🔁 ПРОВЕРКА ПОДМЕНЫ DNS (обход отравленного DNS через DoH):\n");
    // Колонка БЕЗ обхода: что реально ответили DoH-сервисы при выключенном winws.
    for sub in &meta.main_dns_sub {
        log.push_str(&dns_sub_row(sub));
    }

    // Колонка С обходом: РКН режет сами DoH-сервисы, поэтому рабочий IP может
    // найтись только при активном winws. Пустая колонка = ON-фаза не запускалась
    // (сайт открылся без обхода / GeoBlocked / ServiceRestricted / обход выкл).
    if !meta.main_dns_sub_on.is_empty() {
        log.push_str("  → С ВКЛЮЧЁННЫМ ОБХОДОМ (те же сервисы, проба при активном winws):\n");
        for sub in &meta.main_dns_sub_on {
            log.push_str(&dns_sub_row(sub));
        }
    }

    // Строки hosts берём из ЕДИНОГО места — `site_probe::hosts_entries`, того же,
    // что использует блок «ВЕРОЯТНАЯ ПРИЧИНА». Раньше список собирался здесь
    // отдельно и всегда подставлял `www.<host>` — для домена, который сам
    // начинается с `www.`, это давало несуществующее имя `www.www.…`.
    let entries = probe.map(site_probe::hosts_entries).unwrap_or_default();
    let opens_by_name = probe
        .map(|p| !p.verdict.site_broken() || p.verdict.needs_address_fix())
        .unwrap_or(false);

    if !entries.is_empty() {
        log.push_str(&format!(
            "  → ПРОВЕРЕННЫЙ АДРЕС НАЙДЕН. {}\n",
            if opens_by_name {
                "Сайт открывается по нему — если в браузере всё ещё не открывается, пропишите адрес в hosts:"
            } else {
                "Добавьте в hosts (C:\\Windows\\System32\\drivers\\etc\\hosts):"
            }
        ));
        for line in &entries {
            log.push_str(&format!("      {}\n", line));
        }
        log.push_str("    Затем выполните: ipconfig /flushdns\n");
    } else {
        // Рабочий IP из ON-колонки: сайт открылся только при активном winws —
        // hosts-запись сама по себе сайт не оживит (без обхода TCP:443 к этому
        // адресу режется DPI).
        let on_ip = meta
            .main_dns_sub_on
            .iter()
            .find(|s| s.http_ok)
            .and_then(|s| s.working_ip.clone());
        let on_entries = on_ip.as_deref().map(|ip| {
            crate::site_verdict::hosts_lines(&meta.main_host_name(), Some(ip))
        });
        if let Some(lines) = on_entries.filter(|l| !l.is_empty()) {
            // Честность §1.9 (инцидент 12.11.26): адрес, который DNS отдаёт и
            // так, не продаём как «проверенный» — hosts-пин не меняет маршрут,
            // имя уже резолвится в этот же узел. Продать такой пин = заставить
            // «Починку» бить в флапающий узел, куда DNS и без пина ходит.
            let ip = on_ip.as_deref().unwrap_or_default();
            if already_resolvable_ips(meta).iter().any(|k| k == ip) {
                log.push_str(&format!(
                    "  → С ОБХОДОМ ОТВЕТИЛ ТОТ ЖЕ АДРЕС: {} — тот же адрес, что отдаёт DNS. \
hosts-запись его не изменит: имя уже резолвится в этот узел, проблема в достижимости, а не в имени.\n",
                    ip
                ));
            } else {
                log.push_str("  → ПРОВЕРЕННЫЙ АДРЕС НАЙДЕН (работает только С ВКЛЮЧЁННЫМ обходом — hosts-запись без активного winws сайт не оживит):\n");
                for line in &lines {
                    log.push_str(&format!("      {}\n", line));
                }
                log.push_str("    Затем выполните: ipconfig /flushdns\n");
            }
        } else if has_any_completed_check(&meta.main_dns_sub)
            || has_any_completed_check(&meta.main_dns_sub_on)
        {
            // Честность §1.9 (инцидент 09.11.26): «не помогло» можно писать только
            // когда проверки РЕАЛЬНО состоялись. «не проверено: не хватило бюджета
            // окна» — это не результат, а отсутствие проверки; писать по нему
            // «НЕ ПОМОГЛА» — ложь.
            log.push_str("  → ПОДМЕНА DNS НЕ ПОМОГЛА: ни один из ПРОВЕРЕННЫХ IP не отдал валидный HTTPS-ответ для этого имени.\n");
            log.push_str("    Смена DNS и запись в hosts тут не помогут — ищите причину в блоке «ВЕРОЯТНАЯ ПРИЧИНА» выше.\n");
        } else {
            log.push_str("  → Проверка подмены DNS не состоялась: не хватило бюджета окна. Повторите анализ.\n");
        }
    }
    log.push('\n');
}

/// Строка одного DoH-сервиса (формат общий для OFF- и ON-колонок отчёта).
fn dns_sub_row(sub: &site_probe::DnsSubstitution) -> String {
    if sub.http_ok && sub.working_ip.is_some() {
        format!("  ✅ {} — {}\n", sub.service, sub.http_note)
    } else if sub.resolved.is_empty() {
        format!("  ❌ {} — {}\n", sub.service, sub.http_note)
    } else if sub.working_ip.is_some() {
        // TCP-кандидат есть, но HTTPS не открылся: адрес отвечает, сайт —
        // нет. Это не доказательство «блока по SNI, а не DNS» (раньше
        // врали именно так) — лишь факт, что подмена не открыла сайт.
        format!(
            "  ❌ {} — {}. IP {} сайт не открыли (адрес отвечает, HTTPS — нет)\n",
            sub.service,
            sub.http_note,
            sub.resolved.join(", ")
        )
    } else {
        format!("  ❌ {} — {}\n", sub.service, sub.http_note)
    }
}

/// Есть ли в колонке хотя бы одна РЕАЛЬНО проведённая проверка (сетевой факт).
/// Пометки «не проверено» / «ошибка DoH» / «HTTPS не проверен» — отсутствие
/// проверки, а не её результат: они не дают права писать «НЕ ПОМОГЛА».
fn has_any_completed_check(subs: &[site_probe::DnsSubstitution]) -> bool {
    subs.iter().any(|s| {
        s.http_ok
            || !(s.http_note.starts_with("не проверено")
                || s.http_note.starts_with("ошибка DoH")
                || s.http_note.starts_with("HTTPS не проверен"))
    })
}

/// Фоновый домен (трекер/телеметрия/аналитика): на доступность сайта не
/// влияет, советовать его в обход — ложь (кейс cloudflareinsights).
/// Публично: единый источник признака и для механики «найденное решение».
pub fn is_background_host(h: &str) -> bool {
    let low = h.to_ascii_lowercase();
    [
        "cloudflareinsights",
        "analytics",
        "telemetry",
        "metrics",
        "tracking",
        "beacon",
        "pixel",
    ]
    .iter()
    .any(|m| low.contains(m))
}

fn write_need_bypass(log: &mut String, meta: &ReportMeta, c: &Classification) {
    log.push_str("🛡️ ДОМЕНЫ, КОТОРЫЕ НУЖНО ДОБАВИТЬ В ОБХОД (general-лист):\n");
    // Арбитраж с пофактной диагностикой главного домена: если для него уже
    // найдено адресное лечение (hosts по проверенному адресу), советовать тот
    // же хост в обход — противоречие внутри одного отчёта (кейс vercel:
    // верх говорил «обход не нужен», низ — «добавьте в обход»).
    let main_fixed_by_hosts: Option<String> = meta.main_probe.as_ref().and_then(|p| {
        if p.verdict.needs_address_fix() && !site_probe::hosts_entries(p).is_empty() {
            Some(p.host.clone())
        } else {
            None
        }
    });
    // Фоновые домены — в отдельную корзину, а не в обход.
    let background: Vec<&String> = c
        .need_bypass
        .iter()
        .filter(|h| is_background_host(h))
        .collect();
    let mut actionable: Vec<String> = c
        .need_bypass
        .iter()
        .filter(|h| !is_background_host(h))
        .cloned()
        .collect();
    if let Some(ref fixed) = main_fixed_by_hosts {
        actionable.retain(|h| h != fixed);
    }
    // Вердикт главного домена: обход имеет смысл только для DPI-класса
    // (кейс vercel 27.10.26: IpUnreachable звали «в обход» — ложь).
    let main_verdict = meta.main_probe.as_ref().map(|p| p.verdict);
    let main_host = meta.main_probe.as_ref().map(|p| p.host.clone());
    actionable.retain(|h| {
        if Some(h) == main_host.as_ref() {
            main_verdict.map(|v| v.bypass_relevant()).unwrap_or(false)
        } else {
            true
        }
    });
    // SSOT с решением (`site_solution::decide`): те же covered/uncovered.
    // Уже покрытые списками домены здесь НЕ печатаются — их место только в
    // секции «УЖЕ ВНЕСЁННЫЕ В ОБХОД» (см. write_already_in_bypass).
    let (uncovered, _covered) = bypass_lists::split_bypass_candidates(&actionable, &meta.bypass_map);
    if uncovered.is_empty() {
        // «(пусто)» честно, только если поиск реально шёл (обход ВКЛ, двухфазная
        // классификация). При обходе ВЫКЛ classify_single need_bypass не
        // заполняет — «не найдено» было бы ложью (§2.2).
        if meta.bypass_on {
            log.push_str("  - (пусто) новых доменов для обхода не найдено\n");
        } else {
            log.push_str("  - (не проверялось: сравнение «с обходом / без обхода» требует включённого профиля)\n");
        }
    } else {
        let path = general_list_path();
        let mut parent_suggestions: Vec<String> = Vec::new();
        for h in &uncovered {
            let parent = bypass_lists::parent_domain(h);
            let kind = if parent == h.to_lowercase() {
                "[корневой домен]".to_string()
            } else {
                format!("[субдомен, родитель: {}]", parent)
            };
            if parent != h.to_lowercase() && !parent_suggestions.contains(&parent) {
                parent_suggestions.push(parent.clone());
            }
            log.push_str(&format!("  - {}   {}   добавьте в {}\n", h, kind, path));
        }
        if !parent_suggestions.is_empty() {
            parent_suggestions.sort();
            log.push_str(&format!(
                "  💡 Родительские домены (winws матчит поддомены, можно сократить список): {}\n",
                parent_suggestions.join(", ")
            ));
        }
    }
    if let Some(fixed) = main_fixed_by_hosts {
        if c.need_bypass.iter().any(|h| h == &fixed) {
            log.push_str(&format!(
                "  ℹ️ {} лечится записью в hosts (см. блок «ВЕРОЯТНАЯ ПРИЧИНА» выше) — в обход НЕ добавляйте.\n",
                fixed
            ));
        }
    }
    if !background.is_empty() {
        log.push_str("  ℹ️ Фоновые домены (трекеры/телеметрия — на доступность сайта не влияют, в обход НЕ добавлять):\n");
        for h in &background {
            log.push_str(&format!("    - {}\n", h));
        }
    }
    log.push('\n');
}

fn write_bypass_breaks(log: &mut String, meta: &ReportMeta, c: &Classification) {
    log.push_str("❌ ДОМЕНЫ, КОТОРЫЕ ЛОМАЕТ ОБХОД (добавьте в исключения):\n");
    if c.bypass_breaks.is_empty() {
        // «(пусто)» честно, только если проба с обходом реально была (ВКЛ).
        // При обходе ВЫКЛ сравнение не проводилось — утверждать «не ломает
        // ни один домен» нельзя (§2.2).
        if meta.bypass_on {
            log.push_str("  - (пусто) обход не ломает ни один домен\n");
        } else {
            log.push_str("  - (не проверялось: обход был выключен — включите профиль и запустите анализ снова)\n");
        }
    } else {
        let exclude_set = bypass_lists::load_exclude_domains();
        let mut parent_suggestions: Vec<String> = Vec::new();
        for (h, err) in &c.bypass_breaks {
            let reason = err.lines().next().unwrap_or(err);
            let parent = bypass_lists::parent_domain(h);
            let kind = if parent == h.to_lowercase() {
                "[корневой домен]".to_string()
            } else {
                format!("[субдомен, родитель: {}]", parent)
            };
            let covered = bypass_lists::is_excluded(h, &exclude_set);
            let action = match covered {
                Some(entry) => format!("уже в исключениях: {} — не дублируйте", entry),
                None => {
                    if parent != h.to_lowercase() && !parent_suggestions.contains(&parent) {
                        parent_suggestions.push(parent.clone());
                    }
                    "добавьте в исключения".to_string()
                }
            };
            log.push_str(&format!(
                "  - {}   (причина: {})   {}   {}\n",
                h, reason, kind, action
            ));
        }
        if !parent_suggestions.is_empty() {
            parent_suggestions.sort();
            log.push_str(&format!(
                "  💡 Родительские домены (winws матчит поддомены, можно сократить список): {}\n",
                parent_suggestions.join(", ")
            ));
        }
    }
    log.push('\n');
}

/// Домены, которые не открылись при ВЫКЛЮЧЕННОМ обходе. Отличить «заблокирован
/// сам» от «обход его ломает» в этом прогоне нельзя, поэтому не советуем
/// исключения — а просим прогнать анализ с включённым профилем.
fn write_broken(log: &mut String, meta: &ReportMeta, c: &Classification) {
    if c.broken.is_empty() {
        return;
    }
    log.push_str("⛔ НЕДОСТУПНЫЕ ДОМЕНЫ (причина не установлена):\n");
    for h in &c.broken {
        let parent = bypass_lists::parent_domain(h);
        let kind = if parent == h.to_lowercase() {
            "[корневой домен]".to_string()
        } else {
            format!("[субдомен, родитель: {}]", parent)
        };
        log.push_str(&format!("  - {}   {}\n", h, kind));
    }
    if meta.bypass_on {
        log.push_str("  ℹ️ Не открываются даже с включённым обходом — но без обхода не проверялись.\n");
    } else {
        log.push_str("  ℹ️ Обход был ВЫКЛЮЧЕН, поэтому «ломает обход или домен сам» — непонятно. Включите профиль обхода и запустите анализ снова: тогда станет видно, что чинить (обход или исключения).\n");
    }
    log.push_str("  ℹ️ Если такие домены — поддомены вашего главного домена, сначала посмотрите блок «ВЕРОЯТНАЯ ПРИЧИНА» выше: возможно, у сайта просто не настроены адреса для этих имён.\n");
    log.push('\n');
}

/// Статус домена из списка обхода — строго по результатам проб.
///
/// Раньше здесь стояла константа «работает, трогать не обязательно»: она
/// печаталась всегда, стоило домену просто лежать в списке, и домены, которые
/// в момент анализа не открывались, отчитывались как исправные. Теперь
/// формулировка выводится из корзин реальной классификации, а непроверенный
/// домен честно помечается как непроверенный.
fn bypass_entry_verdict(domain: &str, c: &Classification) -> String {
    let broken = c
        .bypass_breaks
        .iter()
        .any(|(h, _)| h == domain)
        || c.broken.iter().any(|h| h == domain);
    let ok = c.ok.iter().any(|h| h == domain);
    let dns = c.dns_fail.iter().any(|h| h == domain);
    let need = c.need_bypass.iter().any(|h| h == domain);

    // Порядок важен: сначала «ломал сайт», потом «не открылся», и только
    // потом «работает» — иначе домен, сломанный обходом, был бы помечен
    // исправным.
    if broken {
        "ЛОМАЕТ САЙТ, проверьте обход для этого домена".to_string()
    } else if ok {
        "проверен, сайт открывается".to_string()
    } else if dns {
        "не резолвится (проверено, домен в обходе не поможет)".to_string()
    } else if need {
        "не открывается, остаётся в обходе".to_string()
    } else {
        "этим прогоном не проверялся".to_string()
    }
}

fn write_already_in_bypass(log: &mut String, meta: &ReportMeta, c: &Classification) {
    let bypass_matches =
        bypass_lists::find_bypass_matches(&meta.discovered, &meta.bypass_map);

    log.push_str("🗑️ ДОМЕНЫ САЙТА, УЖЕ ВНЕСЁННЫЕ В ОБХОД (проверьте, не ломают ли они сайт):\n");
    if bypass_matches.is_empty() {
        log.push_str("  - (пусто) ни один домен сайта не найден в списках обхода\n");
    } else {
        for (domain, files) in &bypass_matches {
            let mut labels: Vec<String> = Vec::new();
            for f in files {
                let path = f.to_string_lossy().replace("\\", "/");
                if is_builtin(f) {
                    labels.push(format!("встроенный список {}", path));
                } else {
                    labels.push(format!("список обхода {}", path));
                }
            }
            let builtin = if files.first().map(is_builtin).unwrap_or(false) {
                " (встроенный, перезаписывается при запуске)"
            } else {
                ""
            };
            let where_ = format!("{}{}", labels.join(", "), builtin);
            let verdict = bypass_entry_verdict(domain, c);

            log.push_str(&format!("  - {}   (в {} — {})\n", domain, where_, verdict));
        }
    }
    log.push('\n');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer_probe::Classification;
    use crate::diagnostics_probe::{DnsInfo, DnsState, HttpResult};
    use crate::site_probe::{DomainProbe, IpSource};
    use crate::site_verdict::{CauseContext, DohFailLayer, Verdict};

    fn empty_classification() -> Classification {
        Classification {
            need_bypass: Vec::new(),
            bypass_breaks: Vec::new(),
            dns_fail: Vec::new(),
            ok: Vec::new(),
            broken: Vec::new(),
        }
    }

    fn meta_with(probe: DomainProbe) -> ReportMeta {
        ReportMeta {
            target_url: "https://cactuscompute.com/blog/whistle".to_string(),
            discovered: vec!["cactuscompute.com".to_string()],
            bypass_on: true,
            bypass_toggled: false,
            restore_note: None,
            had_browser_failures: false,
            main_probe: Some(probe),
            main_dns_sub: Vec::new(),
            main_dns_sub_on: Vec::new(),
            dns_fail_sub: Vec::new(),
            block_scan: None,
            bypass_map: std::collections::HashMap::new(),
            exclude_set: std::collections::HashSet::new(),
            user_exclude_entries: std::collections::HashSet::new(),
            hosts_pins: Vec::new(),
            bypass_on_http: None,
        }
    }

    fn meta_off() -> ReportMeta {
        let mut m = meta_with(www_only_probe());
        m.bypass_on = false;
        m
    }

    /// Проба «мёртвого» домена: вердикт IpReset, ни одного рабочего адреса
    /// (hosts_entries пуст ⇒ отчёт попадает в честные ветки подмены DNS).
    fn broken_probe() -> DomainProbe {
        let mut dns = DnsInfo::new();
        dns.system = vec!["1.2.3.4".parse().unwrap()];
        DomainProbe {
            host: "example.com".to_string(),
            dns,
            primary_ips: vec!["1.2.3.4".to_string()],
            doh_ips: vec![],
            doh_gateway_ips: vec![],
            doh_ip_services: vec![],
            working_ip: None,
            working_ip_source: None,
            working_http: None,
            http_note: "ни один IP не ответил на TCP:443".to_string(),
            verdict: Verdict::IpReset,
            www_host: None,
            www_ips: vec![],
            www_url: None,
            isp_redirect: None,
            dns_spoofed: None,
            geo_dns_note: None,
            doh_failures: vec![],
            big_ch_dropped: None,
            big_ch_working_ip: None,
            diagnosis: None,
        }
    }

    /// Строка подмены DNS для теста (OFF- и ON-колонки отчёта).
    fn dns_sub(
        service: &str,
        ip: Option<&str>,
        note: &str,
        ok: bool,
    ) -> crate::site_probe::DnsSubstitution {
        crate::site_probe::DnsSubstitution {
            service: service.to_string(),
            resolved: ip.map(|v| vec![v.to_string()]).unwrap_or_default(),
            working_ip: ip.map(|v| v.to_string()),
            http_note: note.to_string(),
            http_ok: ok,
            http: if ok { Some(HttpResult::Ok(200)) } else { None },
        }
    }

    /// Честность §1.9 (инцидент 09.11.26): пометка «не проверено» — не провал.
    /// Отчёт не имеет права писать «ПОДМЕНА DNS НЕ ПОМОГЛА», когда ни одна
    /// проверка не состоялась, — это ложь.
    #[test]
    fn on_phase_same_as_dns_ip_is_not_sold_as_verified() {
        let mut p = broken_probe();
        p.verdict = Verdict::IpUnreachable;
        let mut m = meta_with(p);
        // ON-проба прошла через адрес системного DNS (primary_ips = "1.2.3.4").
        m.main_dns_sub_on = vec![dns_sub(
            "doh-on",
            Some("1.2.3.4"),
            "HTTPS через 1.2.3.4: HTTP 200",
            true,
        )];
        let log = build_report(&m, &empty_classification());
        assert!(
            !log.contains("ПРОВЕРЕННЫЙ АДРЕС НАЙДЕН (работает только С ВКЛЮЧЁННЫМ обходом)"),
            "пин адреса, который DNS отдаёт и так, — не «проверенный адрес»: {}",
            log
        );
        assert!(log.contains("тот же адрес, что отдаёт DNS"), "{}", log);
    }

    /// Регресс: ON-проба через НОВЫЙ адрес (DNS его не отдаёт) — блок
    /// «ПРОВЕРЕННЫЙ АДРЕС НАЙДЕН (с обходом)» обязан остаться.
    #[test]
    fn on_phase_fresh_ip_still_reported_as_verified() {
        let mut p = broken_probe();
        p.verdict = Verdict::IpUnreachable;
        let mut m = meta_with(p);
        m.main_dns_sub_on = vec![dns_sub(
            "doh-on",
            Some("203.0.113.50"),
            "HTTPS через 203.0.113.50: HTTP 200",
            true,
        )];
        let log = build_report(&m, &empty_classification());
        assert!(
            // В реальной строке после «обходом» идет « — hosts-запись...», а не
            // закрывающая скобка: ищем префикс без ")" (дефект ассерта, 12.11.26).
            log.contains("ПРОВЕРЕННЫЙ АДРЕС НАЙДЕН (работает только С ВКЛЮЧЁННЫМ обходом"),
            "{}",
            log
        );
    }

    /// Честность §1.9 (инцидент 09.11.26): пометка «не проверено» — не провал.
    /// Отчёт не имеет права писать «ПОДМЕНА DNS НЕ ПОМОГЛА», когда ни одна
    /// проверка не состоялась, — это ложь.
    #[test]
    fn dns_sub_all_unverified_no_lie() {
        let mut m = meta_with(broken_probe());
        m.main_dns_sub = vec![
            dns_sub(
                "doh.a",
                None,
                "не проверено: не хватило бюджета окна (DoH не опрашивался)",
                false,
            ),
            dns_sub("doh.b", None, "ошибка DoH: сервис не ответил за 9 с", false),
        ];
        let log = build_report(&m, &empty_classification());
        assert!(!log.contains("ПОДМЕНА DNS НЕ ПОМОГЛА"), "{}", log);
        assert!(
            log.contains("Проверка подмены DNS не состоялась"),
            "{}",
            log
        );
    }

    /// Когда проверки реально шли и все IP провалились — честный текст провала
    /// сохраняется (теперь с явным «ПРОВЕРЕННЫХ»).
    #[test]
    fn dns_sub_all_checked_and_failed_keeps_honest_fail_text() {
        let mut m = meta_with(broken_probe());
        m.main_dns_sub = vec![dns_sub(
            "doh.a",
            Some("203.0.113.10"),
            "TCP:443 сброшен (RST)",
            false,
        )];
        let log = build_report(&m, &empty_classification());
        assert!(log.contains("ПОДМЕНА DNS НЕ ПОМОГЛА"), "{}", log);
        assert!(log.contains("ПРОВЕРЕННЫХ IP"), "{}", log);
    }

    /// Рабочий IP нашёлся только в ON-колонке (РКН режет сами DoH — без обхода
    /// сервис горел таймаутом): hosts-подсказка появляется с честной пометкой,
    /// что адрес работает только при включённом обходе.
    #[test]
    fn dns_sub_on_working_ip_gets_hosts_hint_with_bypass_note() {
        let mut m = meta_with(broken_probe());
        m.main_dns_sub = vec![dns_sub(
            "doh.off",
            None,
            "не проверено: не хватило бюджета окна",
            false,
        )];
        m.main_dns_sub_on = vec![dns_sub(
            "doh.on",
            Some("203.0.113.50"),
            "HTTPS открыт через подмену DNS",
            true,
        )];
        let log = build_report(&m, &empty_classification());
        assert!(log.contains("С ВКЛЮЧЁННЫМ ОБХОДОМ"), "{}", log);
        assert!(
            log.contains("работает только С ВКЛЮЧЁННЫМ обходом"),
            "{}",
            log
        );
        assert!(log.contains("203.0.113.50"), "{}", log);
    }

    /// §2.2 (ложь недопустима): при обходе ВЫКЛ отчёт не имеет права утверждать
    /// «обход не ломает ни один домен» / «новых доменов для обхода не найдено» —
    /// сравнение с обходом не проводилось (classify_single не заполняет эти
    /// корзины). Честный текст — «не проверялось».
    #[test]
    fn bypass_off_report_does_not_claim_unverified_bypass_checks() {
        let log = build_report(&meta_off(), &empty_classification());
        assert!(!log.contains("обход не ломает ни один домен"), "{}", log);
        assert!(
            !log.contains("новых доменов для обхода не найдено"),
            "{}",
            log
        );
        assert!(log.contains("не проверялось"), "{}", log);
        assert!(log.contains("⚠️ Обход ВЫКЛЮЧЕН"), "{}", log);
    }

    /// Контракт при обходе ВКЛ сохраняется: там «(пусто)» = доказано двойной
    /// пробой (сравнение «с обходом / без обхода» реально шло).
    #[test]
    fn bypass_on_report_keeps_empty_lines_when_baskets_empty() {
        let log = build_report(&meta_with(www_only_probe()), &empty_classification());
        assert!(
            log.contains("(пусто) обход не ломает ни один домен"),
            "{}",
            log
        );
        assert!(
            log.contains("(пусто) новых доменов для обхода не найдено"),
            "{}",
            log
        );
    }

    /// Apex DNS points at a dead IP; the site answers only under `www`.
    fn www_only_probe() -> DomainProbe {
        let host = "cactuscompute.com";
        let www_url = "https://www.cactuscompute.com/";
        let verdict = Verdict::WwwOnly;
        let diagnosis = crate::site_verdict::explain(
            verdict,
            &CauseContext {
                host,
                www_url: Some(www_url),
                apex_ip: Some("216.150.1.1"),
                dns_spoofed: false,
                doh_working_ip: None,
                same_host_alt_ip_works: false,
                isp_redirect: None,
                doh_http80_hint: false,
                doh_fail_layer: DohFailLayer::Unconfirmed,
                doh_candidates: Vec::new(),
                probe_fail_note: None,
            },
        );
        let mut dns = DnsInfo::new();
        dns.system = vec!["216.150.1.1".parse().unwrap()];
        DomainProbe {
            host: host.to_string(),
            dns,
            primary_ips: vec!["216.150.1.1".to_string()],
            doh_ips: vec![],
            doh_gateway_ips: vec![],
            doh_ip_services: vec![],
            working_ip: None,
            working_ip_source: None,
            working_http: None,
            http_note: "ни один IP не ответил на TCP:443".to_string(),
            verdict,
            www_host: Some("www.cactuscompute.com".to_string()),
            www_ips: vec!["216.150.16.65".to_string()],
            www_url: Some(www_url.to_string()),
            isp_redirect: None,
            dns_spoofed: None,
            geo_dns_note: None,
            doh_failures: vec![],
            big_ch_dropped: None,
            big_ch_working_ip: None,
            diagnosis: Some(diagnosis),
        }
    }

    /// The point of the change: the report must lead with the cause and must
    /// name the working `www` host instead of burying it.
    #[test]
    fn report_leads_with_cause_and_mentions_www() {
        let log = build_report(&meta_with(www_only_probe()), &empty_classification());
        let cause_pos = log.find("ВЕРОЯТНАЯ ПРИЧИНА").expect(&log);
        let domains_pos = log.find("НЕ ОТКРЫВАЕТСЯ").expect(&log);
        assert!(cause_pos < domains_pos, "{}", log);
        assert!(log.contains("www.cactuscompute.com"), "{}", log);
        assert!(log.contains("https://www.cactuscompute.com/"), "{}", log);
        // The dead IP is named explicitly, so the user understands the cause.
        assert!(log.contains("216.150.1.1"), "{}", log);
        assert!(log.contains("ЧТО СДЕЛАТЬ"), "{}", log);
        assert!(log.contains("ЧТО НЕ ПОМОЖЕТ"), "{}", log);
    }

    /// The broken hosts advice must not survive anywhere in the report.
    #[test]
    fn report_does_not_advise_hosts_for_dead_apex_ip() {
        let log = build_report(&meta_with(www_only_probe()), &empty_classification());
        assert!(!log.contains("System32\\drivers\\etc\\hosts"), "{}", log);
        assert!(!log.contains("ipconfig /flushdns"), "{}", log);
    }

    #[test]
    fn dead_domain_is_never_advised_for_bypass() {
        let c = Classification {
            broken: vec!["cactuscompute.com".to_string()],
            ..empty_classification()
        };
let log = build_report(&meta_with(www_only_probe()), &c);
        // The domain must not be pushed into the bypass list.
        assert!(
            !log.contains("list-general.txt"),
            "dead IP must not be advised for bypass: {}",
            log
        );
        assert!(log.contains("НЕДОСТУПНЫЕ ДОМЕНЫ"), "{}", log);
    }

    /// Unreachable public resolvers must be reported as such, not as "(empty)".
    #[test]
    fn unreachable_resolvers_are_not_empty_strings() {
        let mut p = www_only_probe();
        p.dns.cloudflare_state = DnsState::Unreachable;
        p.dns.google_state = DnsState::Unreachable;
let log = build_report(&meta_with(p), &empty_classification());
        // The DNS lines must explain the empty answer instead of showing "(пусто)".
        let line = log
            .lines()
            .find(|l| l.contains("DNS (1.1.1.1)"))
            .expect("no cloudflare DNS line");
        assert!(line.contains("не ответил"), "{}", line);
        assert!(!line.contains("(пусто)"), "{}", line);
    }

    #[test]
    fn nxdomain_is_reported_as_nxdomain() {
        let mut p = www_only_probe();
        p.dns.cloudflare_state = DnsState::Nxdomain;
        let log = build_report(&meta_with(p), &empty_classification());
        assert!(log.contains("NXDOMAIN"), "{}", log);
    }

    #[test]
    fn open_site_gets_short_confirmation() {
        let mut p = www_only_probe();
        p.verdict = Verdict::Open;
        let log = build_report(&meta_with(p), &empty_classification());
        assert!(log.contains("ДОСТУПЕН"), "{}", log);
        assert!(!log.contains("ВЕРОЯТНАЯ ПРИЧИНА"), "{}", log);
    }

    /// Кейс patreon.com 01.11.26: чистое окно видит RST (DPI) и вердикт
    /// DnsBlocked, но контрольная проба С обходом поймала отказ самого сайта
    /// (Cloudflare 1009). Отчёт обязан вести с гео-блоком (VPN), а совет
    /// «смените DNS» из DNS-армии чистого окна не печатать — он для этого
    /// кейса дезинформация.
    #[test]
    fn bypass_on_forbidden_leads_with_geo_block() {
        let mut p = www_only_probe();
        p.host = "www.patreon.com".to_string();
        p.verdict = Verdict::DnsBlocked;
        p.dns_spoofed = Some("расхождение системного DNS и DoH".to_string());
        let mut m = meta_with(p);
        m.bypass_on_http = Some(("104.16.24.14".parse().unwrap(), HttpResult::Forbidden(403)));
        let log = build_report(&m, &empty_classification());
        assert!(log.contains("САМ ОГРАНИЧИВАЕТ"), "{}", log);
        assert!(log.contains("104.16.24.14"), "{}", log);
        assert!(log.contains("1009"), "{}", log);
        assert!(log.contains("VPN"), "{}", log);
        assert!(!log.contains("смените DNS"), "{}", log);
    }

    /// Контрольная проба вернула страницу оператора (маркеры в теле) — это НЕ
    /// отказ сайта, гео-блок-блок не печатается, работает обычная диагностика.
    #[test]
    fn bypass_on_blockpage_keeps_regular_diagnosis() {
        let mut p = www_only_probe();
        p.verdict = Verdict::DnsBlocked;
        let mut m = meta_with(p);
        m.bypass_on_http = Some(("104.16.24.14".parse().unwrap(), HttpResult::BlockPage));
        let log = build_report(&m, &empty_classification());
        assert!(!log.contains("САМ ОГРАНИЧИВАЕТ"), "{}", log);
        assert!(log.contains("ВЕРОЯТНАЯ ПРИЧИНА"), "{}", log);
    }

    /// Кейс eu.aptabase.com: обход ломает главный домен (классификация
    /// доказала «с обходом обрыв, без обхода работает»), а probe_domain в
    /// чистом окне видит Open. Арбитраж обязан повести отчёт с «ЛОМАЕТ
    /// ВКЛЮЧЁННЫЙ ОБХОД»; «ДОСТУПЕН» (правда лишь для мира без обхода)
    /// печатать нельзя — один отчёт не имеет права противоречить сам себе.
    #[test]
    fn bypass_breaks_main_host_hides_open_verdict() {
        let mut p = www_only_probe();
        p.host = "eu.aptabase.com".to_string();
        p.verdict = Verdict::Open;
        p.http_note = "HTTPS через 37.27.135.61: HTTP 200".to_string();
        let mut c = empty_classification();
        c.bypass_breaks = vec![(
            "eu.aptabase.com".to_string(),
            "error sending request".to_string(),
        )];
        let log = build_report(&meta_with(p), &c);
        assert!(log.contains("САЙТ ЛОМАЕТ ВКЛЮЧЁННЫЙ ОБХОД"), "{}", log);
        assert!(log.contains("исключений"), "{}", log);
        assert!(!log.contains("ДОСТУПЕН"), "{}", log);
        // Корзина «в обход» обязана остаться пустой: главный домен в неё не едет.
        let shield = log.split("НУЖНО ДОБАВИТЬ В ОБХОД").nth(1).unwrap_or("");
        let shield = shield.split("ДОМЕНЫ, КОТОРЫЕ ЛОМАЕТ").next().unwrap_or(shield);
        assert!(shield.contains("(пусто)"), "{}", shield);
    }

    // --- Regression: the report must not claim "no censorship" when the
    //     system answer was proven to disagree with DoH. ---

    #[test]
    fn spoofed_dns_is_never_reported_as_clean() {
        let mut p = www_only_probe();
        p.dns_spoofed = Some("системный DNS вернул 188.186.154.88, DoH-резолверы — 104.21.95.93, 172.67.144.20 (пересечений нет)".to_string());
        let log = build_report(&meta_with(p), &empty_classification());
        assert!(log.contains("ОБНАРУЖЕНА ПОДМЕНА DNS"), "{}", log);
        assert!(!log.contains("не обнаружена"), "{}", log);
        assert!(log.contains("UDP:53 перехвачен"), "{}", log);
        // The untrusted addresses must be called out as untrusted.
        assert!(log.contains("недостоверны"), "{}", log);
    }

    /// Ответы 1.1.1.1 и 8.8.8.8 идут по тому же перехватываемому UDP:53.
    /// Показывать их без пометки — значит выдать подменённый ответ за
    /// ответ Cloudflare/Google.
    #[test]
    fn udp_dns_lines_are_marked_untrusted_when_spoofed() {
        let mut p = www_only_probe();
        p.dns.cloudflare = vec!["188.186.154.88".parse().unwrap()];
        p.dns.google = vec!["188.186.154.88".parse().unwrap()];
        p.dns_spoofed = Some("перехват доказан".to_string());
        let log = build_report(&meta_with(p), &empty_classification());
        for line in ["DNS (1.1.1.1)", "DNS (8.8.8.8)", "DNS (система)"] {
            let l = log
                .lines()
                .find(|l| l.contains(line))
                .unwrap_or_else(|| panic!("нет строки {}", line));
            assert!(
                l.contains("UDP:53 перехвачен"),
                "{} должен быть помечен как недостоверный: {}",
                line,
                l
            );
        }
    }

    #[test]
    fn udp_dns_lines_have_no_warning_when_clean() {
        let log = build_report(&meta_with(www_only_probe()), &empty_classification());
        assert!(
            !log.contains("ответ недостоверен"),
            "при чистом DNS предупреждение неуместно: {}",
            log
        );
    }

    /// Главная регрессия задания: адрес с BadCert печатался как
    /// «Рабочий IP … (сайт открывается)». Через такой адрес сайт НЕ открывается.
    #[test]
    fn bad_cert_ip_is_never_called_working() {
        let mut p = www_only_probe();
        p.verdict = Verdict::BadCert;
        p.working_ip = Some("188.186.154.88".to_string());
        p.working_ip_source = Some(IpSource::SystemDns);
        p.working_http = Some(HttpResult::BadCert);
        p.http_note = "HTTPS через 188.186.154.88: SSL-сертификат невалиден".to_string();
        let log = build_report(&meta_with(p), &empty_classification());
        assert!(!log.contains("сайт открывается)"), "{}", log);
        let line = log
            .lines()
            .find(|l| l.contains("188.186.154.88") && l.contains("открытым TCP:443"))
            .expect("нет строки про адрес");
        assert!(line.contains("НЕ открывается"), "{}", line);
    }

    /// Тот же запрет для RST и таймаута.
    #[test]
    fn rst_and_timeout_ips_are_not_called_working() {
        for (res, marker) in [
            (HttpResult::Rst, "HTTPS рвётся"),
            (HttpResult::Timeout, "таймаут"),
            (HttpResult::Tls, "TLS-рукопожатие рвётся"),
        ] {
            let mut p = www_only_probe();
            p.verdict = Verdict::IpReset;
            p.working_ip = Some("1.2.3.4".to_string());
            p.working_ip_source = Some(IpSource::SystemDns);
            p.working_http = Some(res.clone());
            let line = working_ip_line(&p);
            assert!(line.contains(marker), "{:?} -> {}", res, line);
            assert!(
                !line.contains("сайт открывается"),
                "{:?} must not be reported as working: {}",
                res,
                line
            );
        }
    }

    /// Обратный случай: реальный HTTP-ответ — единственное основание назвать
    /// адрес рабочим.
    #[test]
    fn ok_http_is_the_only_reason_to_call_ip_working() {
        let mut p = www_only_probe();
        p.verdict = Verdict::Open;
        p.working_ip = Some("104.21.95.93".to_string());
        p.working_ip_source = Some(IpSource::Doh);
        p.working_http = Some(HttpResult::Ok(200));
        let line = working_ip_line(&p);
        assert!(line.contains("Рабочий IP"), "{}", line);
        assert!(line.contains("сайт открывается"), "{}", line);
        assert!(line.contains("104.21.95.93"), "{}", line);
        assert!(line.contains("через DoH"), "{}", line);
    }

    #[test]
    fn missing_working_ip_is_stated_plainly() {
        let p = www_only_probe();
        assert!(working_ip_line(&p).contains("не найден"), "{}", working_ip_line(&p));
    }

    /// Кейс AI-студии: при вердикте «Open» отчёт обязан показать ВСЕ собранные
    /// адреса (системные, DoH) и рабочий адрес с источником, а не только
    /// короткую строку «ДОСТУПЕН».
    #[test]
    fn open_report_prints_address_table() {
        let mut p = www_only_probe();
        p.verdict = Verdict::Open;
        p.primary_ips = vec!["192.178.183.10".to_string()];
        p.doh_ips = vec!["74.125.205.105".to_string(), "199.189.249.126".to_string()];
        p.doh_ip_services = vec![
            ("74.125.205.105".to_string(), vec!["dns.comss.one".to_string(), "geohide.ru".to_string()]),
            ("199.189.249.126".to_string(), vec!["geohide.ru".to_string()]),
        ];
        p.working_ip = Some("199.189.249.126".to_string());
        p.working_ip_source = Some(IpSource::Doh);
        p.working_http = Some(HttpResult::Ok(200));
        let log = build_report(&meta_with(p), &empty_classification());
        assert!(log.contains("АДРЕСНАЯ ТАБЛИЦА"), "{}", log);
        assert!(log.contains("192.178.183.10"), "{}", log);
        assert!(log.contains("74.125.205.105"), "{}", log);
        assert!(log.contains("199.189.249.126"), "{}", log);
        // Подпись источника адресов DoH.
        assert!(log.contains("dns.comss.one"), "{}", log);
        // Адрес одного-единственного сервиса помечен как возможный шлюз.
        assert!(log.contains("прокси-шлюз"), "{}", log);
        // Рабочий адрес с источником.
        assert!(log.contains("источник: DoH"), "{}", log);
        // Рецепт «включи этот DoH» при открытии через шлюз.
        assert!(log.contains("включите этот DoH-сервис"), "{}", log);
        // Оговорка про ограничения внутри страницы — обязательна при «Open».
        assert!(
            log.contains("Проверено открытие самой страницы"),
            "{}",
            log
        );
    }

    /// Подписи источников DoH-адресов обязаны присутствовать и в секции
    /// «ГЛАВНЫЙ ДОМЕН НЕ ОТКРЫВАЕТСЯ» (не-Open), не только в таблице «Open»:
    /// кейс turboimagehost приходит вердиктом DnsBlocked.
    #[test]
    fn non_open_section_labels_doh_sources_and_gateway() {
        let mut p = www_only_probe();
        p.verdict = Verdict::DnsBlocked;
        p.dns_spoofed = Some("расхождение".to_string());
        p.doh_ips = vec!["104.21.20.243".to_string(), "199.189.249.126".to_string()];
        p.doh_ip_services = vec![
            ("104.21.20.243".to_string(), vec!["dns.comss.one".to_string(), "geohide.ru".to_string()]),
            ("199.189.249.126".to_string(), vec!["geohide.ru".to_string()]),
        ];
        let log = build_report(&meta_with(p), &empty_classification());
        // Оба адреса напечатаны с их источниками.
        assert!(
            log.contains("104.21.20.243 (dns.comss.one, geohide.ru)"),
            "{}",
            log
        );
        assert!(
            log.contains("199.189.249.126 ← «geohide.ru» (возможно, прокси-шлюз)"),
            "{}",
            log
        );
    }

    #[test]
    fn clean_dns_says_no_discrepancy_found() {
        let log = build_report(&meta_with(www_only_probe()), &empty_classification());
        assert!(log.contains("не найдено"), "{}", log);
        assert!(!log.contains("не обнаружена"), "{}", log);
    }

    #[test]
    fn isp_redirect_is_shown_in_report() {
        let mut p = www_only_probe();
        p.verdict = Verdict::IspBlockRedirect;
        p.isp_redirect = Some("cactuscompute.com -> lawfilter.ertelecom.ru".to_string());
        let log = build_report(&meta_with(p), &empty_classification());
        assert!(log.contains("lawfilter.ertelecom.ru"), "{}", log);
        assert!(log.contains("Подмена ответа оператором"), "{}", log);
    }

    /// Полный сценарий пользователя: отравленный DNS, проверенный адрес найден
    /// через DoH. Отчёт обязан назвать первопричину, дать готовые строки hosts
    /// и нигде не сказать «невалидный сертификат».
    #[test]
    fn poisoned_dns_report_names_cause_and_gives_hosts_lines() {
        let host = "nnmclub.to";
        let verdict = Verdict::DnsBlocked;
        let diagnosis = crate::site_verdict::explain(
            verdict,
            &CauseContext {
                host,
                www_url: None,
                apex_ip: Some("188.186.146.207"),
                dns_spoofed: true,
                doh_working_ip: Some("104.21.95.93"),
                same_host_alt_ip_works: true,
                isp_redirect: None,
                doh_http80_hint: false,
                doh_fail_layer: DohFailLayer::Unconfirmed,
                doh_candidates: Vec::new(),
                probe_fail_note: None,
            },
        );
        let mut dns = DnsInfo::new();
        dns.system = vec!["188.186.146.207".parse().unwrap()];
        dns.cloudflare = vec!["188.186.146.207".parse().unwrap()];
        let probe = DomainProbe {
            host: host.to_string(),
            dns,
            primary_ips: vec!["188.186.146.207".to_string()],
            doh_ips: vec!["104.21.95.93".to_string()],
            doh_gateway_ips: Vec::new(),
            doh_ip_services: Vec::new(),
            working_ip: Some("104.21.95.93".to_string()),
            working_ip_source: Some(IpSource::Doh),
            working_http: Some(HttpResult::Ok(200)),
            http_note: "HTTPS через 104.21.95.93: HTTP 200".to_string(),
            verdict,
            www_host: Some("www.nnmclub.to".to_string()),
            www_ips: vec![],
            www_url: None,
            isp_redirect: None,
            dns_spoofed: Some("системный DNS вернул 188.186.146.207, DoH-резолверы — 104.21.95.93 (пересечений нет)".to_string()),
            geo_dns_note: None,
            doh_failures: vec!["dns.dns-ai.ru: не ответил за 9 с (таймаут)".to_string()],
            big_ch_dropped: None,
            big_ch_working_ip: None,
            diagnosis: Some(diagnosis),
        };
        let log = build_report(&meta_with(probe), &empty_classification());

        assert!(log.contains("DNS-ПОДМЕНА"), "{}", log);
        assert!(log.contains("104.21.95.93 nnmclub.to"), "{}", log);
        assert!(log.contains("104.21.95.93 www.nnmclub.to"), "{}", log);
        assert!(log.contains("ipconfig /flushdns"), "{}", log);
        // Подменённый адрес не должен быть назван рабочим.
        assert!(
            !log.contains("Рабочий IP:          188.186.146.207"),
            "{}",
            log
        );
        assert!(log.contains("Не ответили DoH-сервисы"), "{}", log);
    }

    /// Если проверенного адреса нет — отчёт не имеет права предлагать hosts.
    #[test]
    fn report_does_not_offer_hosts_without_verified_ip() {
        let host = "nnmclub.to";
        let verdict = Verdict::DnsBlocked;
        let diagnosis = crate::site_verdict::explain(
            verdict,
            &CauseContext {
                host,
                www_url: None,
                apex_ip: Some("188.186.146.207"),
                dns_spoofed: true,
                doh_working_ip: None,
                same_host_alt_ip_works: false,
                isp_redirect: None,
                doh_http80_hint: false,
                doh_fail_layer: DohFailLayer::Unconfirmed,
                doh_candidates: Vec::new(),
                probe_fail_note: None,
            },
        );
        let mut dns = DnsInfo::new();
        dns.system = vec!["188.186.146.207".parse().unwrap()];
        let probe = DomainProbe {
            host: host.to_string(),
            dns,
            primary_ips: vec!["188.186.146.207".to_string()],
            doh_ips: vec![],
            doh_gateway_ips: Vec::new(),
            doh_ip_services: Vec::new(),
            working_ip: None,
            working_ip_source: None,
            working_http: None,
            http_note: "ни один IP не ответил на TCP:443".to_string(),
            verdict,
            www_host: Some("www.nnmclub.to".to_string()),
            www_ips: vec![],
            www_url: None,
            isp_redirect: None,
            dns_spoofed: Some("расхождение доказано".to_string()),
            geo_dns_note: None,
            doh_failures: vec![],
            big_ch_dropped: None,
            big_ch_working_ip: None,
            diagnosis: Some(diagnosis),
        };
        let log = build_report(&meta_with(probe), &empty_classification());
        assert!(
            !log.contains("System32\\drivers\\etc\\hosts"),
            "без проверенного адреса hosts предлагать нечего: {}",
            log
        );
        // Честный текст ключевого отказа (см. dns_poisoned_actions):
        // без проверенного адреса запись в hosts — риск, а не решение.
        assert!(log.contains("Подтверждённо рабочей строки для hosts нет"), "{}", log);
    }

    /// Regression: "работает, трогать не обязательно" was printed unconditionally.
    /// A domain that did not open must never carry that verdict.
    #[test]
    fn broken_domain_in_bypass_is_not_called_working() {
        let mut c = empty_classification();
        c.broken = vec!["site.example".to_string()];
        let v = bypass_entry_verdict("site.example", &c);
        assert!(v.contains("ЛОМАЕТ САЙТ"), "{}", v);
        assert!(!v.contains("работает"), "{}", v);
    }

    #[test]
    fn bypass_breaks_domain_is_not_called_working() {
        let mut c = empty_classification();
        c.bypass_breaks = vec![("site.example".to_string(), "сломан обходом".to_string())];
        let v = bypass_entry_verdict("site.example", &c);
        assert!(v.contains("ЛОМАЕТ САЙТ"), "{}", v);
    }

    /// Broken wins over ok: if the same domain landed in both baskets, saying
    /// "works" would hide a real breakage.
    #[test]
    fn broken_wins_over_ok() {
        let mut c = empty_classification();
        c.ok = vec!["site.example".to_string()];
        c.broken = vec!["site.example".to_string()];
        let v = bypass_entry_verdict("site.example", &c);
        assert!(v.contains("ЛОМАЕТ САЙТ"), "{}", v);
    }

    #[test]
    fn probed_working_domain_is_reported_working() {
        let mut c = empty_classification();
        c.ok = vec!["site.example".to_string()];
        let v = bypass_entry_verdict("site.example", &c);
        assert!(v.contains("открывается"), "{}", v);
    }

    #[test]
    fn unverified_domain_in_bypass_is_not_called_working() {
        // Nothing was probed for this domain, so the report must not claim it
        // works — "не проверялся" is the only honest wording.
        let v = bypass_entry_verdict("site.example", &empty_classification());
        assert!(v.contains("не проверялся"), "{}", v);
        assert!(!v.contains("работает"), "{}", v);
    }

    /// Кейс vercel: главный хост лечится hosts — в обход его советовать
    /// нельзя, иначе верх отчёта противоречит низу.
    #[test]
    fn host_fixed_by_hosts_is_not_advised_for_bypass() {
        let host = "9router-vercel-je362iyqk-sankyuubigans-projects.vercel.app";
        let verdict = Verdict::DnsBlocked;
        let diagnosis = crate::site_verdict::explain(
            verdict,
            &CauseContext {
                host,
                www_url: None,
                apex_ip: Some("64.29.17.131"),
                dns_spoofed: true,
                doh_working_ip: Some("216.198.79.195"),
                same_host_alt_ip_works: true,
                isp_redirect: None,
                doh_http80_hint: false,
                doh_fail_layer: DohFailLayer::Unconfirmed,
                doh_candidates: Vec::new(),
                probe_fail_note: None,
            },
        );
        let mut dns = DnsInfo::new();
        dns.system = vec!["64.29.17.131".parse().unwrap()];
        let mut meta = meta_with(DomainProbe {
            host: host.to_string(),
            dns,
            primary_ips: vec!["64.29.17.131".to_string()],
            doh_ips: vec!["216.198.79.195".to_string()],
            doh_gateway_ips: Vec::new(),
            doh_ip_services: Vec::new(),
            working_ip: Some("216.198.79.195".to_string()),
            working_ip_source: Some(IpSource::Doh),
            working_http: Some(HttpResult::Ok(400)),
            http_note: "HTTPS через 216.198.79.195: HTTP 400".to_string(),
            verdict,
            www_host: Some(format!("www.{}", host)),
            www_ips: vec![],
            www_url: None,
            isp_redirect: None,
            dns_spoofed: Some("перехват доказан".to_string()),
            geo_dns_note: None,
            doh_failures: vec![],
            big_ch_dropped: None,
            big_ch_working_ip: None,
            diagnosis: Some(diagnosis),
        });
        meta.discovered = vec![host.to_string()];
        let mut c = empty_classification();
        c.need_bypass = vec![host.to_string()];
        let log = build_report(&meta, &c);
        assert!(log.contains("в обход НЕ добавляйте"), "{}", log);
        // Хост обязан исчезнуть из списка 🛡️ (остаться может только
        // пометка «в обход НЕ добавляйте» и общий СОВЕТ-футер).
        let shield = log
            .split("ДОМЕНЫ, КОТОРЫЕ НУЖНО ДОБАВИТЬ В ОБХОД")
            .nth(1)
            .unwrap_or("");
        let shield = shield.split("ДОМЕНЫ, КОТОРЫЕ ЛОМАЕТ").next().unwrap_or(shield);
        assert!(
            !shield.contains(&format!("  - {} ", host)),
            "хост с hosts-лечением нельзя советовать в обход: {}",
            log
        );
    }

    /// Кейс vercel 27.10.26: домен уже покрыт обходом (родитель vercel.app),
    /// вердикт «IP не отвечает». Домен НЕ печатается в секции «НУЖНО ДОБАВИТЬ
    /// В ОБХОД» — его место только в «УЖЕ ВНЕСЁННЫЕ В ОБХОД». Раньше отчёт
    /// печатал «уже покрыт — не дублируйте» внутри секции «нужных» — то же
    /// самое, что звать добавлять.
    #[test]
    fn covered_domain_is_not_listed_in_need_bypass() {
        let host = "sub.vercel.app";
        let verdict = Verdict::IpUnreachable;
        let diagnosis = crate::site_verdict::explain(
            verdict,
            &CauseContext {
                host,
                www_url: None,
                apex_ip: Some("216.198.79.131"),
                dns_spoofed: false,
                doh_working_ip: None,
                same_host_alt_ip_works: false,
                isp_redirect: None,
                doh_http80_hint: false,
                doh_fail_layer: DohFailLayer::Unconfirmed,
                doh_candidates: Vec::new(),
                probe_fail_note: None,
            },
        );
        let mut dns = DnsInfo::new();
        dns.system = vec!["216.198.79.131".parse().unwrap()];
        let mut meta = meta_with(DomainProbe {
            host: host.to_string(),
            dns,
            primary_ips: vec!["216.198.79.131".to_string()],
            doh_ips: vec![],
            doh_gateway_ips: Vec::new(),
            doh_ip_services: Vec::new(),
            working_ip: None,
            working_ip_source: None,
            working_http: None,
            http_note: String::new(),
            verdict,
            www_host: Some(format!("www.{}", host)),
            www_ips: vec![],
            www_url: None,
            isp_redirect: None,
            dns_spoofed: None,
            geo_dns_note: None,
            doh_failures: vec![],
            big_ch_dropped: None,
            big_ch_working_ip: None,
            diagnosis: Some(diagnosis),
        });
        meta.discovered = vec![host.to_string()];
        meta.bypass_map = std::collections::HashMap::from([(
            "vercel.app".to_string(),
            vec![std::path::PathBuf::from("list-general.txt")],
        )]);
        let mut c = empty_classification();
        c.need_bypass = vec![host.to_string()];
        let log = build_report(&meta, &c);
        let shield = log
            .split("ДОМЕНЫ, КОТОРЫЕ НУЖНО ДОБАВИТЬ В ОБХОД")
            .nth(1)
            .unwrap_or("");
        let shield = shield.split("ДОМЕНЫ, КОТОРЫЕ ЛОМАЕТ").next().unwrap_or(shield);
        assert!(
            !shield.contains(&format!("  - {} ", host)),
            "покрытый домен нельзя советовать добавлять: {}",
            log
        );
        let already = log.split("УЖЕ ВНЕСЁННЫЕ В ОБХОД").nth(1).unwrap_or("");
        assert!(
            already.contains(host),
            "покрытый домен обязан быть в секции «уже внесённые»: {}",
            log
        );
    }

    /// Кейс cloudflareinsights: трекер — в отдельную корзину, а не в обход.
    #[test]
    fn tracker_is_not_advised_for_bypass() {
        let mut c = empty_classification();
        c.need_bypass = vec!["static.cloudflareinsights.com".to_string()];
        let log = build_report(&meta_with(www_only_probe()), &c);
        assert!(log.contains("Фоновые домены"), "{}", log);
        assert!(log.contains("в обход НЕ добавлять"), "{}", log);
        assert!(
            !log.contains("static.cloudflareinsights.com   [субдомен"),
            "трекер нельзя советовать в обход: {}",
            log
        );
    }

    /// Кейс openrouter: система и 1.1.1.1 расходятся — отчёт обязан предупредить.
    #[test]
    fn system_vs_public_resolver_mismatch_is_flagged() {
        let mut p = www_only_probe();
        p.dns.system = vec!["104.18.2.115".parse().unwrap()];
        p.dns.cloudflare = vec!["8.6.112.0".parse().unwrap()];
        p.dns.google = vec!["8.6.112.5".parse().unwrap()];
        let log = build_report(&meta_with(p), &empty_classification());
        assert!(log.contains("публичных резолверов"), "{}", log);
    }

    /// DoH мёртв и сравнить не с чем: «расхождений не найдено» — ложь.
    #[test]
    fn dead_doh_does_not_claim_clean_dns() {
        let mut p = www_only_probe();
        p.doh_ips = vec![];
        p.doh_failures = vec!["geohide.ru: не ответил за 9 с (таймаут)".to_string()];
        let log = build_report(&meta_with(p), &empty_classification());
        assert!(log.contains("сравнение с DoH невозможно"), "{}", log);
        assert!(
            !log.contains("расхождений системного DNS с DoH не найдено"),
            "{}",
            log
        );
    }

    /// Кейс cohere: голый 403 с обоих адресов — VPN-текст, без исключений.
    #[test]
    fn geo_blocked_report_advises_vpn_without_exclusions() {
        let host = "production.api.os.cohere.com";
        let verdict = Verdict::GeoBlocked;
        let diagnosis = crate::site_verdict::explain(
            verdict,
            &CauseContext {
                host,
                www_url: None,
                apex_ip: Some("34.96.76.122"),
                dns_spoofed: false,
                doh_working_ip: None,
                same_host_alt_ip_works: false,
                isp_redirect: None,
                doh_http80_hint: false,
                doh_fail_layer: DohFailLayer::Unconfirmed,
                doh_candidates: Vec::new(),
                probe_fail_note: None,
            },
        );
        let mut dns = DnsInfo::new();
        dns.system = vec!["34.96.76.122".parse().unwrap()];
        dns.cloudflare = vec!["34.96.76.122".parse().unwrap()];
        dns.google = vec!["34.96.76.122".parse().unwrap()];
        let probe = DomainProbe {
            host: host.to_string(),
            dns,
            primary_ips: vec!["34.96.76.122".to_string()],
            doh_ips: vec![],
            doh_gateway_ips: Vec::new(),
            doh_ip_services: Vec::new(),
            working_ip: Some("34.96.76.122".to_string()),
            working_ip_source: Some(IpSource::SystemDns),
            working_http: Some(HttpResult::Forbidden(403)),
            http_note: "HTTPS через 34.96.76.122: отказ сервера HTTP 403".to_string(),
            verdict,
            www_host: Some(format!("www.{}", host)),
            www_ips: vec![],
            www_url: None,
            isp_redirect: None,
            dns_spoofed: None,
            geo_dns_note: None,
            doh_failures: vec![],
            big_ch_dropped: None,
            big_ch_working_ip: None,
            diagnosis: Some(diagnosis),
        };
        let log = build_report(&meta_with(probe), &empty_classification());
        assert!(log.contains("РЕГИОНАЛЬНОЕ ОГРАНИЧЕНИЕ"), "{}", log);
        assert!(log.contains("VPN"), "{}", log);
        // Блок «ВЕРОЯТНАЯ ПРИЧИНА» не должен советовать исключения обхода
        // («исключений» встречается и в штатной строке «не требуют исключений»).
        let cause = log.split("ГЛАВНЫЙ ДОМЕН").next().unwrap_or(&log);
        assert!(
            !cause.contains("исключен"),
            "гео-блок нельзя лечить исключениями обхода: {}",
            log
        );
        assert!(
            log.contains("сервер отказывает: HTTP 403"),
            "{}",
            log
        );
    }

    /// Кейс cdn-zcode.z.ai (28.10.26): наборы системного DNS и DoH не
    /// пересекаются, но системный адрес отдал валидный сертификат сайта —
    /// отчёт обязан назвать это GeoDNS, а не подменой (никаких
    /// «перехвачен»/«смените DNS» на легитимном расхождении).
    #[test]
    fn geo_dns_arbitration_is_not_reported_as_spoofing() {
        let host = "cdn-zcode.example.com";
        let verdict = Verdict::GeoBlocked;
        let diagnosis = crate::site_verdict::explain(
            verdict,
            &CauseContext {
                host,
                www_url: None,
                apex_ip: Some("47.246.2.186"),
                dns_spoofed: false,
                doh_working_ip: None,
                same_host_alt_ip_works: false,
                isp_redirect: None,
                doh_http80_hint: false,
                doh_fail_layer: DohFailLayer::Unconfirmed,
                doh_candidates: Vec::new(),
                probe_fail_note: None,
            },
        );
        let mut dns = DnsInfo::new();
        dns.system = vec!["47.246.2.186".parse().unwrap()];
        let probe = DomainProbe {
            host: host.to_string(),
            dns,
            primary_ips: vec!["47.246.2.186".to_string()],
            doh_ips: vec!["8.6.112.0".to_string()],
            doh_gateway_ips: Vec::new(),
            doh_ip_services: vec![(
                "8.6.112.0".to_string(),
                vec!["cloudflare-dns.com".to_string()],
            )],
            working_ip: Some("47.246.2.186".to_string()),
            working_ip_source: Some(IpSource::SystemDns),
            working_http: Some(HttpResult::Forbidden(403)),
            http_note: "HTTPS через 47.246.2.186: отказ сервера HTTP 403".to_string(),
            verdict,
            www_host: Some(format!("www.{}", host)),
            www_ips: vec![],
            www_url: None,
            isp_redirect: None,
            dns_spoofed: None,
            geo_dns_note: Some(crate::site_probe::GEO_DNS_NOTE.to_string()),
            doh_failures: vec![],
            big_ch_dropped: None,
            big_ch_working_ip: None,
            diagnosis: Some(diagnosis),
        };
        let log = build_report(&meta_with(probe), &empty_classification());
        // В адресной таблице — обоснование GeoDNS, а не пометка перехвата.
        assert!(log.contains("GeoDNS/CDN-балансировщик"), "{}", log);
        assert!(!log.contains("UDP:53 перехвачен"), "{}", log);
        assert!(!log.contains("ОБНАРУЖЕНА ПОДМЕНА"), "{}", log);
        // Строка DNS-цензуры честно различает «расхождений нет» и GeoDNS.
        assert!(log.contains("GeoDNS/CDN, подмены нет"), "{}", log);
    }
}