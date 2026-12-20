//! Механика «найденное решение»: из фактов анализа собирается конкретное
//! действие для кнопки «Починить сайт».
//!
//! Ядро (core rules §2.8): [`decide`] — чистая функция без сети и файловой
//! системы; она решает, ЧТО применить, но ничего не применяет. Текст блока
//! «ИТОГ АНАЛИЗА» строится здесь же — единый источник и данных, и их
//! формулировки (SSOT). Применение — в `main.rs::apply_solution`.

use serde::{Deserialize, Serialize};

use crate::analyzer_probe::Classification;
use crate::analyzer_report::{is_background_host, ReportMeta};
use crate::bypass_lists;
use crate::diagnostics_probe::HttpResult;
use crate::site_probe;
use crate::site_verdict::Verdict;

/// Конкретное действие кнопки «Починить сайт».
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum SolutionAction {
    /// Добавить домены в список обхода (general-лист).
    AddToBypassList { domains: Vec<String> },
    /// Добавить домены в исключения — обход их ломает.
    AddToExcludeList { domains: Vec<String> },
    /// Убрать точные записи из юзерского списка исключений (инцидент
    /// 31.10.26, opencode: домен лежал в исключениях, десинк к нему не
    /// применялся вообще). Убирается именно та запись, которую вернул
    /// `bypass_lists::is_excluded`.
    RemoveFromExcludeList { domains: Vec<String> },
    /// Записать проверенный IP в hosts для домена (apex + www).
    WriteHosts { ip: String, domain: String },
    /// Убрать записи DPI_GUI для домена из hosts (мёртвая закреплённая запись —
    /// кейс 30.10.26 «прописали IP, он умер»). Чужие (непомеченные) записи
    /// приложение не трогает — remove_hosts_entry честно отчитается.
    RemoveHosts { domain: String },
}

/// Найденное (или не найденное) решение анализа.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteSolution {
    /// Есть ли действие, которое кнопка «Починить сайт» может применить.
    pub found: bool,
    pub actions: Vec<SolutionAction>,
    /// Короткая человеческая формулировка найденного решения.
    pub summary: String,
    /// При `found == false` — честная причина, почему решения у приложения нет.
    pub none_reason: Option<String>,
}

/// Приоритет решений — от самого безопасного и доказанного к частному:
/// 1. Исключения: классификация доказала «обход ломает домен» (с обходом
///    обрыв, без обхода работает). Применение — исключить и перезапустить обход.
/// 2. Обход: домен заблокирован сам (сломан и с обходом, и без) — в general-лист.
///    Только если домен ЕЩЁ НЕ покрыт списками (добавлять покрытое — нулевой
///    эффект, кейс vercel 27.10.26), НЕ покрыт исключениями (в winws
///    исключения проверяются раньше include-листов — nfq/hostlist.c: добавление
///    в general-лист не изменит ничего, кейс api.messenger.yandex.net 27.10.26)
///    и вердикт главного домена вообще допускает лечение обходом
///    ([`Verdict::bypass_relevant`]).
/// 3. Hosts по пробе главного домена: доказанная подмена DNS, найден проверенный
///    (DoH, не шлюз) адрес, через который HTTPS-проба открыла сайт.
/// 4. Hosts по DoH-подмене: сайт не открылся нигде, но подменные DoH-сервисы
///    отдали адрес, на котором HTTPS дал живой ответ (кейс vercel: системный
///    DNS отдал мёртвые адреса, живой был только у DoH — пользователь чинил
///    именно ручной записью в hosts).
///
/// Фоновые домены (трекеры) и уже покрытые списками (включая исключения)
/// не попадают в действия: советовать их — ложь. Карты списков берутся из
/// `meta.bypass_map` / `meta.exclude_set` (SSOT: отчёт и решение потребляют
/// одну загрузку).
pub fn decide(meta: &ReportMeta, c: &Classification) -> SiteSolution {
    // 0. Мёртвая запись hosts (кейс 30.10.26 «прописали IP — он умер»):
    //    браузер ходит по закреплённому адресу НАПРЯМУЮ, минуя DNS, поэтому
    //    починка записи — приоритет над всеми действиями про DNS-путь. Другие
    //    действия при раннем возврате не добавляются: состояние DNS-пути
    //    (обход/VPN/исключения) после починки записи честно описано в отчёте,
    //    а совет «в списки» рядом с hosts-фиксом — противоречие (кейс vercel).
    if let Some(pin) = meta
        .hosts_pins
        .iter()
        .find(|p| site_probe::hosts_pin_is_broken(&p.http))
    {
        return hosts_pin_solution(meta, pin);
    }

    // 0.5. Фильтр «больших ClientHello» (инцидент 31.10.26, opencode): сайт
    //      открывается классическому TLS-клиенту, но большой ClientHello
    //      (~1.7 КБ, постквантовые клиенты Bun/Node/свежий Chromium)
    //      провайдер молча дропает — у реального клиента сайт мёртв, хотя
    //      все классические пробы зелёные. Лечение — десинк winws
    //      (multisplit раздробит рукопожатие). Ветка стоит ДО исключений:
    //      если обход что-то ломает (bypass_breaks), приоритет у исключений —
    //      большой ClientHello подождёт следующего анализа.
    if c.bypass_breaks.is_empty() {
        if let Some(probe) = &meta.main_probe {
            if probe.big_ch_dropped == Some(true) {
                return big_ch_solution(meta, probe);
            }
        }
    }

    // КОНТРОЛЬ С ОБХОДОМ (кейс Patreon 01.11.26): с включённым обходом сайт
    // сам отвечает отказом (гео-блок/WAF; у Cloudflare — ошибка 1009). Никакая
    // починка (списки обхода, исключения, hosts, смена DNS) отказ сайта не
    // уберёт — советовать действия значило бы обещать ложный успех. Вердикт
    // для юзера печатает отчёт: «САЙТ САМ ОГРАНИЧИВАЕТ — нужен VPN».
    if let Some((_, r)) = &meta.bypass_on_http {
        if matches!(r, HttpResult::Forbidden(_) | HttpResult::ServiceRestrict) {
            return SiteSolution {
                found: false,
                actions: Vec::new(),
                summary: String::new(),
                none_reason: Some(
                    "сайт сам отказывает при включённом обходе (гео-блок/WAF; у Cloudflare — \
                     ошибка 1009): поможет только VPN/прокси, починка списками/hosts/DNS \
                     бессильна"
                        .to_string(),
                ),
            };
        }
    }

    let mut actions: Vec<SolutionAction> = Vec::new();
    let mut summaries: Vec<String> = Vec::new();

    let main_verdict = meta.main_probe.as_ref().map(|p| p.verdict);
    let main_host = meta.main_probe.as_ref().map(|p| p.host.clone());

    // 1. Исключения: обход ломает домен. Уже покрытые исключениями не
    //    советуем: повторное добавление — нулевой эффект (совет-дубликат).
    let mut already_excluded: Vec<String> = Vec::new();
    let excludes: Vec<String> = c
        .bypass_breaks
        .iter()
        .map(|(h, _)| h.clone())
        .filter(|h| !is_background_host(h))
        .filter(|h| !is_main_fixed_by_hosts(meta, h))
        .filter(|h| match bypass_lists::is_excluded(h, &meta.exclude_set) {
            Some(_) => {
                already_excluded.push(h.clone());
                false
            }
            None => true,
        })
        .collect();
    if !excludes.is_empty() {
        summaries.push(format!(
            "добавить в исключения обхода: {} (обход эти домены ломает)",
            excludes.join(", ")
        ));
        actions.push(SolutionAction::AddToExcludeList { domains: excludes });
    }

    // 2. Обход: домен заблокирован сам по себе.
    let bypass: Vec<String> = c
        .need_bypass
        .iter()
        .filter(|h| !is_background_host(h))
        .filter(|h| !is_main_fixed_by_hosts(meta, h))
        // Сайт, доказанно открывающийся без обхода (вердикт Open из чистого
        // окна), обходу не подлежит: обход не чинит работающий сайт — в этом
        // кейсе он его ЛОМАЛ (кейс eu.aptabase.com). Арбитраж в analyzer.rs
        // обычно убирает такой домен из need_bypass до decide(); фильтр —
        // вторая линия обороны, чтобы вредный совет не воскрес.
        .filter(|h| !is_main_open(meta, h))
        // Главный домен звать в обход можно только при вердикте DPI-класса:
        // «IP не отвечает» и прочее обходом не лечится (кейс vercel 27.10.26).
        .filter(|h| {
            if Some(*h) == main_host.as_ref() {
                main_verdict.map(|v| v.bypass_relevant()).unwrap_or(false)
            } else {
                true
            }
        })
        .cloned()
        .collect();
    // Уже покрытые списками домены не советуем: добавление ничего не изменит.
    let (bypass, covered) =
        bypass_lists::split_bypass_candidates(&bypass, &meta.bypass_map);
    // Домен, покрытый списком ИСКЛЮЧЕНИЙ, в обход звать нельзя: в winws
    // исключения проверяются раньше include-листов (nfq/hostlist.c,
    // HostlistCheck_), так что «добавить в general-лист» не изменит ничего —
    // кнопка «Починить» отчиталась бы об успехе, а сайт остался бы сломан
    // (кейс api.messenger.yandex.net 27.10.26: домен накрыт записью
    // yandex.net в дефолтных исключениях). Ложный совет запрещён.
    let mut blocked_by_exclude: Vec<(String, String)> = Vec::new();
    let bypass: Vec<String> = bypass
        .into_iter()
        .filter(|h| match bypass_lists::is_excluded(h, &meta.exclude_set) {
            Some(entry) => {
                blocked_by_exclude.push((h.clone(), entry));
                false
            }
            None => true,
        })
        .collect();
    if !bypass.is_empty() {
        summaries.push(format!(
            "добавить в список обхода (general-лист): {}",
            bypass.join(", ")
        ));
        actions.push(SolutionAction::AddToBypassList { domains: bypass });
    }

    // 3. Hosts по пробе главного домена: подмена DNS доказана, есть
    //    проверенный не-шлюзовой адрес.
    let mut hosts_from_probe: Option<(String, String)> = None;
    if let Some(probe) = &meta.main_probe {
        if probe.verdict.needs_address_fix() {
            if let Some(ip) = verified_hosts_ip(probe) {
                hosts_from_probe = Some((ip, probe.host.clone()));
            }
        }
    }

    // 4. Hosts по DoH-подмене: проба главного домена живого адреса не нашla,
    //    но DoH-сервисы отдали адрес с живым HTTPS-ответом. Меняет исход
    //    только когда обход главному домену НЕ предлагается (иначе обход —
    //    приоритетное лечение, и hosts «подменять правильный адрес» не нужен).
    let mut hosts_from_sub: Option<(String, String, String)> = None;
    // Адрес из ON-колонки (фаза с обходом) жив только при активном winws —
    // для честной пометки в summary. Приоритет у OFF-адреса: он работает
    // и без обхода.
    let mut hosts_from_sub_on = false;
    // Честные оговорки о доменах, которым решение не досталось из-за
    // исключений: молчание здесь снова превратилось бы в ложь
    // («починено», а домен остался сломан). Объявлено до hosts-блока, чтобы
    // гейт уже-резолвимых адресов дописал сюда свою честную оговорку.
    let mut caveats: Vec<String> = Vec::new();
    if hosts_from_probe.is_none()
        && !matches!(main_verdict, Some(v) if v.bypass_relevant())
    {
        if let Some(verdict) = main_verdict {
            if verdict.site_broken() {
                // Честность §1.9 (инцидент 12.11.26): адрес, который DNS отдаёт
                // и так, hosts-пином не лечится — пин не меняет маршрут, имя уже
                // резолвится в тот же узел. Продать такой пин = заставить
                // «Починку» бить в флапающий узел, куда DNS и без пина ходит.
                let resolvable = crate::analyzer_report::already_resolvable_ips(meta);
                let mut picked: Option<&site_probe::DnsSubstitution> = None;
                let mut picked_from_on = false;
                let mut gated_ips: Vec<String> = Vec::new();
                for (sub, from_on) in meta
                    .main_dns_sub
                    .iter()
                    .map(|s| (s, false))
                    .chain(meta.main_dns_sub_on.iter().map(|s| (s, true)))
                {
                    if !(sub.http_ok && sub.working_ip.is_some()) {
                        continue;
                    }
                    let ip = sub.working_ip.as_deref().unwrap_or_default();
                    if resolvable.iter().any(|k| k == ip) {
                        gated_ips.push(ip.to_string());
                        continue;
                    }
                    picked = Some(sub);
                    picked_from_on = from_on;
                    break;
                }
                if let Some(sub) = picked {
                    hosts_from_sub_on = picked_from_on;
                    if let Some(host) = main_host.clone() {
                        hosts_from_sub = Some((
                            sub.working_ip.clone().unwrap_or_default(),
                            host,
                            sub.http_note.clone(),
                        ));
                    }
                } else if !gated_ips.is_empty() {
                    // Все проверенные DoH-адреса — те же, что отдаёт DNS: пин
                    // ничего не изменит, решение честно называет это в причине
                    // отсутствия (caveats попадают в none_reason).
                    caveats.push(format!(
                        "адреса {} уже отдаёт DNS — hosts-запись не изменит исход \
                         (имя резолвится в тот же узел, проблема в достижимости)",
                        gated_ips.join(", ")
                    ));
                }
            }
        }
    }
    // Пины собираются в один список с заметкой-источником: у sub-пина заметка
    // — из того же суба, что дал IP; re-find по working_ip цеплял чужой суб
    // при совпадении IP у двух сервисов (инцидент 12.11.26: выбранный суб
    // отдал «HTTP 200», а в строке решения красовался чужой «таймаут»).
    let mut pinned: Vec<(String, String, Option<String>)> = Vec::new();
    if let Some((ip, host)) = hosts_from_probe {
        pinned.push((ip, host, None));
    }
    if let Some((ip, host, note)) = hosts_from_sub {
        pinned.push((ip, host, Some(note)));
    }
    for (ip, host, sub_note) in pinned {
        // Код ответа виден пользователю: «живой ответ» бывает и 404 (адрес
        // живой, страницу могли не отдать) — молчать об этом была бы ложь.
        let http_ctx = match sub_note {
            Some(note) => format!(" ({})", note),
            None => meta
                .main_dns_sub
                .iter()
                .chain(meta.main_dns_sub_on.iter())
                .find(|s| s.working_ip.as_deref() == Some(ip.as_str()))
                .map(|s| format!(" ({})", s.http_note))
                .unwrap_or_default(),
        };
        // Адрес из ON-колонки жив только при активном winws: честная пометка
        // вместо молчаливого hosts-совета, который без обхода не откроет сайт.
        let bypass_ctx = if hosts_from_sub_on {
            " — работает только при включённом обходе (winws)"
        } else {
            ""
        };
        summaries.push(format!(
            "записать в hosts {} → {} (адрес проверен DoH-каналом и HTTPS-пробой){}{}",
            ip, host, http_ctx, bypass_ctx
        ));
        actions.push(SolutionAction::WriteHosts { ip, domain: host });
    }
    if !already_excluded.is_empty() {
        caveats.push(format!(
            "уже в исключениях — повторное добавление ничего не изменит: {}",
            already_excluded.join(", ")
        ));
    }
    if !blocked_by_exclude.is_empty() {
        caveats.push(format!(
            "покрыты исключениями обхода — winws к ним трюки не применяет \
             (исключения сильнее general-листа), в обход звать бессмысленно: {}",
            blocked_by_exclude
                .iter()
                .map(|(h, e)| format!("{} («{}»)", h, e))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }

    if actions.is_empty() {
        SiteSolution {
            found: false,
            actions: Vec::new(),
            summary: String::new(),
            none_reason: Some(no_solution_reason(meta, c, &covered, &caveats)),
        }
    } else {
        if !caveats.is_empty() {
            summaries.push(format!("⚠️ {}", caveats.join("; ")));
        }
        SiteSolution {
            found: true,
            actions,
            summary: summaries.join("; "),
            none_reason: None,
        }
    }
}

/// Решение при мёртвой записи hosts. Приоритеты:
/// 1. Замена на проверенный живой адрес — когда DNS-путь сломан, но анализ
///    нашёл рабочий адрес (та же проверка, что у обычного hosts-совета:
///    DoH-источник + живой HTTPS, либо DoH-подмена с HTTP-пробой). Замена
///    имеет смысл только на адрес, отличный от мёртвого закреплённого.
/// 2. Убрать запись — когда DNS-путь открывается (запись только мешает) либо
///    рабочего адреса найти не удалось. В summary честно называется вердикт
///    DNS-пути: удаление записи возвращает браузер на DNS-путь, чьё состояние
///    описано в отчёте, — «починено и открыто» здесь не обещается.
/// Ручная запись (без метки приложения) удалением не лечится — чистильщик трогает
/// только свои строки: честный none с ручной инструкцией вместо ложного
/// обещания автопочинки (кейс 05.11.26 web.telegram.org).
fn hosts_pin_solution(meta: &ReportMeta, pin: &site_probe::HostsPin) -> SiteSolution {
    let host = pin.domain.clone();
    let replacement = meta.main_probe.as_ref().and_then(|probe| {
        let from_probe = verified_hosts_ip(probe);
        let from_sub = meta
            .main_dns_sub
            .iter()
            .find(|s| s.http_ok)
            .and_then(|s| s.working_ip.clone());
        // ON-колонка (фаза с обходом) как последний резерв: РКН режет сами
        // DoH-сервисы, адрес может найтись только при активном winws.
        let from_sub_on = meta
            .main_dns_sub_on
            .iter()
            .find(|s| s.http_ok)
            .and_then(|s| s.working_ip.clone());
        from_probe.or(from_sub).or(from_sub_on)
    });

    let dns_path_open = meta
        .main_probe
        .as_ref()
        .map(|p| p.verdict == Verdict::Open)
        .unwrap_or(false);

    match replacement {
        // Замена: живой проверенный адрес, отличный от мёртвого закреплённого.
        Some(ip) if ip != pin.ip && !dns_path_open => SiteSolution {
            found: true,
            actions: vec![SolutionAction::WriteHosts { ip: ip.clone(), domain: host.clone() }],
            summary: format!(
                "заменить мёртвую запись hosts ({} → {}) на проверенный живой адрес {} (адрес проверен DoH-каналом и HTTPS-пробой)",
                pin.ip, host, ip
            ),
            none_reason: None,
        },
        _ => {
            // Чистильщик (hosts::remove_hosts_entry) удаляет только строки
            // с меткой приложения. Ручную запись он не тронет — обещание
            // «кнопка применит» было бы ложью (кейс 05.11.26 web.telegram.org:
            // «Починить сайт» дважды ничего не удалила). Замена живым адресом
            // (ветка выше) ручную запись перезаписывает — она остаётся доступной.
            if !pin.dpi_gui {
                return SiteSolution {
                    found: false,
                    actions: Vec::new(),
                    summary: String::new(),
                    none_reason: Some(format!(
                        "мёртвая запись hosts ({} → {}) сделана вручную, без метки приложения — \
                         приложение трогает только свои записи. Удалите строку «{} {}» из {} \
                         вручную (блокнот от имени администратора) или замените живым адресом \
                         («В hosts + тест»)",
                        pin.ip,
                        host,
                        pin.ip,
                        host,
                        crate::hosts::hosts_path().display()
                    )),
                };
            }
            let dns_note = match meta.main_probe.as_ref().map(|p| p.verdict) {
                Some(v) => format!("путь по DNS после удаления: {}", v.verdict_name()),
                None => "состояние DNS-пути — в отчёте".to_string(),
            };
            SiteSolution {
                found: true,
                actions: vec![SolutionAction::RemoveHosts { domain: host.clone() }],
                summary: format!(
                    "убрать мёртвую запись hosts ({} → {}); {}; {}",
                    pin.ip,
                    host,
                    dns_note,
                    if dns_path_open {
                        "без записи сайт открывается по DNS".to_string()
                    } else {
                        "дальнейшие шаги — в отчёте анализа".to_string()
                    }
                ),
                none_reason: None,
            }
        }
    }
}

/// Решение для фильтра «больших ClientHello» (инцидент 31.10.26, opencode):
/// сайт открывается классическому TLS-клиенту, но большие ClientHello
/// (~1.7 КБ, постквантовые клиенты Bun/Node/Chromium) провайдер молча
/// дропает. Лечение — десинк winws: multisplit раздробит рукопожатие на
/// мелкие сегменты, и фильтр размера перестанет срабатывать. hosts-лечение
/// родным/DoH-адресом здесь бессильно: адрес лежит в том же отфильтрованном
/// диапазоне (проверено 31.10.26 на 172.65.90.21: тишина на любой SNI),
/// помогает только смена адреса на edge из чистого диапазона
/// (`probe.big_ch_working_ip`) или дробление рукопожатия десинком.
fn big_ch_solution(meta: &ReportMeta, probe: &site_probe::DomainProbe) -> SiteSolution {
    let host = probe.host.clone();
    // Фоновым доменам (трекерам) правки списков не советуем — как и в
    // основном обходном пути.
    if is_background_host(&host) {
        return SiteSolution {
            found: false,
            actions: Vec::new(),
            summary: String::new(),
            none_reason: Some(format!(
                "большие ClientHello дропаются и на фоновом домене {host} — \
                 правки списков ради трекера не нужны"
            )),
        };
    }
    let excluded_entry = bypass_lists::is_excluded(&host, &meta.exclude_set);
    let (_, covered_list) =
        bypass_lists::split_bypass_candidates(std::slice::from_ref(&host), &meta.bypass_map);
    let covered = !covered_list.is_empty();

    if let Some(entry) = &excluded_entry {
        // Запись из исключений может жить в дефолтном default-exclude.txt —
        // тот перегенерируется при каждом старте и не редактируется; обещать
        // removal там ложь. Чистое решение: юзерские записи приезжают в meta
        // (SSOT), файловая система в decide не читается.
        if meta.user_exclude_entries.contains(entry) {
            let mut actions = vec![SolutionAction::RemoveFromExcludeList {
                domains: vec![entry.clone()],
            }];
            if !covered {
                actions.push(SolutionAction::AddToBypassList { domains: vec![host.clone()] });
            }
            let mut summary = format!(
                "убрать {host} из исключений обхода («{entry}»): исключения сильнее \
                 include-листов, десинк к домену не применялся вовсе"
            );
            if !covered {
                summary.push_str("; добавить в список обхода — десинк раздробит большое \
                    рукопожатие (~1.7 КБ, постквантовые клиенты), которое провайдер дропает");
            }
            if entry != &host {
                summary.push_str(&format!(
                    "; внимание: запись «{entry}» накрывает и другие поддомены — \
                     они тоже выйдут из исключений"
                ));
            }
            return SiteSolution { found: true, actions, summary, none_reason: None };
        }
        // Нередактируемая (дефолтная) запись: «добавить в обход» — ложь
        // (исключения сильнее include-листов, кейс api.messenger.yandex.net
        // 27.10.26). Лечит только edge-адрес или другой профиль десинка.
        return big_ch_edge_or_none(probe, &host);
    }

    if !covered {
        return SiteSolution {
            found: true,
            actions: vec![SolutionAction::AddToBypassList { domains: vec![host.clone()] }],
            summary: format!(
                "добавить {host} в список обхода: провайдер дропает большие ClientHello \
                 (~1.7 КБ, постквантовые клиенты Bun/Node/Chromium) — десинк раздробит \
                 рукопожатие, фильтр размера перестанет срабатывать"
            ),
            none_reason: None,
        };
    }

    // Домен уже покрыт обходом, но большой ClientHello всё равно дропается:
    // либо профиль не дробит большие рукопожатия, либо фильтр сильнее.
    big_ch_edge_or_none(probe, &host)
}

/// Хвост big_ch_solution «десинк домен не спасает»: единственное лечение —
/// проверенный большим ClientHello edge-адрес в hosts; нет его — честное
/// «лечить нечем» (нужен другой профиль с fake/multisplit).
fn big_ch_edge_or_none(probe: &site_probe::DomainProbe, host: &str) -> SiteSolution {
    if let Some(ip) = &probe.big_ch_working_ip {
        return SiteSolution {
            found: true,
            actions: vec![SolutionAction::WriteHosts {
                ip: ip.clone(),
                domain: host.to_string(),
            }],
            summary: format!(
                "записать в hosts {ip} → {host} (адрес проверен пробой большим \
                 ClientHello — фильтр размера провайдера на него не действует)"
            ),
            none_reason: None,
        };
    }
    SiteSolution {
        found: false,
        actions: Vec::new(),
        summary: String::new(),
        none_reason: Some(format!(
            "провайдер дропает большие ClientHello (~1.7 КБ, постквантовые клиенты) \
             на {host} даже под текущим профилем десинка; рабочий edge-адрес пробой \
             не найден — попробуйте другой профиль (нужны fake/multisplit-трюки, \
             дробящие большое рукопожатие)"
        )),
    }
}

/// Главный домен открывается без обхода (вердикт Open) — в обход его
/// советовать нельзя.
fn is_main_open(meta: &ReportMeta, host: &str) -> bool {
    meta.main_probe
        .as_ref()
        .map(|p| p.host == host && p.verdict == Verdict::Open)
        .unwrap_or(false)
}

/// Главный домен лечится hosts (проверенный адрес найден) — в списки его
/// советовать нельзя: противоречие внутри одного решения (кейс vercel).
fn is_main_fixed_by_hosts(meta: &ReportMeta, host: &str) -> bool {
    meta.main_probe
        .as_ref()
        .map(|p| {
            p.host == host && p.verdict.needs_address_fix() && verified_hosts_ip(p).is_some()
        })
        .unwrap_or(false)
}

/// Проверенный адрес главного домена для hosts: DoH-источник + реальный
/// HTTPS-ответ Ok. Тот же критерий, что у `site_probe::hosts_entries` —
/// единый источник правды (дублирование критерия = расхождение решений).
fn verified_hosts_ip(probe: &site_probe::DomainProbe) -> Option<String> {
    site_probe::hosts_entries(probe)
        .first()
        .and_then(|line| line.split(' ').next().map(|s| s.to_string()))
}

/// Честная причина «решения нет» — по фактическому вердикту, без выдумок.
fn no_solution_reason(
    meta: &ReportMeta,
    c: &Classification,
    covered: &[String],
    caveats: &[String],
) -> String {
    let Some(probe) = &meta.main_probe else {
        return "анализ не смог собрать факты по главному домену".to_string();
    };
    // Домены, которые обход уже матчит: «добавьте в обход» для них — нулевой
    // эффект, и причина отсутствия решения обязана это назвать честно
    // (кейс vercel 27.10.26: итог предлагал добавлять уже покрытый домен).
    let covered_note = (!covered.is_empty()).then(|| {
        format!(
            "{} уже покрыт обходом — добавление в списки ничего не изменит",
            covered.join(", ")
        )
    });
    let mut reason = match probe.verdict {
        Verdict::Open if c.bypass_breaks.is_empty() => {
            // Инцидент 31.10.26 (opencode): классически сайт открыт, но
            // постквантовый большой ClientHello дропается — «чинить нечего»
            // здесь ложь для реального клиента. (Обычно этот кейс ловит
            // big_ch_solution ранним возвратом; строка — вторая линия обороны.)
            if probe.big_ch_dropped == Some(true) {
                "сайт открывается классическому TLS-клиенту, но большие ClientHello \
                 (~1.7 КБ, постквантовые клиенты) провайдер молча дропает, а вылечить \
                 нечем: домен уже покрыт обходом, рабочий альтернативный адрес не найден"
                    .to_string()
            } else {
                "сайт открывается — чинить нечего".to_string()
            }
        }
        Verdict::Open => {
            format!(
                "сайт открывается без обхода, но обход ломает домены сайта: {}",
                c.bypass_breaks
                    .iter()
                    .map(|(h, _)| h.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
        Verdict::GeoBlocked | Verdict::ServiceRestricted => {
            "сайт ограничивает сам сервис по региону клиента: блокировка по исходному IP. \
             Ни hosts, ни DNS, ни обход не помогут — нужен VPN/прокси (смена исходного IP)"
                .to_string()
        }
        Verdict::WwwOnly => format!(
            "сайт открывается только по имени с префиксом www: {}",
            probe
                .www_url
                .clone()
                .unwrap_or_else(|| format!("https://www.{}/", probe.host))
        ),
        Verdict::DnsBlocked => {
            "DNS подменён, но проверенного рабочего адреса найти не удалось: \
             сначала смените DNS-сервер на шифрованный (DoH) и повторите анализ"
                .to_string()
        }
        Verdict::IpUnreachable | Verdict::IpReset | Verdict::NoPath | Verdict::TlsBroken
        | Verdict::BadCert | Verdict::BlockPage | Verdict::IspBlockRedirect | Verdict::Unknown => {
            format!(
                "действий приложения недостаточно: {} — {}",
                probe.verdict.verdict_name(),
                probe
                    .diagnosis
                    .as_ref()
                    .map(|d| d.probable_cause.clone())
                    .unwrap_or_default()
            )
        }
    };
    if let Some(note) = covered_note {
        reason.push_str("; ");
        reason.push_str(&note);
    }
    for caveat in caveats {
        reason.push_str("; ");
        reason.push_str(caveat);
    }
    reason
}

/// Текстовый блок «ИТОГ АНАЛИЗА» для отчёта. Данные те же, что уезжают
/// на фронтенд в `SiteSolution` — два вида одного источника (SSOT).
pub fn report_block(solution: &SiteSolution) -> String {
    let mut s = String::from("\n════ ИТОГ АНАЛИЗА ════\n");
    if solution.found {
        s.push_str(&format!("✅ НАЙДЕННОЕ РЕШЕНИЕ: {}\n", solution.summary));
        s.push_str("   Кнопка «🔧 Починить сайт» применит это действие автоматически.\n");
    } else {
        s.push_str(&format!(
            "❌ РЕШЕНИЕ НЕ НАЙДЕНО: {}\n",
            solution
                .none_reason
                .clone()
                .unwrap_or_else(|| "причина не установлена".to_string())
        ));
    }
    s
}

/// Слить несколько решений в ОДНО для кнопки «Починить все»: действия
/// собираются по типам в порядке приоритета `decide` (исключения → обход →
/// hosts; удаления из исключений — первыми, до включения в обход),
/// домены/IP дедуплицируются — повторная запись того же значения
/// была бы ложным «успехом» поверх уже применённого. Найденные, но пустые
/// по действиям решения отбрасываются: применять нечего — не pretending.
pub fn merge_solutions(solutions: &[SiteSolution]) -> SiteSolution {
    let mut excludes: Vec<String> = Vec::new();
    let mut excludes_remove: Vec<String> = Vec::new();
    let mut bypass: Vec<String> = Vec::new();
    let mut hosts: Vec<(String, String)> = Vec::new();
    let mut removes: Vec<String> = Vec::new();
    let mut summaries: Vec<String> = Vec::new();

    for s in solutions {
        if !s.found {
            continue;
        }
        for a in &s.actions {
            match a {
                SolutionAction::AddToExcludeList { domains } => {
                    for d in domains {
                        if !excludes.contains(d) {
                            excludes.push(d.clone());
                        }
                    }
                }
                SolutionAction::RemoveFromExcludeList { domains } => {
                    for d in domains {
                        if !excludes_remove.contains(d) {
                            excludes_remove.push(d.clone());
                        }
                    }
                }
                SolutionAction::AddToBypassList { domains } => {
                    for d in domains {
                        if !bypass.contains(d) {
                            bypass.push(d.clone());
                        }
                    }
                }
                SolutionAction::WriteHosts { ip, domain } => {
                    if !hosts.iter().any(|(i, h)| i == ip && h == domain) {
                        hosts.push((ip.clone(), domain.clone()));
                    }
                }
                SolutionAction::RemoveHosts { domain } => {
                    if !removes.contains(domain) {
                        removes.push(domain.clone());
                    }
                }
            }
        }
        if !s.summary.is_empty() && !summaries.contains(&s.summary) {
            summaries.push(s.summary.clone());
        }
    }

    let mut actions: Vec<SolutionAction> = Vec::new();
    // Противоречие пачки «убрать из исключений» vs «добавить в исключения»:
    // добавление побеждает (безопаснее не выключать обход для домена).
    let excludes_remove: Vec<String> = excludes_remove
        .into_iter()
        .filter(|d| !excludes.contains(d))
        .collect();
    if !excludes_remove.is_empty() {
        actions.push(SolutionAction::RemoveFromExcludeList { domains: excludes_remove });
    }
    if !excludes.is_empty() {
        actions.push(SolutionAction::AddToExcludeList { domains: excludes });
    }
    // Домен, попавший и в исключения, и в обход (противоречивые решения пачки),
    // остаётся только в исключениях: в winws исключения проверяются раньше
    // include-листов, так что обходная запись для него — нулевой эффект.
    let bypass: Vec<String> = bypass
        .into_iter()
        .filter(|d| !actions.iter().any(|a| matches!(a,
            SolutionAction::AddToExcludeList { domains } if domains.contains(d))))
        .collect();
    if !bypass.is_empty() {
        actions.push(SolutionAction::AddToBypassList { domains: bypass });
    }
    for (ip, domain) in hosts {
        actions.push(SolutionAction::WriteHosts { ip, domain });
    }
    // Удаление записи для домена, который в этой же пачке получают новую живую
    // запись (WriteHosts), лишнее: apply_hosts_entry сам заменяет прежние
    // строки — «убрать, чтобы тут же записать» — лишняя перезапись hosts.
    let removes: Vec<String> = removes
        .into_iter()
        .filter(|d| !actions.iter().any(|a| matches!(a,
            SolutionAction::WriteHosts { domain, .. } if domain == d)))
        .collect();
    for domain in removes {
        actions.push(SolutionAction::RemoveHosts { domain });
    }

    if actions.is_empty() {
        SiteSolution {
            found: false,
            actions: Vec::new(),
            summary: String::new(),
            none_reason: Some("ни одно из переданных решений не содержит действий".to_string()),
        }
    } else {
        SiteSolution {
            found: true,
            actions,
            summary: summaries.join("; "),
            none_reason: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer_report::ReportMeta;
    use crate::diagnostics_probe::{DnsInfo, HttpResult};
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

    fn diagnosis(verdict: Verdict, host: &str, doh_working_ip: Option<&str>) -> crate::site_verdict::Diagnosis {
        crate::site_verdict::explain(
            verdict,
            &CauseContext {
                host,
                www_url: None,
                apex_ip: Some("1.2.3.4"),
                dns_spoofed: matches!(verdict, Verdict::DnsBlocked),
                doh_working_ip,
                same_host_alt_ip_works: doh_working_ip.is_some(),
                isp_redirect: None,
                doh_http80_hint: false,
                doh_fail_layer: DohFailLayer::Unconfirmed,
                doh_candidates: Vec::new(),
                probe_fail_note: None,
            },
        )
    }

    fn probe(verdict: Verdict, working_http: Option<HttpResult>, source: Option<IpSource>) -> DomainProbe {
        let mut dns = DnsInfo::new();
        dns.system = vec!["1.2.3.4".parse().unwrap()];
        DomainProbe {
            host: "example.com".to_string(),
            dns,
            primary_ips: vec!["1.2.3.4".to_string()],
            doh_ips: vec![],
            doh_gateway_ips: vec![],
            doh_ip_services: vec![],
            working_ip: Some("5.6.7.8".to_string()),
            working_ip_source: source,
            working_http,
            http_note: String::new(),
            verdict,
            www_host: Some("www.example.com".to_string()),
            www_ips: vec![],
            www_url: None,
            isp_redirect: None,
            dns_spoofed: matches!(verdict, Verdict::DnsBlocked).then(|| "расхождение".to_string()),
            geo_dns_note: None,
            doh_failures: vec![],
            big_ch_dropped: None,
            big_ch_working_ip: None,
            diagnosis: Some(diagnosis(verdict, "example.com", Some("5.6.7.8"))),
        }
    }

    fn meta(p: DomainProbe) -> ReportMeta {
        ReportMeta {
            target_url: "https://example.com/".to_string(),
            discovered: vec!["example.com".to_string()],
            bypass_on: true,
            bypass_toggled: true,
            restore_note: None,
            had_browser_failures: false,
            main_probe: Some(p),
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

    /// Кейс sostav.ru: обход ломает корневой домен → решение «в исключения».
    #[test]
    fn bypass_breaks_main_host_gives_exclude_action() {
        let mut c = empty_classification();
        c.bypass_breaks = vec![("sostav.ru".to_string(), "error sending request".to_string())];
        let m = meta(probe(Verdict::Open, Some(HttpResult::Ok(200)), Some(IpSource::SystemDns)));
        let s = decide(&m, &c);
        assert!(s.found, "{:?}", s);
        assert_eq!(
            s.actions,
            vec![SolutionAction::AddToExcludeList {
                domains: vec!["sostav.ru".to_string()]
            }]
        );
        assert!(s.summary.contains("исключения"), "{}", s.summary);
    }

    /// Кейс openrouter.ai: гео-блок с WAF-маркерами → решения нет, только VPN.
    #[test]
    fn geo_block_has_no_solution_and_names_vpn() {
        let m = meta(probe(
            Verdict::GeoBlocked,
            Some(HttpResult::Forbidden(403)),
            Some(IpSource::SystemDns),
        ));
        let s = decide(&m, &empty_classification());
        assert!(!s.found);
        assert!(s.none_reason.as_ref().unwrap().contains("VPN"), "{:?}", s.none_reason);
    }

    /// Кейс patreon.com 01.11.26: чистое окно видит RST (DPI) и вердикт
    /// DnsBlocked, но контрольная проба с обходом поймала отказ самого сайта
    /// (Cloudflare 1009). Решение не должно звать «Починить сайт»: списки,
    /// hosts и смена DNS отказ сайта не уберут — только VPN.
    #[test]
    fn forbidden_on_bypass_on_control_blocks_solution() {
        let m = meta(probe(Verdict::DnsBlocked, Some(HttpResult::Rst), None));
        let mut m = m;
        m.bypass_on_http = Some(("104.16.24.14".parse().unwrap(), HttpResult::Forbidden(403)));
        let s = decide(&m, &empty_classification());
        assert!(!s.found, "{:?}", s);
        let reason = s.none_reason.expect("none_reason");
        assert!(reason.contains("VPN"), "{}", reason);
        assert!(reason.contains("1009"), "{}", reason);
    }

    /// Кейс nnmclub: подмена DNS + проверенный DoH-адрес → решение «в hosts».
    #[test]
    fn dns_blocked_with_verified_ip_gives_hosts_action() {
        let m = meta(probe(
            Verdict::DnsBlocked,
            Some(HttpResult::Ok(200)),
            Some(IpSource::Doh),
        ));
        let s = decide(&m, &empty_classification());
        assert!(s.found, "{:?}", s);
        assert_eq!(
            s.actions,
            vec![SolutionAction::WriteHosts {
                ip: "5.6.7.8".to_string(),
                domain: "example.com".to_string()
            }]
        );
    }

    /// Подмена DNS, но рабочий адрес не подтверждён HTTPS — hosts не предлагаем.
    #[test]
    fn dns_blocked_without_verified_ip_has_no_solution() {
        let m = meta(probe(Verdict::DnsBlocked, Some(HttpResult::Rst), Some(IpSource::SystemDns)));
        let s = decide(&m, &empty_classification());
        assert!(!s.found);
        let reason = s.none_reason.unwrap();
        assert!(reason.contains("DoH"), "{}", reason);
    }

    /// Домен, сломанный обходом, но названный «рабочим» hosts-лечением —
    /// не может одновременно ехать в исключения (противоречие запрещено).
    #[test]
    fn hosts_fixed_main_host_is_not_offered_exclusions() {
        let mut c = empty_classification();
        c.bypass_breaks = vec![("example.com".to_string(), "err".to_string())];
        // Вердикт Open: без обхода сайт открывается, hosts-лечение не нужно.
        let m = meta(probe(Verdict::Open, Some(HttpResult::Ok(200)), Some(IpSource::SystemDns)));
        let s = decide(&m, &c);
        assert!(s.found);
        assert!(matches!(s.actions[0], SolutionAction::AddToExcludeList { .. }));
    }

    /// Кейс eu.aptabase.com: главный домен открывается без обхода (вердикт
    /// Open из чистого окна), а классификация звала его в обход. Действие
    /// AddToBypassList для открытого сайта — вредная ложь, запрещено даже
    /// если арбитраж выше по стеку не сработал.
    #[test]
    fn open_main_host_never_gets_bypass_action() {
        let m = meta(probe(Verdict::Open, Some(HttpResult::Ok(200)), Some(IpSource::SystemDns)));
        let mut c = empty_classification();
        c.need_bypass = vec!["example.com".to_string()];
        let s = decide(&m, &c);
        assert!(
            !s.actions
                .iter()
                .any(|a| matches!(a, SolutionAction::AddToBypassList { .. })),
            "открытый сайт нельзя звать в обход: {:?}",
            s.actions
        );
        assert!(!s.found, "{:?}", s);
        assert!(
            s.none_reason.as_ref().unwrap().contains("чинить нечего"),
            "{:?}",
            s.none_reason
        );
    }

    /// Фоновые домены (трекеры) не попадают в решение.
    #[test]
    fn background_domains_are_excluded_from_actions() {
        let mut c = empty_classification();
        c.need_bypass = vec!["static.cloudflareinsights.com".to_string()];
        let m = meta(probe(Verdict::Open, Some(HttpResult::Ok(200)), Some(IpSource::SystemDns)));
        let s = decide(&m, &c);
        assert!(!s.found, "{:?}", s);
    }

    // ---- Кейс vercel 27.10.26: ложь «добавьте в обход» уже-покрытого домена ----

    fn bypass_meta(p: DomainProbe, entries: &[&str]) -> ReportMeta {
        let mut m = meta(p);
        m.bypass_map = entries
            .iter()
            .map(|e| {
                (
                    e.to_string(),
                    vec![std::path::PathBuf::from("list-general.txt")],
                )
            })
            .collect();
        m
    }

    fn dns_sub(ip: Option<&str>, note: &str, ok: bool) -> site_probe::DnsSubstitution {
        site_probe::DnsSubstitution {
            service: "doh-test".to_string(),
            resolved: Vec::new(),
            working_ip: ip.map(|i| i.to_string()),
            http_note: note.to_string(),
            http_ok: ok,
            http: if ok { Some(HttpResult::Ok(200)) } else { None },
        }
    }

    /// Главный домен уже покрыт обходом (родитель vercel.app), вердикт
    /// «IP не отвечает»: bypass-совет запрещён, причина честно называет и
    /// покрытость, и невозможность обхода. Регресс на ложь итога.
    #[test]
    fn covered_main_host_ip_unreachable_never_gets_bypass_action() {
        let mut c = empty_classification();
        c.need_bypass = vec!["sub.vercel.app".to_string()];
        let m = bypass_meta(probe(Verdict::IpUnreachable, Some(HttpResult::Timeout), None), &["vercel.app"]);
        let s = decide(&m, &c);
        assert!(
            !s.actions
                .iter()
                .any(|a| matches!(a, SolutionAction::AddToBypassList { .. })),
            "покрытый домен нельзя звать в обход: {:?}",
            s.actions
        );
        assert!(!s.found, "{:?}", s);
        let reason = s.none_reason.unwrap();
        assert!(reason.contains("уже покрыт"), "{:?}", reason);
        assert!(reason.contains("IP НЕ ОТВЕЧАЕТ"), "{:?}", reason);
    }

    /// «IP не отвечает», но DoH-подмена нашла живой адрес — решение «в hosts».
    /// Кейс vercel: пользователь чинил именно ручной записью IP.
    #[test]
    fn ip_unreachable_with_doh_sub_gives_hosts_action() {
        let mut c = empty_classification();
        c.need_bypass = vec!["sub.vercel.app".to_string()];
        let mut m = bypass_meta(probe(Verdict::IpUnreachable, Some(HttpResult::Timeout), None), &["vercel.app"]);
        m.main_dns_sub = vec![
            dns_sub(None, "ошибка DoH: не ответил", false),
            dns_sub(Some("203.0.113.7"), "HTTPS через 203.0.113.7: HTTP 404", true),
        ];
        let s = decide(&m, &c);
        assert!(s.found, "{:?}", s);
        assert_eq!(
            s.actions,
            vec![SolutionAction::WriteHosts {
                ip: "203.0.113.7".to_string(),
                domain: "example.com".to_string()
            }]
        );
        // Честный код ответа виден пользователю (404 ≠ открытая страница).
        assert!(s.summary.contains("203.0.113.7"), "{}", s.summary);
        assert!(s.summary.contains("404"), "{}", s.summary);
        // И никакого «добавить в обход» рядом.
        assert!(
            !s.actions
                .iter()
                .any(|a| matches!(a, SolutionAction::AddToBypassList { .. })),
            "{:?}",
            s.actions
        );
    }

    /// «IP не отвечает», живого адреса никто не дал — решения нет, причина
    /// называет вердикт и причину, а не выдуманное действие.
    #[test]
    fn ip_unreachable_without_doh_sub_is_honest_none() {
        let mut c = empty_classification();
        c.need_bypass = vec!["example.com".to_string()];
        let mut m = meta(probe(Verdict::IpUnreachable, Some(HttpResult::Timeout), None));
        m.main_dns_sub = vec![dns_sub(Some("198.51.100.1"), "TCP:443 отвечает — HTTPS не проверен", false)];
        let s = decide(&m, &c);
        assert!(!s.found, "{:?}", s);
        let reason = s.none_reason.unwrap();
        assert!(reason.contains("IP НЕ ОТВЕЧАЕТ"), "{:?}", reason);
    }

    /// DPI-вереск (RST) сохраняет легитимный bypass-совет для главного домена.
    #[test]
    fn ip_reset_main_host_keeps_bypass_action() {
        let mut c = empty_classification();
        c.need_bypass = vec!["example.com".to_string()];
        let m = meta(probe(Verdict::IpReset, Some(HttpResult::Rst), None));
        let s = decide(&m, &c);
        assert!(s.found, "{:?}", s);
        assert!(
            s.actions
                .iter()
                .any(|a| matches!(a, SolutionAction::AddToBypassList { .. })),
            "DPI-блокировка — легитимный случай обхода: {:?}",
            s.actions
        );
    }

    /// DoH-подмена нашла живой IP при IpReset (DPI-вереск): hosts НЕ предлагаем,
    /// обход — приоритетное лечение (адрес правильный, его просто рвут).
    #[test]
    fn dpi_verdict_prefers_bypass_over_hosts_sub() {
        let mut c = empty_classification();
        c.need_bypass = vec!["example.com".to_string()];
        let mut m = meta(probe(Verdict::IpReset, Some(HttpResult::Rst), None));
        m.main_dns_sub = vec![dns_sub(Some("203.0.113.7"), "HTTPS через 203.0.113.7: HTTP 200", true)];
        let s = decide(&m, &c);
        assert!(
            s.actions
                .iter()
                .any(|a| matches!(a, SolutionAction::AddToBypassList { .. })),
            "{:?}",
            s.actions
        );
        assert!(
            !s.actions
                .iter()
                .any(|a| matches!(a, SolutionAction::WriteHosts { .. })),
            "при DPI-вереске hosts-совет из подмены уводит в сторону: {:?}",
            s.actions
        );
    }

    /// Hosts-решение из DoH-подмены не берёт адрес из системного DNS-канала:
    /// подменный сервис обязан быть DoH-каналом (текст/факт только от него).
    #[test]
    fn hosts_sub_requires_verified_ok() {
        let mut c = empty_classification();
        c.need_bypass = vec!["sub.vercel.app".to_string()];
        let mut m = meta(probe(Verdict::IpUnreachable, Some(HttpResult::Timeout), None));
        m.main_dns_sub = vec![dns_sub(Some("198.51.100.9"), "TCP:443 отвечает — HTTPS не проверен", false)];
        let s = decide(&m, &c);
        assert!(
            !s.actions
                .iter()
                .any(|a| matches!(a, SolutionAction::WriteHosts { .. })),
            "TCP-ответ без HTTPS-пробы — не основание для hosts: {:?}",
            s.actions
        );
    }

    /// Живой адрес нашёлся только в ON-колонке (РКН режет сами DoH — без
    /// обхода сервисы горели таймаутом): hosts-решение появляется с честной
    /// пометкой, что адрес работает только при включённом обходе.
    #[test]
    fn solution_uses_on_phase_working_ip_when_off_failed() {
        let mut c = empty_classification();
        c.need_bypass = vec!["sub.vercel.app".to_string()];
        let mut m = bypass_meta(
            probe(Verdict::IpUnreachable, Some(HttpResult::Timeout), None),
            &["vercel.app"],
        );
        m.main_dns_sub = vec![dns_sub(None, "ошибка DoH: не ответил", false)];
        m.main_dns_sub_on = vec![dns_sub(
            Some("203.0.113.50"),
            "HTTPS через 203.0.113.50: HTTP 200",
            true,
        )];
        let s = decide(&m, &c);
        assert!(s.found, "{:?}", s);
        assert_eq!(
            s.actions,
            vec![SolutionAction::WriteHosts {
                ip: "203.0.113.50".to_string(),
                domain: "example.com".to_string()
            }]
        );
        assert!(
            s.summary.contains("работает только при включённом обходе"),
            "{}",
            s.summary
        );
    }

    /// Инцидент 12.11.26 (rr7 googlevideo): DoH-адрес, который DNS и так
    /// отдаёт, не является «решением» — hosts лишь заморозит узел, к которому
    /// имя уже резолвится. Пин не предлагается, оговорка честно называет
    /// причину: достижимость, а не имя.
    #[test]
    fn hosts_pin_of_dns_known_ip_is_not_offered() {
        let mut c = empty_classification();
        let mut m = meta(probe(Verdict::IpUnreachable, Some(HttpResult::Timeout), None));
        // DoH-адрес == адрес системного DNS (primary_ips фикстуры — "1.2.3.4").
        m.main_dns_sub_on = vec![dns_sub(Some("1.2.3.4"), "HTTPS через 1.2.3.4: HTTP 200", true)];
        let s = decide(&m, &c);
        assert!(
            !s.actions
                .iter()
                .any(|a| matches!(a, SolutionAction::WriteHosts { .. })),
            "пин адреса, который DNS отдаёт и так, — нулевой эффект: {:?}",
            s.actions
        );
        let reason = s.none_reason.expect("решения нет — причина обязана быть");
        assert!(
            reason.contains("не изменит исход"),
            "честная оговорка про бесполезность пина: {}",
            reason
        );
    }

    /// Заметка в строке решения — из ТОЙ ЖЕ DoH-записи, что дала IP, а не от
    /// первого совпавшего по адресу сервиса (инцидент 12.11.26: в строке
    /// «решения» красовался чужой «таймаут» при ok-пробе того же адреса).
    #[test]
    fn solution_note_comes_from_the_same_sub() {
        let mut c = empty_classification();
        let mut m = meta(probe(Verdict::IpUnreachable, Some(HttpResult::Timeout), None));
        m.main_dns_sub_on = vec![
            dns_sub(Some("203.0.113.50"), "HTTPS через 203.0.113.50: таймаут", false),
            dns_sub(Some("203.0.113.50"), "HTTPS через 203.0.113.50: HTTP 200", true),
        ];
        let s = decide(&m, &c);
        assert!(s.found, "{:?}", s);
        assert!(
            s.summary.contains("HTTP 200"),
            "заметка обязана быть от ok-суба, давшего IP: {}",
            s.summary
        );
        assert!(
            !s.summary.contains("таймаут"),
            "чужая заметка таймаута в строке решения — та же ложь: {}",
            s.summary
        );
    }

    /// Текстовый блок обязан совпадать по смыслу с данными решения.
    #[test]
    fn report_block_matches_solution_data() {
        let found = SiteSolution {
            found: true,
            summary: "добавить в исключения обхода: sostav.ru".to_string(),
            actions: vec![SolutionAction::AddToExcludeList {
                domains: vec!["sostav.ru".to_string()],
            }],
            none_reason: None,
        };
        let b = report_block(&found);
        assert!(b.contains("ИТОГ АНАЛИЗА"), "{}", b);
        assert!(b.contains("НАЙДЕННОЕ РЕШЕНИЕ"), "{}", b);
        assert!(b.contains("sostav.ru"), "{}", b);

        let none = SiteSolution {
            found: false,
            summary: String::new(),
            actions: Vec::new(),
            none_reason: Some("нужен VPN".to_string()),
        };
        let b = report_block(&none);
        assert!(b.contains("РЕШЕНИЕ НЕ НАЙДЕНО"), "{}", b);
        assert!(b.contains("нужен VPN"), "{}", b);
    }

    // ---- Кейс api.messenger.yandex.net 27.10.26: домен накрыт исключениями ----

    fn excluded_meta(p: DomainProbe, entries: &[&str]) -> ReportMeta {
        let mut m = meta(p);
        m.exclude_set = entries.iter().map(|e| e.to_string()).collect();
        m
    }

    /// Домен «заблокирован сам» (нужен обход), но накрыт записью исключений
    /// (yandex.net накрывает api.messenger.yandex.net): в winws исключения
    /// проверяются раньше include-листов, так что совет «добавить в
    /// general-лист» — ложь: кнопка «Починить» отчиталась бы об успехе,
    /// а сайт остался бы сломан. Регресс на ложь итога.
    #[test]
    fn exclude_covered_domain_never_gets_bypass_action() {
        let mut c = empty_classification();
        c.need_bypass = vec!["api.messenger.yandex.net".to_string()];
        let m = excluded_meta(
            probe(Verdict::IpReset, Some(HttpResult::Rst), None),
            &["yandex.net"],
        );
        let s = decide(&m, &c);
        assert!(
            !s.actions
                .iter()
                .any(|a| matches!(a, SolutionAction::AddToBypassList { .. })),
            "покрытый исключениями домен нельзя звать в обход: {:?}",
            s.actions
        );
        assert!(!s.found, "{:?}", s);
        let reason = s.none_reason.unwrap();
        assert!(reason.contains("исключени"), "{:?}", reason);
        assert!(reason.contains("yandex.net"), "{:?}", reason);
    }

    /// Домен, уже сидящий в исключениях, не получает повторный совет
    /// «добавить в исключения» — это совет-дубликат (нулевая польза).
    #[test]
    fn already_excluded_domain_never_gets_exclude_action() {
        let mut c = empty_classification();
        c.bypass_breaks = vec![("example.com".to_string(), "err".to_string())];
        let m = excluded_meta(
            probe(Verdict::Open, Some(HttpResult::Ok(200)), Some(IpSource::SystemDns)),
            &["example.com"],
        );
        let s = decide(&m, &c);
        assert!(
            !s.actions
                .iter()
                .any(|a| matches!(a, SolutionAction::AddToExcludeList { .. })),
            "повторное «в исключения» — нулевой эффект: {:?}",
            s.actions
        );
        assert!(!s.found, "{:?}", s);
        assert!(
            s.none_reason.as_ref().unwrap().contains("уже в исключениях"),
            "{:?}",
            s.none_reason
        );
    }

    /// Исключённый домен среди нескольких кандидатов: рабочая часть решения
    /// сохраняется, исключённый — только честной оговоркой в summary.
    #[test]
    fn mixed_bypass_candidates_keep_action_and_caveat() {
        let mut c = empty_classification();
        c.need_bypass = vec!["blocked.example".to_string(), "api.messenger.yandex.net".to_string()];
        let m = excluded_meta(
            probe(Verdict::IpReset, Some(HttpResult::Rst), None),
            &["yandex.net"],
        );
        let s = decide(&m, &c);
        assert!(s.found, "{:?}", s);
        assert!(
            s.actions.iter().any(|a| matches!(a,
                SolutionAction::AddToBypassList { domains } if domains == &vec!["blocked.example".to_string()])),
            "рабочий кандидат должен остаться в решении: {:?}",
            s.actions
        );
        assert!(
            s.summary.contains("исключени") && s.summary.contains("yandex.net"),
            "оговорка обязана попасть в итог: {}",
            s.summary
        );
    }

    /// Serde-контракт для фронтенда: тег типа и имена полей в camelCase.
    #[test]
    fn serde_contract_is_stable() {
        let s = SiteSolution {
            found: true,
            summary: "x".to_string(),
            actions: vec![
                SolutionAction::WriteHosts {
                    ip: "1.2.3.4".to_string(),
                    domain: "example.com".to_string(),
                },
                SolutionAction::AddToBypassList {
                    domains: vec!["a.ru".to_string()],
                },
            ],
            none_reason: None,
        };
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["found"], true);
        assert_eq!(v["actions"][0]["type"], "writeHosts");
        assert_eq!(v["actions"][0]["ip"], "1.2.3.4");
        assert_eq!(v["actions"][1]["type"], "addToBypassList");
    }

    // ---- «Починить все»: слияние пачки решений в одно ----

    fn sol(
        summary: &str,
        actions: Vec<SolutionAction>,
    ) -> SiteSolution {
        SiteSolution {
            found: true,
            actions,
            summary: summary.to_string(),
            none_reason: None,
        }
    }

    /// Действия собираются по типам в порядке приоритета decide, домены и
    /// пары (ip, домен) дедуплицируются.
    #[test]
    fn merge_dedups_and_keeps_priority_order() {
        let batch = vec![
            sol(
                "s1",
                vec![
                    SolutionAction::WriteHosts {
                        ip: "1.2.3.4".to_string(),
                        domain: "a.com".to_string(),
                    },
                    SolutionAction::AddToBypassList {
                        domains: vec!["b.com".to_string()],
                    },
                ],
            ),
            sol(
                "s2",
                vec![
                    SolutionAction::AddToExcludeList {
                        domains: vec!["c.com".to_string(), "b.com".to_string()],
                    },
                    SolutionAction::AddToBypassList {
                        domains: vec!["b.com".to_string(), "d.com".to_string()],
                    },
                    SolutionAction::WriteHosts {
                        ip: "1.2.3.4".to_string(),
                        domain: "a.com".to_string(),
                    },
                    SolutionAction::WriteHosts {
                        ip: "5.6.7.8".to_string(),
                        domain: "a.com".to_string(),
                    },
                ],
            ),
        ];
        let m = merge_solutions(&batch);
        assert!(m.found);
        // b.com был и в исключениях, и в обходе: остаётся ТОЛЬКО в исключениях —
        // в winws они проверяются раньше include-листов, обходная запись
        // для исключённого домена не действует.
        assert_eq!(
            m.actions,
            vec![
                SolutionAction::AddToExcludeList {
                    domains: vec!["c.com".to_string(), "b.com".to_string()]
                },
                SolutionAction::AddToBypassList {
                    domains: vec!["d.com".to_string()]
                },
                SolutionAction::WriteHosts {
                    ip: "1.2.3.4".to_string(),
                    domain: "a.com".to_string()
                },
                SolutionAction::WriteHosts {
                    ip: "5.6.7.8".to_string(),
                    domain: "a.com".to_string()
                },
            ],
            "порядок: исключения → обход → hosts, дубликаты и противоречия убраны: {:?}",
            m.actions
        );
        assert_eq!(m.summary, "s1; s2");
    }

    /// Пустая/безрешительная пачка — честное «решения нет», не found=true
    /// с пустым списком действий.
    #[test]
    fn merge_empty_batch_is_honest_none() {
        let none = SiteSolution {
            found: false,
            actions: Vec::new(),
            summary: String::new(),
            none_reason: Some("x".to_string()),
        };
        let m = merge_solutions(&[none.clone(), none]);
        assert!(!m.found, "{:?}", m);
        assert!(m.none_reason.is_some());
    }

    /// Удаление записи для домена, получающего в той же пачке новую живую
    /// запись, отбрасывается: WriteHosts сам заменяет прежние строки.
    #[test]
    fn merge_write_hosts_beats_remove_hosts() {
        let batch = vec![
            sol(
                "s1",
                vec![SolutionAction::RemoveHosts { domain: "a.com".to_string() }],
            ),
            sol(
                "s2",
                vec![SolutionAction::WriteHosts {
                    ip: "1.2.3.4".to_string(),
                    domain: "a.com".to_string(),
                }],
            ),
        ];
        let m = merge_solutions(&batch);
        assert_eq!(
            m.actions,
            vec![SolutionAction::WriteHosts {
                ip: "1.2.3.4".to_string(),
                domain: "a.com".to_string()
            }],
            "{:?}",
            m.actions
        );
    }

    // ---- Мёртвая запись hosts (кейс 30.10.26 «прописали IP — он умер») ----

    fn pin(ip: &str, http: HttpResult) -> crate::site_probe::HostsPin {
        crate::site_probe::HostsPin {
            domain: "example.com".to_string(),
            ip: ip.to_string(),
            http,
            dpi_gui: true,
        }
    }

    /// Ручная запись hosts (без метки DPI_GUI) — чистильщику недоступна.
    fn pin_manual(ip: &str, http: HttpResult) -> crate::site_probe::HostsPin {
        crate::site_probe::HostsPin {
            domain: "example.com".to_string(),
            ip: ip.to_string(),
            http,
            dpi_gui: false,
        }
    }

    /// DNS-путь сломан (подмена), но DoH нашёл живой адрес — мёртвая запись
    /// заменяется живой, а не удаляется.
    #[test]
    fn dead_pin_with_doh_working_ip_gives_replacement() {
        let mut m = meta(probe(
            Verdict::DnsBlocked,
            Some(HttpResult::Ok(200)),
            Some(IpSource::Doh),
        ));
        m.hosts_pins = vec![pin("1.2.3.4", HttpResult::Rst)];
        let s = decide(&m, &empty_classification());
        assert!(s.found, "{:?}", s);
        assert_eq!(
            s.actions,
            vec![SolutionAction::WriteHosts {
                ip: "5.6.7.8".to_string(),
                domain: "example.com".to_string()
            }],
            "{:?}",
            s.actions
        );
        assert!(s.summary.contains("заменить"), "{}", s.summary);
        assert!(s.summary.contains("1.2.3.4"), "{}", s.summary);
    }

    /// DNS-путь открыт — мёртвая запись только мешает: убрать, не заменять.
    #[test]
    fn dead_pin_with_open_dns_path_gives_remove() {
        let mut m = meta(probe(
            Verdict::Open,
            Some(HttpResult::Ok(200)),
            Some(IpSource::SystemDns),
        ));
        m.hosts_pins = vec![pin("1.2.3.4", HttpResult::Timeout)];
        let s = decide(&m, &empty_classification());
        assert!(s.found, "{:?}", s);
        assert_eq!(
            s.actions,
            vec![SolutionAction::RemoveHosts { domain: "example.com".to_string() }],
            "{:?}",
            s.actions
        );
        assert!(s.summary.contains("убрать"), "{}", s.summary);
        assert!(s.summary.contains("открывается по DNS"), "{}", s.summary);
    }

    /// DNS-путь сломан, рабочего адреса нет — запись убирается, в summary
    /// честно назван вердикт DNS-пути (удаление ≠ «сайт починен»).
    #[test]
    fn dead_pin_broken_path_no_replacement_gives_remove_with_verdict() {
        let mut m = meta(probe(Verdict::IpReset, Some(HttpResult::Rst), None));
        m.hosts_pins = vec![pin("1.2.3.4", HttpResult::Rst)];
        let s = decide(&m, &empty_classification());
        assert!(s.found, "{:?}", s);
        assert_eq!(
            s.actions,
            vec![SolutionAction::RemoveHosts { domain: "example.com".to_string() }],
            "{:?}",
            s.actions
        );
        assert!(s.summary.contains("СБРОС СОЕДИНЕНИЯ"), "{}", s.summary);
    }

    /// Мёртвая РУЧНАЯ запись (без метки приложения): чистильщик её не удалит —
    /// честный none с ручной инструкцией вместо ложного «кнопка применит»
    /// (кейс 05.11.26 web.telegram.org).
    #[test]
    fn manual_dead_pin_gets_honest_none() {
        let mut m = meta(probe(Verdict::IpUnreachable, Some(HttpResult::Timeout), None));
        m.hosts_pins = vec![pin_manual("1.2.3.4", HttpResult::Timeout)];
        let s = decide(&m, &empty_classification());
        assert!(!s.found, "{:?}", s);
        assert!(s.actions.is_empty(), "{:?}", s.actions);
        let reason = s.none_reason.expect("none_reason обязана быть");
        assert!(reason.contains("вручную"), "{}", reason);
        assert!(reason.contains("1.2.3.4"), "{}", reason);
    }

    /// Живая запись hosts обычный ход решения не меняет (hosts не при чём).
    #[test]
    fn alive_pin_keeps_regular_flow() {
        let mut m = meta(probe(
            Verdict::DnsBlocked,
            Some(HttpResult::Ok(200)),
            Some(IpSource::Doh),
        ));
        m.hosts_pins = vec![pin("1.2.3.4", HttpResult::Ok(200))];
        let s = decide(&m, &empty_classification());
        assert!(s.found, "{:?}", s);
        assert_eq!(
            s.actions,
            vec![SolutionAction::WriteHosts {
                ip: "5.6.7.8".to_string(),
                domain: "example.com".to_string()
            }],
            "обычный hosts-совет по подмене DNS: {:?}",
            s.actions
        );
    }

    /// Сломанность записи: живой HTTP — единственный «не сломан» ответ.
    #[test]
    fn hosts_pin_broken_criterion() {
        use crate::site_probe::hosts_pin_is_broken;
        assert!(!hosts_pin_is_broken(&HttpResult::Ok(200)));
        assert!(hosts_pin_is_broken(&HttpResult::Rst));
        assert!(hosts_pin_is_broken(&HttpResult::Timeout));
        assert!(hosts_pin_is_broken(&HttpResult::Forbidden(403)));
        assert!(hosts_pin_is_broken(&HttpResult::BlockPage));
    }

    /// Serde-контракт нового действия: тег removeHosts.
    #[test]
    fn serde_remove_hosts_tag() {
        let s = SiteSolution {
            found: true,
            summary: "x".to_string(),
            actions: vec![SolutionAction::RemoveHosts { domain: "a.com".to_string() }],
            none_reason: None,
        };
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["actions"][0]["type"], "removeHosts");
        assert_eq!(v["actions"][0]["domain"], "a.com");
    }

    // ---- Инцидент 31.10.26 (opencode): фильтр «больших ClientHello» ----

    /// Главный домен открыт классическим TLS, но большой ClientHello дропается.
    fn big_ch_probe(host: &str, dropped: bool, alt_ip: Option<&str>) -> DomainProbe {
        let mut p = probe(Verdict::Open, Some(HttpResult::Ok(200)), Some(IpSource::Doh));
        p.host = host.to_string();
        p.big_ch_dropped = Some(dropped);
        p.big_ch_working_ip = alt_ip.map(|s| s.to_string());
        p
    }

    /// Домен не покрыт списками: единственное лечение — в обход.
    #[test]
    fn big_ch_uncovered_domain_gets_bypass_action() {
        let m = meta(big_ch_probe("opencode.ai", true, None));
        let s = decide(&m, &empty_classification());
        assert!(s.found, "{:?}", s);
        assert_eq!(
            s.actions,
            vec![SolutionAction::AddToBypassList {
                domains: vec!["opencode.ai".to_string()]
            }]
        );
        assert!(s.summary.contains("большие ClientHello"), "{}", s.summary);
    }

    /// Юзерская запись исключений: убрать из исключений + добавить в обход.
    #[test]
    fn big_ch_excluded_domain_gets_remove_and_bypass() {
        let mut m = meta(big_ch_probe("opencode.ai", true, None));
        m.exclude_set = std::iter::once("opencode.ai".to_string()).collect();
        m.user_exclude_entries = m.exclude_set.clone();
        let s = decide(&m, &empty_classification());
        assert!(s.found, "{:?}", s);
        assert_eq!(
            s.actions,
            vec![
                SolutionAction::RemoveFromExcludeList {
                    domains: vec!["opencode.ai".to_string()]
                },
                SolutionAction::AddToBypassList {
                    domains: vec!["opencode.ai".to_string()]
                },
            ]
        );
    }

    /// Дефолтная запись исключений (в юзерском файле её нет): обещать
    /// удаление ложь, «добавить в обход» тоже ложь (исключения сильнее
    /// include-листов) — честное «решения нет».
    #[test]
    fn big_ch_default_exclude_entry_is_honest_none() {
        let mut m = meta(big_ch_probe("api.messenger.yandex.net", true, None));
        m.exclude_set = std::iter::once("yandex.net".to_string()).collect();
        m.user_exclude_entries = std::collections::HashSet::new();
        let s = decide(&m, &empty_classification());
        assert!(!s.found, "{:?}", s);
        assert!(s.actions.is_empty());
        assert!(s.none_reason.unwrap().contains("большие ClientHello"));
    }

    /// Домен уже покрыт обходом, но большой ClientHello дропается, и проба
    /// нашла edge, который проходит: hosts на этот edge.
    #[test]
    fn big_ch_covered_with_alt_ip_suggests_hosts_edge() {
        let m = bypass_meta(
            big_ch_probe("opencode.ai", true, Some("8.47.69.5")),
            &["opencode.ai"],
        );
        let s = decide(&m, &empty_classification());
        assert!(s.found, "{:?}", s);
        assert_eq!(
            s.actions,
            vec![SolutionAction::WriteHosts {
                ip: "8.47.69.5".to_string(),
                domain: "opencode.ai".to_string(),
            }]
        );
    }

    /// Домен покрыт обходом, edge не найден: «чинить нечего» здесь ложь —
    /// честная причина вместо неё.
    #[test]
    fn big_ch_covered_without_alt_ip_is_honest_none() {
        let m = bypass_meta(big_ch_probe("opencode.ai", true, None), &["opencode.ai"]);
        let s = decide(&m, &empty_classification());
        assert!(!s.found, "{:?}", s);
        assert!(s.none_reason.unwrap().contains("большие ClientHello"));
    }

    /// Обход ломает домен: исключения приоритетнее ветки big-CH
    /// (большой ClientHello подождёт следующего анализа).
    #[test]
    fn big_ch_yields_to_bypass_breaks() {
        let mut c = empty_classification();
        c.bypass_breaks = vec![("opencode.ai".to_string(), "rst".to_string())];
        let m = meta(big_ch_probe("opencode.ai", true, None));
        let s = decide(&m, &c);
        assert_eq!(
            s.actions,
            vec![SolutionAction::AddToExcludeList {
                domains: vec!["opencode.ai".to_string()]
            }],
            "исключения должны победить: {:?}",
            s
        );
    }

    /// merge_solutions: удаления из исключений дедуплицируются и не теряют
    /// обходную запись того же домена.
    #[test]
    fn merge_solutions_keeps_remove_from_exclude_with_bypass() {
        let a = SiteSolution {
            found: true,
            actions: vec![
                SolutionAction::RemoveFromExcludeList {
                    domains: vec!["opencode.ai".to_string()]
                },
                SolutionAction::AddToBypassList {
                    domains: vec!["opencode.ai".to_string()]
                },
            ],
            summary: "x".to_string(),
            none_reason: None,
        };
        let b = SiteSolution {
            found: true,
            actions: vec![SolutionAction::RemoveFromExcludeList {
                domains: vec!["opencode.ai".to_string()]
            }],
            summary: "y".to_string(),
            none_reason: None,
        };
        let m = merge_solutions(&[a, b]);
        let removes = m
            .actions
            .iter()
            .filter(|a| matches!(a, SolutionAction::RemoveFromExcludeList { .. }))
            .count();
        assert_eq!(removes, 1, "дедуп удалений: {:?}", m.actions);
        assert!(
            m.actions.iter().any(|a| matches!(
                a,
                SolutionAction::AddToBypassList { domains }
                    if domains == &vec!["opencode.ai".to_string()]
            )),
            "обходная запись не потерялась: {:?}",
            m.actions
        );
    }

    /// Противоречие пачки: «убрать из исключений» против «добавить в
    /// исключения» — побеждает добавление (безопаснее не выключать обход).
    #[test]
    fn merge_solutions_exclude_add_beats_remove() {
        let remove = SiteSolution {
            found: true,
            actions: vec![SolutionAction::RemoveFromExcludeList {
                domains: vec!["a.com".to_string()]
            }],
            summary: String::new(),
            none_reason: None,
        };
        let add = SiteSolution {
            found: true,
            actions: vec![SolutionAction::AddToExcludeList {
                domains: vec!["a.com".to_string()]
            }],
            summary: String::new(),
            none_reason: None,
        };
        let m = merge_solutions(&[remove, add]);
        assert!(
            !m.actions
                .iter()
                .any(|a| matches!(a, SolutionAction::RemoveFromExcludeList { .. })),
            "удаление при противоречии должно отпасть: {:?}",
            m.actions
        );
        assert!(
            m.actions
                .iter()
                .any(|a| matches!(a, SolutionAction::AddToExcludeList { .. }))
        );
    }

    /// Serde-контракт: тег нового действия removeFromExcludeList.
    #[test]
    fn serde_remove_from_exclude_tag() {
        let s = SiteSolution {
            found: true,
            summary: "x".to_string(),
            actions: vec![SolutionAction::RemoveFromExcludeList {
                domains: vec!["opencode.ai".to_string()],
            }],
            none_reason: None,
        };
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v["actions"][0]["type"], "removeFromExcludeList");
        assert_eq!(v["actions"][0]["domains"][0], "opencode.ai");
    }
}
