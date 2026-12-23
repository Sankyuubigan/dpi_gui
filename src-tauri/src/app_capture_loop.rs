//! NETWORK-цикл вкладки «Программы»: canonical streamdump NAT.
//! Перед отправкой как результата redirect, так и restore снимается Outbound и
//! запрашиваются checksum в WinDivertAddress — не только в байтах IPv4/TCP/UDP.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::mpsc::SyncSender;
use std::time::Duration;

use crate::app_capture::{self, CaptureState, FlowKey};
use crate::app_packet;
use crate::win_divert;

const RECV_BUF: usize = 0xFFFF;

/// WinDivert NETWORK может не открыться СРАЗУ после жёсткой гибели прошлой
/// GUI: её хендл закрылся аварийно, драйвер в этот момент выгружается, и
/// WinDivertOpen отдаёт 433 (ERROR_NO_SUCH_DEVICE — устройства ещё нет) или
/// 654 (ERROR_DRIVER_FAILED_PRIOR_UNLOAD). Это гонка выгрузки, не сломанный
/// конфиг (живой кейс 21.12.26: 433 через 3с после taskkill GUI, следующий
/// запуск открыл драйвер штатно). Несколько коротких повторов лечат гонку
/// без убийства живого обхода.
const OPEN_RETRY_CODES: [u32; 2] = [433, 654];
const OPEN_ATTEMPTS: u32 = 8;
const OPEN_RETRY_DELAY: Duration = Duration::from_millis(300);

fn open_network_handle_with_retry(
    filter: &str,
) -> Result<win_divert::CaptureHandle, win_divert::WinDivertError> {
    let mut attempt = 1;
    loop {
        match win_divert::open_capture_handle_with_priority(
            filter, win_divert::APP_ROUTE_PRIORITY,
        ) {
            Ok(handle) => return Ok(handle),
            Err(err) => {
                let retryable = OPEN_RETRY_CODES.contains(&err.code);
                if !retryable || attempt >= OPEN_ATTEMPTS {
                    return Err(err);
                }
                log::warn!(
                    "[AppRouting] WinDivert NETWORK не открылся (код {}) — драйвер ещё выгружается, повтор {}/{} через {}мс",
                    err.code, attempt, OPEN_ATTEMPTS - 1, OPEN_RETRY_DELAY.as_millis()
                );
                attempt += 1;
                std::thread::sleep(OPEN_RETRY_DELAY);
            }
        }
    }
}

pub fn run(
    health: Arc<crate::app_capture::DispatcherHealth>,
    ready: Option<SyncSender<Result<usize, String>>>,
) -> Result<(), String> {
    let filter = app_capture::network_filter();
    let handle = match open_network_handle_with_retry(&filter) {
        Ok(handle) => handle,
        Err(e) => {
            let message = format!("WinDivert NETWORK открыть не удалось: {}", e);
            if let Some(ready) = ready { let _ = ready.send(Err(message.clone())); }
            return Err(message);
        }
    };
    if let Some(ready) = ready {
        if ready.send(Ok(handle.raw() as usize)).is_err() {
            return Err("NETWORK readiness: владелец диспетчера уже отменил запуск".into());
        }
    }
    // Health (09-Q3): хендл реально открыт — ensure_dispatcher по этому
    // признаку отличает живой recv от зависания на закрытом хендле.
    health.handle_open.store(true, std::sync::atomic::Ordering::SeqCst);
    health.stopping.store(false, std::sync::atomic::Ordering::SeqCst);
    for (_, st) in app_capture::active_states() { st.refresh_mihomo_pid(); }
    log::info!(
        "[AppRouting][streamdump-v1] NETWORK-хендл открыт (приоритет +1000, версия {}) фильтр=[{}]",
        env!("CARGO_PKG_VERSION"), filter,
    );

    let mut buf = vec![0u8; RECV_BUF];
    let mut addr = win_divert::WinDivertAddress {
        timestamp: 0, bitfields: 0, reserved2: 0, union_data: [0u8; 64],
    };
    // Диагностика «жив ли recv вообще»: счётчик ДО process_packet. Раньше
    // нулевые счётчики в flush не различали «поток мёртв» и «пакеты в тихих
    // ветках» — при живом трафике в системе лог был пуст. Счётчик живёт в
    // DispatcherHealth (09-Q3): виден ensure_dispatcher и после рестартов.
    let mut last_diag = std::time::Instant::now();
    while !app_capture::active_states().is_empty() {
        let n = match win_divert::recv_raw_packet(handle.raw(), &mut buf, &mut addr) {
            Ok(n) => n,
            Err(e) => {
                if e.code == 232 || app_capture::active_states().is_empty() { break; }
                if e.code != 995 {
                    log::warn!("[AppRouting] recv: {}", e);
                    if let Some((_, st)) = app_capture::active_states().into_iter().next() {
                        st.bump_stat(|s| s.errors = s.errors.saturating_add(1));
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        if n == 0 { break; }
        let packets_seen = health.packets_seen
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if last_diag.elapsed() >= Duration::from_secs(10) {
            last_diag = std::time::Instant::now();
            log::info!("[AppRouting][streamdump-v1] recv жив: пакетов={} generation={} states={} active={:?}",
                packets_seen, health.generation, app_capture::active_states().len(),
                app_capture::active_states().iter().map(|(c, s)| (c.clone(), s.running.load(std::sync::atomic::Ordering::Relaxed))).collect::<Vec<_>>());
        }
        process_packet(&health, &handle, &buf[..n], &addr);
        // Fail-open (10-ответ Q6): серия ошибок инжекта подряд — НЕ теряем
        // пакеты дальше и не рвём сеть: выходим из цикла, CaptureHandle
        // дропается при return, handle диспетчера освобождается мгновенно.
        if health.send_failing_out() {
            log::error!(
                "[AppRouting] FAIL-OPEN: серия ошибок WinDivertSend (generation={}) — перехват остановлен, сеть освобождена: {}",
                health.generation,
                health.send_last_error().unwrap_or_default()
            );
            break;
        }
    }
    health.handle_open.store(false, std::sync::atomic::Ordering::SeqCst);
    // P0 (02-ответ спеца): диспетчер вышел — релейные потоки каналов ОБЯЗАНЫ
    // выйти тоже. Раньше ставился только running=false, а `stop` оставался
    // false: поток релея продолжал жить, держал relay-порт 5800x, и следующий
    // старт канала вечно падал с `os error 10048`.
    for (_, state) in app_capture::active_states() {
        state.running.store(false, std::sync::atomic::Ordering::Relaxed);
        state.stop.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    Ok(())
}

/// Лёгкий разбор IPv6 для owner-атрибуции (11-ответ Q3): без extension headers
/// (первый next header == TCP/UDP); их обработка не нужна для gauge — таким
/// пакетам owner не назначается, в лист попадёт pid=None.
fn parse_ipv6_owner(pkt: &[u8]) -> Option<(u8, u16, [u8; 16], [u8; 16], u16)> {
    if pkt.len() < 44 || pkt[0] >> 4 != 6 { return None; }
    let proto = pkt[6];
    if proto != 6 && proto != 17 { return None; }
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&pkt[8..24]);
    dst.copy_from_slice(&pkt[24..40]);
    let sport = u16::from_be_bytes([pkt[40], pkt[41]]);
    let dport = u16::from_be_bytes([pkt[42], pkt[43]]);
    Some((proto, sport, src, dst, dport))
}

fn process_packet(
    health: &Arc<crate::app_capture::DispatcherHealth>,
    handle: &win_divert::CaptureHandle,
    pkt: &[u8],
    addr: &win_divert::WinDivertAddress,
) {
    // Первый пакет сессии диспетчера (09-Q5): рассинхрон битовых полей
    // WinDivertAddress виден сразу, а не гадается по косвенным симптомам.
    if !health.first_packet_logged.swap(true, std::sync::atomic::Ordering::SeqCst) {
        log::info!(
            "[AppRouting][streamdump-v1] first-packet-addr generation={} layer={} event={} sniffed={} outbound={} loopback={} impostor={} ipv6={} bitfields=0x{:08x} len={}",
            health.generation, addr.layer(), addr.event(), addr.is_sniffed(),
            addr.is_outbound(), addr.is_loopback(), addr.is_impostor(), addr.is_ipv6(),
            addr.bitfields, pkt.len(),
        );
    }
    let agg_state = app_capture::active_states().into_iter().next().map(|(_, s)| s);
    let agg = agg_state.as_ref();
    macro_rules! reinj {
        () => {
            if let Some(st) = agg { reinject(health, st, handle, pkt, addr); }
            else {
                let result = handle.send_packet(pkt, addr);
                crate::app_capture::note_send_result(health, &result, "reinject");
            }
            return;
        };
    }
    // Тихие ветки (09-Q4): impostor/loopback — РАЗДЕЛЬНО, иначе непонятно,
    // режет ли фильтр наш же инжект или системный loopback.
    if addr.is_impostor() {
        if let Some(st) = agg { st.note_flow("pre_filter_impostor"); }
        reinj!();
    }
    if addr.is_loopback() {
        if let Some(st) = agg { st.note_flow("pre_filter_loopback"); }
        reinj!();
    }
    if addr.is_ipv6() {
        if let Some(st) = agg {
            st.note_flow("ipv6_passthrough");
            // 11-ответ Q3 шаг 1 + явная политика IPv6: атрибуция исходящего
            // IPv6 по AF_INET6 (кэш 1с). При SuppressForMatchedApps режем
            // пакет ТОЛЬКО для процесса, чей маршрут ведёт в активный
            // IPv4-only канал (не own/mihomo, не Direct, не остановленный).
            if addr.is_outbound() {
                if let Some((proto, sport, src, dst, dport)) = parse_ipv6_owner(pkt) {
                    if let Some(owner) = st.note_ipv6_packet(proto, sport, src, dport, dst) {
                        let active = app_capture::active_states();
                        if app_capture::should_suppress_ipv6(&active, &owner) {
                            st.bump_stat(|s| {
                                s.ipv6_suppressed = s.ipv6_suppressed.saturating_add(1)
                            });
                            return;
                        }
                    }
                }
            }
        }
        reinj!();
    }
    let info = match app_packet::parse_ipv4(pkt) {
        Some(v) => v,
        None => {
            if let Some(st) = agg { st.note_flow("parse_failure"); }
            reinj!();
        }
    };
    let Some((sport, dport)) = (match info.protocol {
        6 => app_packet::tcp_ports(pkt, info),
        17 => app_packet::udp_ports(pkt, info),
        _ => None,
    }) else {
        if let Some(st) = agg { st.note_flow("parse_failure"); }
        reinj!();
    };
    // Обычный inbound passthrough. Relay reply — ИСХОДЯЩИЙ пакет, поэтому
    // обрабатывается ниже ДО LAN/own-PID, и сам помечается inbound при инжекции.
    if !addr.is_outbound() {
        if let Some(st) = agg { st.note_flow("inbound_passthrough"); }
        reinj!();
    }

    let active = app_capture::active_states();
    if let Some(st) = active.iter().find(|(_, st)| sport == st.relay_port).map(|(_, st)| st) {
        let Some(flow) = st.find_relay_reply(info.protocol, info.src, dport, info.dst) else {
            st.note_flow("relay_unknown");
            return; // Незнакомый отражённый source-port НИКОГДА не уходит наружу.
        };
        let mut restored = addr.clone();
        let mut packet = pkt.to_vec();
        // dport пакета релея — клиентский порт приложения; local_port flow'а
        // обязан с ним совпадать (07-Q2). Несовпадение = баг записи flow.
        debug_assert_eq!(flow.local_port, dport, "flow.local_port рассинхрон с dport релея");
        if restore_relay_tuple(&mut packet, info, flow.remote_port, flow.local_port).is_none() {
            st.bump_stat(|s| s.errors = s.errors.saturating_add(1));
            return;
        }
        restored.mark_streamdump_inbound(info.protocol);
        let restore_result = handle.send_packet(&packet, &restored);
        crate::app_capture::note_send_result(health, &restore_result, "relay restore inject");
        match restore_result {
            Ok(()) => {
                st.bump_stat(|s| {
                    s.reinjected = s.reinjected.saturating_add(1);
                    match info.protocol {
                        6 => s.relay_reply_tcp = s.relay_reply_tcp.saturating_add(1),
                        _ => s.relay_reply_udp = s.relay_reply_udp.saturating_add(1),
                    }
                });
                // Первый успешный ответ релея на канал — сразу в лог (07-Q1):
                // видно, дошли ли ответы обратно к приложениям, а не только «матч был».
                let kind = if info.protocol == 6 { "relay_reply_tcp" } else { "relay_reply_udp" };
                if st.note_first_once(kind, "", &flow.channel.clone()) {
                    log::info!("[AppRouting] first-reply channel={} proto={}",
                        flow.channel, if info.protocol == 6 { "tcp" } else { "udp" });
                }
            }
            Err(_e) => {
                // Лог ошибки — rate-limited внутри note_send_result (Q6).
                st.bump_stat(|s| s.errors = s.errors.saturating_add(1));
            }
        }
        return;
    }
    if app_capture::is_lan_target(info.dst) { reinj!(); }
    let key: FlowKey = (info.protocol, info.src, sport, info.dst, dport);
    let is_syn = info.protocol == 6 && app_packet::is_tcp_syn(pkt, info);
    // 11-ответ Q9: новый SYN по уже известному ключу => порт клиента
    // переиспользован после рестарта процесса. Старый flow (канал/destination)
    // сбрасываем — он живёт максимум до retain, иначе второй запуск Vesktop
    // унаследовал бы маршрут истёкшего соединения.
    if is_syn {
        for (_, st) in &active { st.remove_flow(&key); }
    }
    if !is_syn && info.protocol == 6
        && !active.iter().any(|(_, st)| st.has_flow(&key))
    {
        // 11-ответ §2 п.4: середина TCP-потока БЕЗ записи (первый SYN проскочил
        // мимо, owner_pid_missing) не должна идти в 58001 — Windows убьёт
        // нативное соединение RST, а передача серверу середины без установки
        // рукопожатия смысла не имеет. Пропускаем как есть напрямую.
        if let Some(st) = agg { st.note_flow("tcp_midstream_passthrough"); }
        reinj!();
    }
    if let Some(st) = active.iter().find_map(|(_, st)| st.touch_flow(&key).map(|_| st)) {
        // UDP-релей не поднялся (bind 10048): не заворачиваем датаграммы в
        // мёртвый порт — честный passthrough с учётом (23.12.26).
        if info.protocol == 17 && !st.udp_running.load(std::sync::atomic::Ordering::Relaxed) {
            st.note_flow("udp_relay_not_running");
            reinj!();
        }
        if let Some((packet, rewritten)) = redirect_relay_tuple(pkt, addr, info.dst, st.relay_port) {
            send_redirect(health, st, handle, &packet, &rewritten, info.protocol);
        } else {
            st.bump_stat(|s| s.errors = s.errors.saturating_add(1));
            reinject(health, st, handle, pkt, addr);
        }
        return;
    }

    let pid = match info.protocol {
        6 => crate::process_owner::find_pid(
            sport, IpAddr::V4(Ipv4Addr::from(info.dst)), dport,
        ),
        17 => crate::process_owner::find_udp_pid(sport),
        _ => None,
    };
    let Some(pid) = pid else {
        if let Some(st) = agg {
            st.note_flow("owner_pid_missing");
            st.note_owner_missing_sample(info.protocol, sport, info.dst, dport);
        }
        reinj!();
    };
    if active.iter().any(|(_, st)| st.is_own_process(pid)) { reinj!(); }
    let Some(exe) = crate::process_owner::exe_path_by_pid(pid) else {
        if let Some(st) = agg { st.note_flow("process_path_unavailable"); }
        reinj!();
    };
    let Some((_, route)) = crate::app_routing::match_route(&exe) else {
        if let Some(st) = agg { st.note_flow_with_route("no_matching_route", Some(&exe), None); }
        reinj!();
    };
    if route.target == crate::app_routing::RouteTarget::Direct {
        if let Some(st) = agg { st.bump_stat(|s| s.direct = s.direct.saturating_add(1)); }
        reinj!();
    }
    let rule_channel = route.channel.clone();
    // Пустой channel (легаси-правило) больше не матчится в app_routing —
    // ветка «взять первый попавшийся канал» была мёртвой и опасной (пакеты
    // уходили в случайный релей). P1 (02-ответ спеца).
    let Some(chan_state) = app_capture::state_for(&rule_channel) else {
        if let Some(st) = agg { st.note_flow("channel_not_running"); }
        reinj!();
    };
    let ready = if rule_channel == crate::channels::DPI {
        crate::process::winws_for_apps_scope_active()
    } else {
        crate::proxy_core::instance_port(&rule_channel).is_some()
    };
    if !ready {
        chan_state.note_flow("channel_not_ready");
        reinject(health, &chan_state, handle, pkt, addr);
        return;
    }
    if info.protocol == 17 && !chan_state.udp_running.load(std::sync::atomic::Ordering::Relaxed) {
        // UDP-релей канала не запущен: не создаём flow и не редиректим,
        // пакет уходит напрямую (UI показывает причину из udp_error).
        chan_state.note_flow("udp_relay_not_running");
        reinject(health, &chan_state, handle, pkt, addr);
        return;
    }
    let Some((packet, rewritten)) = redirect_relay_tuple(
        pkt, addr, info.dst, chan_state.relay_port,
    ) else {
        chan_state.bump_stat(|s| s.errors = s.errors.saturating_add(1));
        reinject(health, &chan_state, handle, pkt, addr);
        return;
    };
    // local_port в RelayFlow — РЕАЛЬНЫЙ порт приложения (sport), НЕ порт релея:
    // restore_relay_tuple пишет его в dst_port ответов релея (07-Q2, баг №1).
    // exe-basename едет в flow для relay-close WARN (13-ответ §5.3).
    let exe_name = exe.replace('/', "\\").rsplit('\\').next().unwrap_or("?").to_string();
    chan_state.remember_flow_full(
        key, sport,
        (IpAddr::V4(Ipv4Addr::from(info.dst)), dport), rule_channel, exe_name,
    );
    chan_state.note_flow_with_route(
        if info.protocol == 6 { "matched_route_tcp" } else { "matched_route_udp" },
        Some(&exe), Some(&route.channel),
    );
    send_redirect(health, &chan_state, handle, &packet, &rewritten, info.protocol);
}

fn redirect_relay_tuple(
    pkt: &[u8], addr: &win_divert::WinDivertAddress,
    remote_ip: [u8; 4], relay_port: u16,
) -> Option<(Vec<u8>, win_divert::WinDivertAddress)> {
    let info = app_packet::parse_ipv4(pkt)?;
    let mut packet = pkt.to_vec();
    app_packet::redirect_tuple_to_relay(&mut packet, info, remote_ip, relay_port)?;
    let mut rewritten = *addr;
    rewritten.mark_streamdump_inbound(info.protocol);
    Some((packet, rewritten))
}

fn restore_relay_tuple(
    pkt: &mut [u8], info: app_packet::Ipv4Info,
    remote_port: u16, client_port: u16,
) -> Option<()> {
    // src=client_ip:relay_port, dst=remote_ip:client_port. Caller уже проверил
    // точный flow по этим адресам и dport; identity не выводится из newest flow.
    app_packet::restore_tuple_from_relay(pkt, info, remote_port, client_port)
}

fn send_redirect(
    health: &Arc<crate::app_capture::DispatcherHealth>,
    st: &Arc<CaptureState>, handle: &win_divert::CaptureHandle,
    packet: &[u8], addr: &win_divert::WinDivertAddress, proto: u8,
) {
    let result = handle.send_packet(packet, addr);
    crate::app_capture::note_send_result(health, &result, "inject");
    match result {
        Ok(()) => st.bump_stat(|s| {
            s.redirected = s.redirected.saturating_add(1);
            match proto {
                6 => s.redirected_tcp = s.redirected_tcp.saturating_add(1),
                _ => s.redirected_udp = s.redirected_udp.saturating_add(1),
            }
        }),
        // Лог ошибки — rate-limited внутри note_send_result (Q6).
        Err(_e) => {
            st.bump_stat(|s| s.errors = s.errors.saturating_add(1));
        }
    }
}

fn reinject(
    health: &Arc<crate::app_capture::DispatcherHealth>,
    state: &Arc<CaptureState>, handle: &win_divert::CaptureHandle,
    pkt: &[u8], addr: &win_divert::WinDivertAddress,
) {
    let result = handle.send_packet(pkt, addr);
    crate::app_capture::note_send_result(health, &result, "reinject");
    match result {
        Ok(()) => state.bump_stat(|s| s.reinjected = s.reinjected.saturating_add(1)),
        // Лог ошибки — rate-limited внутри note_send_result (Q6).
        Err(_e) => {
            state.bump_stat(|s| s.errors = s.errors.saturating_add(1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(proto: u8) -> Vec<u8> {
        let mut p = vec![0u8; if proto == 6 { 40 } else { 28 }];
        p[0] = 0x45;
        let total_len = p.len() as u16;
        p[2..4].copy_from_slice(&total_len.to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&[192, 168, 1, 5]);
        p[16..20].copy_from_slice(&[8, 8, 8, 8]);
        p[20..22].copy_from_slice(&51000u16.to_be_bytes());
        p[22..24].copy_from_slice(&(if proto == 6 { 443 } else { 3478 } as u16).to_be_bytes());
        if proto == 17 { p[24..26].copy_from_slice(&8u16.to_be_bytes()); }
        p
    }

    fn direction() -> win_divert::WinDivertAddress {
        win_divert::WinDivertAddress {
            timestamp: 7, bitfields: 1 << 17, reserved2: 0, union_data: [0u8; 64],
        }
    }

    #[test]
    fn impostor_filter_is_hardcoded_in_capture_filter() {
        assert!(app_capture::network_filter().contains("not impostor"));
    }

    #[test]
    fn first_and_subsequent_packets_are_redirected_with_nat_identity() {
        for proto in [6, 17] {
            let mut original = sample(proto);
            let info = app_packet::parse_ipv4(&original).unwrap();
            if proto == 6 { original[32] = 0x02; }
            let key = (proto, info.src, 51000, info.dst, if proto == 6 { 443 } else { 3478 });
            let state = CaptureState::new_with_port(58001);
            // local_port — клиентский порт приложения (sport), как в process_packet.
            state.remember_flow_ch(key, 51000, (IpAddr::V4(Ipv4Addr::from(info.dst)), key.4), "dpi".into());
            for packet in [original.clone(), sample(proto)] {
                assert!(state.touch_flow(&key).is_some());
                let (packet, addr) = redirect_relay_tuple(&packet, &direction(), info.dst, 58001).unwrap();
                let reflected = app_packet::parse_ipv4(&packet).unwrap();
                assert_eq!(reflected.src, [8, 8, 8, 8]);
                assert_eq!(reflected.dst, [192, 168, 1, 5]);
                assert_eq!(app_packet::tcp_ports(&packet, reflected).or_else(|| app_packet::udp_ports(&packet, reflected)), Some((51000, 58001)));
                assert!(!addr.is_outbound());
                assert_eq!(addr.bitfields & (1 << 21), 1 << 21);
                assert_eq!(addr.bitfields & (if proto == 6 { 1 << 22 } else { 1 << 23 }) != 0, true);
            }
        }
    }

    #[test]
    fn relay_restore_is_exact_and_marks_correct_checksum_protocol() {
        let state = CaptureState::new_with_port(58001);
        state.remember_flow_ch(
            (6, [192, 168, 1, 5], 51000, [8, 8, 8, 8], 443),
            51000, (IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443), "dpi".into(),
        );
        assert!(state.find_relay_reply(6, [192, 168, 1, 5], 51000, [8, 8, 8, 8]).is_some());
        assert!(state.find_relay_reply(6, [192, 168, 1, 6], 51000, [8, 8, 8, 8]).is_none());
        let mut packet = sample(6);
        let info = app_packet::parse_ipv4(&packet).unwrap();
        app_packet::redirect_tuple_to_relay(&mut packet, info, [8, 8, 8, 8], 58001).unwrap();
        rewrite_reverse(&mut packet);
        let reflected = app_packet::parse_ipv4(&packet).unwrap();
        restore_relay_tuple(&mut packet, reflected, 443, 51000).unwrap();
        assert_eq!(app_packet::tcp_ports(&packet, app_packet::parse_ipv4(&packet).unwrap()), Some((443, 51000)));
    }

    fn rewrite_reverse(packet: &mut [u8]) {
        let info = app_packet::parse_ipv4(packet).unwrap();
        app_packet::rewrite_tuple_and_checksums(
            packet, info, info.dst, 58001, info.src, 51000,
        ).unwrap();
    }

    /// Регресс 07-Q2 (баг №1): полная цепочка record→lookup→restore обязана
    /// возвращать ответы на РЕАЛЬНЫЕ порты приложения (51000/53555), а не на
    /// порт релея 58001. Раньше старые тесты зашивали 58001 в remember_flow_ch
    /// и баг не ловился. Здесь local_port берётся как в process_packet —
    /// из sport исходящего пакета, через тот же remember_flow_ch.
    /// Сквозной цикл streamdump NAT одним тестом (09-Q7): исходящий SYN
    /// приложения -> redirect к релею -> отражённый SYN-ACK релея (58001)
    /// -> find_relay_reply по клиентскому порту -> restore обратно
    /// приложению. local_port flow'а НЕ подставляется вручную: он берётся
    /// из распарсенного sport исходящего пакета тем же путём, что в
    /// process_packet (remember_flow_ch(key, sport, ...)). Старый
    /// reply_destination_is_client_port_not_relay_port покрывает только
    /// вторую половину; здесь цепочка целиком с обеих сторон NAT.
    #[test]
    fn streamdump_full_cycle_syn_reflect_restore_keeps_client_port() {
        let state = CaptureState::new_with_port(58001);
        // 1) SYN приложения: 192.168.1.5:51000 -> 8.8.8.8:443 (TCP, seq=0).
        let mut syn = sample(6);
        syn[32] = 0x02;
        let sinfo = app_packet::parse_ipv4(&syn).unwrap();
        let (sport, dport) = app_packet::tcp_ports(&syn, sinfo).unwrap();
        assert_eq!((sport, dport), (51000, 443));
        let key: FlowKey = (6, sinfo.src, sport, sinfo.dst, dport);
        // Как process_packet при первом матче: remember по sport.
        state.remember_flow_ch(
            key, sport, (IpAddr::V4(Ipv4Addr::from(sinfo.dst)), dport), "dpi".into(),
        );
        // 2) Redirect к релею: reflected dst=192.168.1.5, src-порт 51000,
        // dst-порт релея 58001, Outbound снят, checksum-биты стоят.
        let (redirected, raddr) = redirect_relay_tuple(&syn, &direction(), sinfo.dst, 58001).unwrap();
        let rinfo = app_packet::parse_ipv4(&redirected).unwrap();
        assert_eq!(app_packet::tcp_ports(&redirected, rinfo), Some((51000, 58001)));
        assert_eq!(rinfo.dst, [192, 168, 1, 5]);
        assert!(!raddr.is_outbound());
        assert_eq!(raddr.bitfields & (1 << 21), 1 << 21);
        assert_eq!(raddr.bitfields & (1 << 22), 1 << 22);
        // 3) Релей отвечает: его пакет отражён как 58001 -> 51000 с src
        // 192.168.1.5 (relay bind 0.0.0.0). Имитируем нарезкой reverse.
        let mut reply = redirected.clone();
        app_packet::rewrite_tuple_and_checksums(
            &mut reply, rinfo, rinfo.dst, 58001, rinfo.src, 51000,
        ).unwrap();
        let reply_info = app_packet::parse_ipv4(&reply).unwrap();
        assert_eq!(app_packet::tcp_ports(&reply, reply_info), Some((58001, 51000)));
        // 4) Capture: sport == relay_port -> find_relay_reply по
        // (proto, client_ip, dport=клиентский порт, remote_ip).
        let (_, reply_dport) = app_packet::tcp_ports(&reply, reply_info).unwrap();
        let flow = state
            .find_relay_reply(6, reply_info.src, reply_dport, reply_info.dst)
            .expect("flow найден по клиентскому порту из пакета релея");
        assert_eq!(flow.local_port, sport, "local_port — клиентский sport, не 58001");
        // 5) Restore: dst_port ответа снова 51000, src — настоящий сервер.
        let mut restored_addr = raddr;
        restore_relay_tuple(&mut reply, reply_info, flow.remote_port, flow.local_port).unwrap();
        restored_addr.mark_streamdump_inbound(6);
        let finfo = app_packet::parse_ipv4(&reply).unwrap();
        assert_eq!(finfo.src, [8, 8, 8, 8], "src восстановлен как адрес сервера");
        assert_eq!(finfo.dst, [192, 168, 1, 5], "dst восстановлен как адрес клиента");
        assert_eq!(app_packet::tcp_ports(&reply, finfo), Some((443, 51000)),
            "финальный ответ: сервер:443 -> приложение:51000 (НЕ 58001)");
        // 6) Ack приложения по тому же flow идёт тем же redirect-путём:
        // touch_flow находит запись, reflected tuple идентичен SYN-шагу.
        let mut ack = sample(6);
        ack[32] = 0x10;
        let ainfo = app_packet::parse_ipv4(&ack).unwrap();
        assert!(state.touch_flow(&(6, ainfo.src, sport, ainfo.dst, dport)).is_some());
        let (ack_redirected, _) = redirect_relay_tuple(&ack, &direction(), ainfo.dst, 58001).unwrap();
        let ack_rinfo = app_packet::parse_ipv4(&ack_redirected).unwrap();
        assert_eq!(app_packet::tcp_ports(&ack_redirected, ack_rinfo), Some((51000, 58001)));
        // 7) UDP-ответ релея по другому flow возвращается на клиентский
        // порт 53555, не на 58001.
        let mut udp = sample(17);
        udp[20..22].copy_from_slice(&53555u16.to_be_bytes());
        let uinfo = app_packet::parse_ipv4(&udp).unwrap();
        let (usport, udport) = app_packet::udp_ports(&udp, uinfo).unwrap();
        let ukey: FlowKey = (17, uinfo.src, usport, uinfo.dst, udport);
        state.remember_flow_ch(
            ukey, usport, (IpAddr::V4(Ipv4Addr::from(uinfo.dst)), udport), "dpi".into(),
        );
        let mut ureply = udp;
        app_packet::redirect_tuple_to_relay(&mut ureply, uinfo, [8, 8, 8, 8], 58001).unwrap();
        let urinfo = app_packet::parse_ipv4(&ureply).unwrap();
        app_packet::rewrite_tuple_and_checksums(
            &mut ureply, urinfo, urinfo.dst, 58001, urinfo.src, 53555,
        ).unwrap();
        let urinfo2 = app_packet::parse_ipv4(&ureply).unwrap();
        let (_, udport_reply) = app_packet::udp_ports(&ureply, urinfo2).unwrap();
        let uflow = state
            .find_relay_reply(17, urinfo2.src, udport_reply, urinfo2.dst)
            .expect("UDP flow найден");
        restore_relay_tuple(&mut ureply, urinfo2, uflow.remote_port, uflow.local_port).unwrap();
        let ufin = app_packet::parse_ipv4(&ureply).unwrap();
        assert_eq!(app_packet::udp_ports(&ureply, ufin), Some((3478, 53555)),
            "UDP ответ: сервер:3478 -> приложение:53555 (НЕ 58001)");
    }

    #[test]
    fn reply_destination_is_client_port_not_relay_port() {
        let state = CaptureState::new_with_port(58001);
        // TCP: SYN приложения 51000 -> 443 (remote 8.8.8.8:443).
        let syn = sample(6);
        let info = app_packet::parse_ipv4(&syn).unwrap();
        let (sport, dport) = app_packet::tcp_ports(&syn, info).unwrap();
        assert_eq!((sport, dport), (51000, 443));
        let key: FlowKey = (6, info.src, sport, info.dst, dport);
        state.remember_flow_ch(
            key, sport, (IpAddr::V4(Ipv4Addr::from(info.dst)), dport), "dpi".into(),
        );
        // Ответ релея: 58001 -> 51000, src=клиентский relay-сокет слушает как
        // отражённого пира; capture находит flow по (proto, client_ip, 51000, remote_ip).
        let flow = state.find_relay_reply(6, [192, 168, 1, 5], sport, [8, 8, 8, 8])
            .expect("flow найден по клиентскому порту");
        assert_eq!(flow.local_port, 51000, "local_port обязан быть клиентским, не 58001");
        // Восстановим tuple ответа релея тем же путём, что process_packet.
        let mut reply = sample(6);
        app_packet::redirect_tuple_to_relay(&mut reply, info, [8, 8, 8, 8], 58001).unwrap();
        rewrite_reverse(&mut reply);
        let rinfo = app_packet::parse_ipv4(&reply).unwrap();
        restore_relay_tuple(&mut reply, rinfo, flow.remote_port, flow.local_port).unwrap();
        let ports = app_packet::tcp_ports(&reply, app_packet::parse_ipv4(&reply).unwrap()).unwrap();
        assert_eq!(ports, (443, 51000), "dst_port ответа — клиентский 51000, НЕ 58001");

        // UDP: 53555 -> 3478, ответ релея обязан вернуться на 53555.
        let mut udp = sample(17);
        udp[20..22].copy_from_slice(&53555u16.to_be_bytes());
        let uinfo = app_packet::parse_ipv4(&udp).unwrap();
        let (usport, udport) = app_packet::udp_ports(&udp, uinfo).unwrap();
        assert_eq!((usport, udport), (53555, 3478));
        let ukey: FlowKey = (17, uinfo.src, usport, uinfo.dst, udport);
        state.remember_flow_ch(
            ukey, usport, (IpAddr::V4(Ipv4Addr::from(uinfo.dst)), udport), "dpi".into(),
        );
        let uflow = state.find_relay_reply(17, [192, 168, 1, 5], 53555, [8, 8, 8, 8])
            .expect("UDP flow найден");
        assert_eq!(uflow.local_port, 53555);
        let mut ureply = udp.clone();
        app_packet::redirect_tuple_to_relay(&mut ureply, uinfo, [8, 8, 8, 8], 58001).unwrap();
        let urinfo = app_packet::parse_ipv4(&ureply).unwrap();
        app_packet::restore_tuple_from_relay(&mut ureply, urinfo, uflow.remote_port, uflow.local_port).unwrap();
        let uports = app_packet::udp_ports(&ureply, app_packet::parse_ipv4(&ureply).unwrap()).unwrap();
        assert_eq!(uports, (3478, 53555), "UDP dst_port ответа — клиентский 53555, НЕ 58001");
    }
}
