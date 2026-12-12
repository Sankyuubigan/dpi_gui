//! NETWORK-цикл вкладки «Программы»: классификация пакета по PID и
//! редирект в локальный SOCKS5-релей (или честный reinject без изменений).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::mpsc::SyncSender;
use std::time::Duration;

use crate::app_capture::{self, CaptureState, FlowKey};
use crate::app_packet;
use crate::win_divert;

const RECV_BUF: usize = 0xFFFF;

/// Открыть NETWORK-хендл с приоритетом +1000 и крутить recv-цикл, пока не
/// выставлен `state.stop`. Все не-наши пакеты реинжектируются как есть.
pub fn run(ready: Option<SyncSender<Result<usize, String>>>) -> Result<(), String> {
    let filter = app_capture::network_filter();
    let handle = match win_divert::open_capture_handle_with_priority(
        &filter,
        win_divert::APP_ROUTE_PRIORITY,
    ) {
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
    for (_, st) in app_capture::active_states() {
        st.refresh_mihomo_pid();
    }

    log::info!("[AppRouting] NETWORK-хендл открыт (приоритет +1000)");

    let mut buf = vec![0u8; RECV_BUF];
    let mut addr = win_divert::WinDivertAddress {
        timestamp: 0,
        bitfields: 0,
        reserved2: 0,
        union_data: [0u8; 64],
    };
    // raw остаётся владением этой функции до Drop handle: stop_thread хранит
    // числовой snapshot исключительно для официального WinDivertShutdown(RECV).
    while !app_capture::active_states().is_empty() {
        let n = match win_divert::recv_raw_packet(handle.raw(), &mut buf, &mut addr) {
            Ok(n) => n,
            Err(e) => {
                if e.code == 232 || app_capture::active_states().is_empty() {
                    break;
                }
                // Код 995 = ERROR_OPERATION_ABORTED (shutdown_read/закрытие).
                if e.code != 995 {
                    log::warn!("[AppRouting] recv: {}", e);
                    if let Some((_, st0)) = app_capture::active_states().into_iter().next() {
                        st0.bump_stat(|s| s.errors += 1);
                    }
                }
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        if n == 0 {
            break;
        }
        let pkt = buf[..n].to_vec();
        process_packet(&handle, &pkt, &addr);
    }

    for (_, state) in app_capture::active_states() {
        state.running.store(false, std::sync::atomic::Ordering::Relaxed);
    }
    Ok(())
}

/// Классифицировать и (при need) переписать один пакет.
fn process_packet(
    handle: &win_divert::CaptureHandle,
    pkt: &[u8],
    addr: &win_divert::WinDivertAddress,
) {
    // Общий bump для reinject/ошибок диспетчера: статистика канала-владельца
    // флоу учитывается в restore_inbound/redirect-ветках ниже.
    let agg_state = app_capture::active_states().into_iter().next().map(|(_, s)| s);
    let agg = agg_state.as_ref();
    // Локальный помощник reinject под диспетчер (state может отсутствовать
    // между остановкой последнего канала и выходом цикла).
    macro_rules! reinj {
        () => {
            if let Some(st) = agg {
                reinject(st, handle, pkt, addr)
            } else {
                let _ = handle.send_packet(pkt, addr);
            }
            return;
        };
    }
    // Impostor (наши же инжекты) и loopback — не трогаем, иначе петля.
    if addr.is_impostor() || addr.is_loopback() {
        reinj!();
    }
    let info = match app_packet::parse_ipv4(pkt) {
        Some(v) => v,
        None => {
            reinj!(); // IPv6 — честно как есть
        }
    };
    let (sport, dport) = match info.protocol {
        6 => match app_packet::tcp_ports(pkt, info) {
            Some(v) => v,
            None => { reinj!(); }
        },
        17 => match app_packet::udp_ports(pkt, info) {
            Some(v) => v,
            None => { reinj!(); }
        },
        _ => { reinj!(); }
    };

    // Inbound-пакеты идут от удалённого сервера К исходному процессу.
    // Для редиректнутых флоу их надо «распаковать» обратно: src заменить
    // на реальный remote (наши релей/SOCKS5-клиент видятся как 127.0.0.1).
    if !addr.is_outbound() {
        if restore_inbound(handle, pkt, addr) {
            return;
        }
        reinj!();
    }
    if app_capture::is_lan_target(info.dst) {
        reinj!();
    }

    // Ключ флоу для проверки: уже редиректнутый SYN повторно не трогаем.
    // Наш же редирект-пакет (dst = relay): не трогаем, иначе перезапишем
    // исходный 5-tuple в таблице флоу новым ключом (relay_ip:relay_port).
    // Наш же редирект-пакет (dst = relay любого включённого канала): не трогаем.
    let active = app_capture::active_states();
    if active.iter().any(|(_, st)| info.dst == app_capture::relay_ip() && dport == st.relay_port) {
        reinj!();
    }
    let key: FlowKey = (info.protocol, info.src, sport, info.dst, dport);
    if active.iter().any(|(_, st)| st.touch_flow(&key).is_some()) {
        reinj!();
    }

    // Атрибуция PID: sync fallback IP Helper (FLOW асинхронен).
    let pid = match info.protocol {
        6 => crate::process_owner::find_pid(
            sport,
            IpAddr::V4(Ipv4Addr::from(info.dst)),
            dport,
        ),
        17 => crate::process_owner::find_udp_pid(sport),
        _ => None,
    };
    let pid = match pid {
        Some(v) => v,
        None => { reinj!(); }
    };
    if active.iter().any(|(_, st)| st.is_own_process(pid)) {
        reinj!();
    }
    let exe = match crate::process_owner::exe_path_by_pid(pid) {
        Some(v) => v,
        None => { reinj!(); }
    };
    let route = match crate::app_routing::match_route(&exe) {
        Some((_, r)) => r,
        None => { reinj!(); }
    };
    if route.target == crate::app_routing::RouteTarget::Direct {
        if let Some(st) = agg {
            st.bump_stat(|s| s.direct += 1);
        }
        reinj!();
    }
    // Per-channel перехват (11.12.26): правило применяется, только если
    // перехват ИМЕННО его канала включён чекбоксом и канал поднят как прокси.
    // Пустой channel правила (легаси) — любой включённый перехват.
    let rule_channel = route.channel.clone();
    let chan_state = if rule_channel.is_empty() {
        active.iter().find(|_| true).map(|(_, s)| s.clone())
    } else {
        app_capture::state_for(&rule_channel)
    };
    let chan_state = match chan_state {
        Some(v) => v,
        None => {
            log::warn!(
                "[AppRouting] перехват канала правила «{}» выключен — правило не применяется",
                if rule_channel.is_empty() { "<любой>" } else { &rule_channel }
            );
            reinj!();
        }
    };
    let channel_ready = if rule_channel == crate::channels::DPI {
        crate::process::is_winws_for_apps_running()
    } else {
        rule_channel.is_empty() || crate::proxy_core::instance_port(&rule_channel).is_some()
    };
    if !channel_ready {
        log::warn!(
            "[AppRouting] канал правила «{}» не поднят как прокси — правило не применяется",
            rule_channel
        );
        reinj!();
    }

    // Редирект: подменяем dst на локальный релей, запоминаем исходный
    // destination для обратного пути и инжектируем impostor-пакет.
    let mut rewritten = pkt.to_vec();
    let result = match info.protocol {
        6 => app_packet::rewrite_tcp_dst(&mut rewritten, info, app_capture::relay_ip(), chan_state.relay_port),
        17 => app_packet::rewrite_udp_dst(&mut rewritten, info, app_capture::relay_ip(), chan_state.relay_port),
        _ => None,
    };
    if result.is_none() {
        chan_state.bump_stat(|s| s.errors += 1);
        reinject(&chan_state, handle, pkt, addr);
        return;
    }
    let dst = IpAddr::V4(Ipv4Addr::from(info.dst));
    chan_state.remember_flow_ch(key, chan_state.relay_port, (dst, dport), rule_channel);
    match handle.send_packet(&rewritten, addr) {
        Ok(()) => chan_state.bump_stat(|s| s.redirected += 1),
        Err(e) => {
            log::warn!("[AppRouting] inject: {}", e);
            chan_state.bump_stat(|s| s.errors += 1);
        }
    }
}

/// Восстановить outbound-пакет из inbound-ответа релея: заменить источник
/// (127.0.0.1:local_port) на реальный remote_ip:remote_port и порт назначения
/// в исходный клиентский порт. Fake-source инжектируется impostor-пакетом,
/// чтобы ядро приняло его как пришедшее извне.
fn restore_inbound(
    handle: &win_divert::CaptureHandle,
    pkt: &[u8],
    addr: &win_divert::WinDivertAddress,
) -> bool {
    let info = match app_packet::parse_ipv4(pkt) {
        Some(v) => v,
        None => return false,
    };
    let (_sport, dport) = match info.protocol {
        6 => match app_packet::tcp_ports(pkt, info) { Some(v) => v, None => return false },
        17 => match app_packet::udp_ports(pkt, info) { Some(v) => v, None => return false },
        _ => return false,
    };
    // Ищем флоу по клиенту: inbound от SOCKS5-клиента имеет
    // src = relay_ip:local_port, dst = исходный client_ip:client_port.
    // Один relay-порт на все флоу — одного local_port недостаточно.
    // Флоу ищется в ТАБЛИЦЕ КАНАЛА-ДОВЛАДЕЛЬЦА: перебираем все включённые
    // перехваты (их немного — по одному на включённый канал).
    let found = app_capture::active_states().into_iter()
        .find_map(|(_, st)| st.find_by_client(info.protocol, info.dst, dport).map(|f| (st, f)));
    let (state, flow) = match found {
        Some(v) => v,
        None => return false,
    };
    let mut rewritten = pkt.to_vec();
    // Две правки заголовка делаем последовательно с перечиткой Ipv4Info:
    // вторая (dst) обязана видеть уже новую контрольную сумму source.
    let (proto, client_ip, client_port, remote_ip, remote_port) =
        (info.protocol, info.dst, dport, flow.remote_ip, flow.remote_port);
    // SRC меняем на реальный remote, DST — на исходный клиентский адрес/порт.
    let result = match proto {
        6 => {
            let mut ok = app_packet::rewrite_tcp_src(&mut rewritten, info, remote_ip, remote_port).is_some();
            if ok {
                let info2 = app_packet::parse_ipv4(&rewritten).unwrap_or(info);
                ok = app_packet::rewrite_tcp_dst(&mut rewritten, info2, client_ip, client_port).is_some();
            }
            ok.then_some(())
        }
        17 => {
            let mut ok = app_packet::rewrite_udp_src(&mut rewritten, info, remote_ip, remote_port).is_some();
            if ok {
                let info2 = app_packet::parse_ipv4(&rewritten).unwrap_or(info);
                ok = app_packet::rewrite_udp_dst(&mut rewritten, info2, client_ip, client_port).is_some();
            }
            ok.then_some(())
        }
        _ => None,
    };
    if result.is_none() {
        state.bump_stat(|s| s.errors += 1);
        return false;
    }
    match handle.send_packet(&rewritten, addr) {
        Ok(()) => { state.bump_stat(|s| s.reinjected += 1); true }
        Err(e) => {
            log::warn!("[AppRouting] inbound inject: {}", e);
            state.bump_stat(|s| s.errors += 1);
            false
        }
    }
}

/// Реинжекция неизменённого пакета. Impostor-бит не выставляем вручную —
/// WinDivertSend сам пометит инжектированный пакет, а наш фильтр
/// `not impostor` не даст зациклиться.
fn reinject(
    state: &Arc<CaptureState>,
    handle: &win_divert::CaptureHandle,
    pkt: &[u8],
    addr: &win_divert::WinDivertAddress,
) {
    match handle.send_packet(pkt, addr) {
        Ok(()) => state.bump_stat(|s| s.reinjected += 1),
        Err(e) => {
            log::warn!("[AppRouting] reinject: {}", e);
            state.bump_stat(|s| s.errors += 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn impostor_filter_is_hardcoded_in_capture_filter() {
        let f = app_capture::network_filter();
        assert!(f.contains("not impostor"));
    }
}
