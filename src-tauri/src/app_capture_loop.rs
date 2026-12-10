//! NETWORK-цикл вкладки «Программы»: классификация пакета по PID и
//! редирект в локальный SOCKS5-релей (или честный reinject без изменений).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use crate::app_capture::{self, CaptureState, FlowKey};
use crate::app_packet;
use crate::win_divert;

const RECV_BUF: usize = 0xFFFF;

/// Открыть NETWORK-хендл с приоритетом +1000 и крутить recv-цикл, пока не
/// выставлен `state.stop`. Все не-наши пакеты реинжектируются как есть.
pub fn run(state: Arc<CaptureState>) -> Result<(), String> {
    let filter = app_capture::network_filter();
    let handle = win_divert::open_capture_handle_with_priority(
        &filter,
        win_divert::APP_ROUTE_PRIORITY,
    ).map_err(|e| format!("WinDivert NETWORK открыть не удалось: {}", e))?;
    app_capture::WINDIVERT_HANDLES.fetch_add(1, Ordering::SeqCst);
    state.refresh_mihomo_pid();

    log::info!("[AppRouting] NETWORK-хендл открыт (приоритет +1000)");

    let mut buf = vec![0u8; RECV_BUF];
    let mut addr = win_divert::WinDivertAddress {
        timestamp: 0,
        bitfields: 0,
        reserved2: 0,
        union_data: [0u8; 64],
    };
    while !state.stop.load(Ordering::Relaxed) {
        let n = match win_divert::recv_raw_packet(handle.raw(), &mut buf, &mut addr) {
            Ok(n) => n,
            Err(e) => {
                if state.stop.load(Ordering::Relaxed) {
                    break;
                }
                // Код 995 = ERROR_OPERATION_ABORTED (shutdown_read/закрытие).
                if e.code != 995 {
                    log::warn!("[AppRouting] recv: {}", e);
                    state.bump_stat(|s| s.errors += 1);
                }
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        if n == 0 {
            break;
        }
        let pkt = buf[..n].to_vec();
        process_packet(&state, &handle, &pkt, &addr);
    }

    app_capture::WINDIVERT_HANDLES.fetch_sub(1, Ordering::SeqCst);
    Ok(())
}

/// Классифицировать и (при need) переписать один пакет.
fn process_packet(
    state: &Arc<CaptureState>,
    handle: &win_divert::CaptureHandle,
    pkt: &[u8],
    addr: &win_divert::WinDivertAddress,
) {
    // Impostor (наши же инжекты) и loopback — не трогаем, иначе петля.
    if addr.is_impostor() || addr.is_loopback() {
        reinject(state, handle, pkt, addr);
        return;
    }
    let info = match app_packet::parse_ipv4(pkt) {
        Some(v) => v,
        None => {
            reinject(state, handle, pkt, addr); // IPv6 — честно как есть
            return;
        }
    };
    let (sport, dport) = match info.protocol {
        6 => match app_packet::tcp_ports(pkt, info) {
            Some(v) => v,
            None => { reinject(state, handle, pkt, addr); return; }
        },
        17 => match app_packet::udp_ports(pkt, info) {
            Some(v) => v,
            None => { reinject(state, handle, pkt, addr); return; }
        },
        _ => { reinject(state, handle, pkt, addr); return; }
    };

    // Inbound-пакеты идут от удалённого сервера К исходному процессу.
    // Для редиректнутых флоу их надо «распаковать» обратно: src заменить
    // на реальный remote (наши релей/SOCKS5-клиент видятся как 127.0.0.1).
    if !addr.is_outbound() {
        if restore_inbound(state, handle, pkt, addr) {
            return;
        }
        reinject(state, handle, pkt, addr);
        return;
    }
    if app_capture::is_lan_target(info.dst) {
        reinject(state, handle, pkt, addr);
        return;
    }

    // Ключ флоу для проверки: уже редиректнутый SYN повторно не трогаем.
    // Наш же редирект-пакет (dst = relay): не трогаем, иначе перезапишем
    // исходный 5-tuple в таблице флоу новым ключом (relay_ip:relay_port).
    if info.dst == app_capture::relay_ip() && dport == state.relay_port {
        reinject(state, handle, pkt, addr);
        return;
    }
    let key: FlowKey = (info.protocol, info.src, sport, info.dst, dport);
    if state.flows.lock().map(|g| g.contains_key(&key)).unwrap_or(false) {
        reinject(state, handle, pkt, addr);
        return;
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
        None => { reinject(state, handle, pkt, addr); return; }
    };
    if state.is_own_process(pid) {
        reinject(state, handle, pkt, addr);
        return;
    }
    let exe = match crate::process_owner::exe_path_by_pid(pid) {
        Some(v) => v,
        None => { reinject(state, handle, pkt, addr); return; }
    };
    let route = match crate::app_routing::match_route(&exe) {
        Some((_, r)) => r,
        None => { reinject(state, handle, pkt, addr); return; }
    };
    if route.target == crate::app_routing::RouteTarget::Direct {
        state.bump_stat(|s| s.direct += 1);
        reinject(state, handle, pkt, addr);
        return;
    }
    // Канал правила должен быть реально поднят как ПРОКСИ-инстанс (мульти):
    // пустой channel = любой живой прокси. DPI-канал не поднимает порт —
    // честно не трогаем пакеты.
    let rule_channel = route.channel.clone();
    let has_proxy = if rule_channel.is_empty() {
        crate::proxy_core::has_live_proxy_instance()
    } else {
        crate::proxy_core::instance_port(&rule_channel).is_some()
    };
    if !has_proxy {
        log::warn!(
            "[AppRouting] канал правила «{}» не поднят как прокси — правило не применяется",
            if rule_channel.is_empty() { "<любой>" } else { &rule_channel }
        );
        reinject(state, handle, pkt, addr);
        return;
    }

    // Редирект: подменяем dst на локальный релей, запоминаем исходный
    // destination для обратного пути и инжектируем impostor-пакет.
    let mut rewritten = pkt.to_vec();
    let result = match info.protocol {
        6 => app_packet::rewrite_tcp_dst(&mut rewritten, info, app_capture::relay_ip(), state.relay_port),
        17 => app_packet::rewrite_udp_dst(&mut rewritten, info, app_capture::relay_ip(), state.relay_port),
        _ => None,
    };
    if result.is_none() {
        state.bump_stat(|s| s.errors += 1);
        reinject(state, handle, pkt, addr);
        return;
    }
    let dst = IpAddr::V4(Ipv4Addr::from(info.dst));
    state.remember_flow_ch(key, state.relay_port, (dst, dport), rule_channel);
    match handle.send_packet(&rewritten, addr) {
        Ok(()) => state.bump_stat(|s| s.redirected += 1),
        Err(e) => {
            log::warn!("[AppRouting] inject: {}", e);
            state.bump_stat(|s| s.errors += 1);
        }
    }
}

/// Восстановить outbound-пакет из inbound-ответа релея: заменить источник
/// (127.0.0.1:local_port) на реальный remote_ip:remote_port и порт назначения
/// в исходный клиентский порт. Fake-source инжектируется impostor-пакетом,
/// чтобы ядро приняло его как пришедшее извне.
fn restore_inbound(
    state: &Arc<CaptureState>,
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
    let flow = match state.find_by_client(info.protocol, info.dst, dport) {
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
