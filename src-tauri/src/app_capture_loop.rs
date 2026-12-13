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

pub fn run(ready: Option<SyncSender<Result<usize, String>>>) -> Result<(), String> {
    let filter = app_capture::network_filter();
    let handle = match win_divert::open_capture_handle_with_priority(
        &filter, win_divert::APP_ROUTE_PRIORITY,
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
    for (_, st) in app_capture::active_states() { st.refresh_mihomo_pid(); }
    log::info!(
        "[AppRouting][streamdump-v1] NETWORK-хендл открыт (приоритет +1000, версия {})",
        env!("CARGO_PKG_VERSION"),
    );

    let mut buf = vec![0u8; RECV_BUF];
    let mut addr = win_divert::WinDivertAddress {
        timestamp: 0, bitfields: 0, reserved2: 0, union_data: [0u8; 64],
    };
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
        process_packet(&handle, &buf[..n], &addr);
    }
    for (_, state) in app_capture::active_states() {
        state.running.store(false, std::sync::atomic::Ordering::Relaxed);
    }
    Ok(())
}

fn process_packet(
    handle: &win_divert::CaptureHandle,
    pkt: &[u8],
    addr: &win_divert::WinDivertAddress,
) {
    let agg_state = app_capture::active_states().into_iter().next().map(|(_, s)| s);
    let agg = agg_state.as_ref();
    macro_rules! reinj {
        () => {
            if let Some(st) = agg { reinject(st, handle, pkt, addr); }
            else { let _ = handle.send_packet(pkt, addr); }
            return;
        };
    }
    if addr.is_impostor() || addr.is_loopback() { reinj!(); }
    if addr.is_ipv6() {
        if let Some(st) = agg { st.note_flow("ipv6_passthrough"); }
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
    if !addr.is_outbound() { reinj!(); }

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
        match handle.send_packet(&packet, &restored) {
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
            Err(e) => {
                log::warn!("[AppRouting] relay restore inject: {}", e);
                st.bump_stat(|s| s.errors = s.errors.saturating_add(1));
            }
        }
        return;
    }
    if app_capture::is_lan_target(info.dst) { reinj!(); }
    let key: FlowKey = (info.protocol, info.src, sport, info.dst, dport);
    if let Some(st) = active.iter().find_map(|(_, st)| st.touch_flow(&key).map(|_| st)) {
        if let Some((packet, rewritten)) = redirect_relay_tuple(pkt, addr, info.dst, st.relay_port) {
            send_redirect(st, handle, &packet, &rewritten, info.protocol);
        } else {
            st.bump_stat(|s| s.errors = s.errors.saturating_add(1));
            reinject(st, handle, pkt, addr);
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
        if let Some(st) = agg { st.note_flow("owner_pid_missing"); }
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
    let Some(chan_state) = (if rule_channel.is_empty() {
        active.first().map(|(_, s)| s.clone())
    } else {
        app_capture::state_for(&rule_channel)
    }) else {
        if let Some(st) = agg { st.note_flow("channel_not_running"); }
        reinj!();
    };
    let ready = if rule_channel == crate::channels::DPI {
        crate::process::winws_for_apps_scope_active()
    } else {
        rule_channel.is_empty() || crate::proxy_core::instance_port(&rule_channel).is_some()
    };
    if !ready {
        chan_state.note_flow("channel_not_ready");
        reinject(&chan_state, handle, pkt, addr);
        return;
    }
    let Some((packet, rewritten)) = redirect_relay_tuple(
        pkt, addr, info.dst, chan_state.relay_port,
    ) else {
        chan_state.bump_stat(|s| s.errors = s.errors.saturating_add(1));
        reinject(&chan_state, handle, pkt, addr);
        return;
    };
    // local_port в RelayFlow — РЕАЛЬНЫЙ порт приложения (sport), НЕ порт релея:
    // restore_relay_tuple пишет его в dst_port ответов релея (07-Q2, баг №1).
    chan_state.remember_flow_ch(
        key, sport,
        (IpAddr::V4(Ipv4Addr::from(info.dst)), dport), rule_channel,
    );
    chan_state.note_flow_with_route(
        if info.protocol == 6 { "matched_route_tcp" } else { "matched_route_udp" },
        Some(&exe), Some(&route.channel),
    );
    send_redirect(&chan_state, handle, &packet, &rewritten, info.protocol);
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
    st: &Arc<CaptureState>, handle: &win_divert::CaptureHandle,
    packet: &[u8], addr: &win_divert::WinDivertAddress, proto: u8,
) {
    match handle.send_packet(packet, addr) {
        Ok(()) => st.bump_stat(|s| {
            s.redirected = s.redirected.saturating_add(1);
            match proto {
                6 => s.redirected_tcp = s.redirected_tcp.saturating_add(1),
                _ => s.redirected_udp = s.redirected_udp.saturating_add(1),
            }
        }),
        Err(e) => {
            log::warn!("[AppRouting] inject: {}", e);
            st.bump_stat(|s| s.errors = s.errors.saturating_add(1));
        }
    }
}

fn reinject(
    state: &Arc<CaptureState>, handle: &win_divert::CaptureHandle,
    pkt: &[u8], addr: &win_divert::WinDivertAddress,
) {
    match handle.send_packet(pkt, addr) {
        Ok(()) => state.bump_stat(|s| s.reinjected = s.reinjected.saturating_add(1)),
        Err(e) => {
            log::warn!("[AppRouting] reinject: {}", e);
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
