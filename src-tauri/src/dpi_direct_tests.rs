//! Протокольные тесты bounded source pool. Никаких внешних DNS/сетевых проб.

use super::*;
use std::net::TcpListener;

fn reset_pool() {
    assert_eq!(active_leases(), (0, 0), "test не должен терять активные upstream leases");
    *POOL.lock().expect("test pool") = None;
}

#[test]
fn production_range_is_bounded_and_outside_windows_ephemeral() {
    assert_eq!(SRC_PORT_START, 38100);
    assert_eq!(SRC_PORT_END, 38355);
    assert_eq!(SRC_PORT_END - SRC_PORT_START + 1, 256);
    assert!(SRC_PORT_END < 49152);
}

#[test]
fn exhausted_udp_pool_never_uses_os_port_zero() {
    let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("test port allocator")
        .local_addr().expect("test port").port();
    let mut pool = SourcePortPool::reserve(port, port).expect("one TCP+UDP slot");
    let (_port, _generation, udp) = pool.take_udp().expect("reserved UDP");
    let error = pool.take_udp().expect_err("pool must be exhausted");
    assert!(error.contains("закончились"));
    assert!(error.contains("случайный порт использован НЕ будет"));
    assert!(error.contains(&port.to_string()));
    assert!(bound_socket(port, Type::DGRAM, Protocol::UDP).is_err());
    drop(udp);
}

#[test]
fn scoped_filter_preserves_direction_and_private_network_exclusions() {
    let raw = windivert_raw_filter();
    let exclude = port_range_filter();
    // Границы пула — те же, что в фильтре (в тестах env-override 42500..).
    let (pool_s, pool_e) = test_source_port_bounds();
    for token in [
        "!impostor".to_string(), "!loopback".to_string(),
        format!("tcp.SrcPort >= {pool_s}"), format!("tcp.SrcPort <= {pool_e}"),
        format!("udp.SrcPort >= {pool_s}"), format!("udp.SrcPort <= {pool_e}"),
        "inbound and tcp".to_string(),
        "tcp.Syn or tcp.Fin or tcp.Rst".to_string(),
        format!("tcp.DstPort >= {pool_s}"), format!("tcp.DstPort <= {pool_e}"),
        "ip.DstAddr < 10.0.0.0".to_string(), "ip.DstAddr >= 192.169.0.0".to_string(),
        "ip.SrcAddr < 10.0.0.0".to_string(), "ip.SrcAddr >= 192.169.0.0".to_string(),
        "ip.DstAddr >= 172.32.0.0 and ip.DstAddr < 192.168.0.0".to_string(),
    ] {
        assert!(raw.contains(&token), "missing in raw filter: {}", token);
    }
    for token in ["!impostor", "!loopback", "ip.DstAddr", "ip.SrcAddr"] {
        assert!(!exclude.contains(token), "capture exclude should stay pure: {}", token);
    }
    assert_eq!(windivert_filter(), exclude);
}

#[test]
fn tcp_drop_restores_reservation_after_refused_connect() {
    reset_pool();
    ensure_source_port_pool().expect("prepare pool");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("temporary listener");
    let refused = listener.local_addr().expect("refused target");
    drop(listener);
    let before = source_pool_stats_json()["free_tcp"].as_u64().expect("free before");
    assert!(connect_tcp(refused).is_err(), "released local listener must refuse");
    let after = source_pool_stats_json()["free_tcp"].as_u64().expect("free after");
    assert_eq!(before, after, "failed connect must return the reservation");
    reset_pool();
}

#[test]
fn udp_lease_is_multi_remote_and_restores_slot_only_after_last_clone() {
    reset_pool();
    ensure_source_port_pool().expect("prepare pool");
    let before = source_pool_stats_json()["free_udp"].as_u64().expect("free before");
    let socket = bind_udp().expect("reserved UDP socket");
    let source = socket.local_addr().expect("source").port();
    let (test_start, test_end) = test_source_port_bounds();
    assert!((test_start..=test_end).contains(&source));
    let clone = socket.try_clone().expect("shared UDP owner");
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("receiver");
    clone.send_to(b"probe", receiver.local_addr().expect("target")).expect("send_to");
    let mut bytes = [0u8; 16];
    receiver.set_read_timeout(Some(Duration::from_secs(2))).expect("receiver timeout");
    let (n, actual) = receiver.recv_from(&mut bytes).expect("multi-remote datagram");
    assert_eq!(&bytes[..n], b"probe");
    assert_eq!(actual.port(), source);
    drop(socket);
    assert_eq!(source_pool_stats_json()["free_udp"].as_u64(), Some(before - 1));
    drop(clone);
    assert_eq!(source_pool_stats_json()["free_udp"].as_u64(), Some(before));
    reset_pool();
}

#[test]
fn stale_udp_generation_cannot_write_into_restarted_pool() {
    reset_pool();
    let old_port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("old test port")
        .local_addr().expect("old port").port();
    let new_port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("new test port")
        .local_addr().expect("new port").port();
    *POOL.lock().expect("old pool") = Some(SourcePortPool::reserve(old_port, old_port).expect("old reserve"));
    let (source_port, old_generation, socket) = with_pool(SourcePortPool::take_udp).expect("old slot");
    let old_lease = UdpPortLease::new(socket.into(), source_port, old_generation);
    *POOL.lock().expect("new pool") = Some(SourcePortPool::reserve(new_port, new_port).expect("new reserve"));
    let current_generation = POOL.lock().expect("new generation").as_ref().expect("new pool").generation;
    assert_ne!(old_generation, current_generation);
    drop(old_lease); // старый lease отпущен уже после нового поколения pool.
    let (tcp, udp) = POOL.lock().expect("stats").as_ref().expect("new pool").free();
    assert_eq!((tcp, udp), (1, 1), "осиротевший lease не заполняет новый pool");
    reset_pool();
}

#[test]
fn udp_pool_release_refuses_while_any_owner_is_alive() {
    reset_pool();
    ensure_source_port_pool().expect("prepare pool");
    let socket = bind_udp().expect("leased socket");
    let clone = socket.clone();
    let weak = std::sync::Arc::downgrade(&clone.lease);
    assert!(std::sync::Arc::ptr_eq(&socket.lease, &clone.lease));
    assert_eq!(weak.strong_count(), 2);
    assert!(release_source_port_pool().is_err());
    drop(socket);
    assert_eq!(weak.strong_count(), 1);
    assert!(release_source_port_pool().is_err());
    drop(clone);
    assert_eq!(weak.strong_count(), 0);
    assert_eq!(active_leases(), (0, 0), "счётчик должен совпасть с числом владельцев");
    release_source_port_pool().expect("last lease released before pool");
    assert_eq!(active_leases(), (0, 0));
    reset_pool();
}

