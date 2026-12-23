//! Протокольные тесты bounded source pool. Никаких внешних DNS/сетевых проб.

use super::*;
use std::net::TcpListener;

fn reset_pool() {
    assert_eq!(active_leases(), (0, 0), "test не должен терять активные upstream leases");
    *POOL.lock().expect("test pool") = None;
}

/// Тестовый маленький пул трёх последовательных портов (минимизация rebind),
/// всегда тот же диапазон DPI_GUI_TEST_SRC_PORT_START+10 (42510..42512 в
/// штатном гейте). Локальный пул не публикуют в POOL и не конфликтуют с живым.
fn local_pool() -> SourcePortPool {
    let (start, _) = test_source_port_bounds();
    SourcePortPool::reserve(start + 10, start + 12).expect("резерв маленького пула RR")
}

#[test]
fn round_robin_distributes_ports_and_cursors_are_independent() {
    let mut pool = local_pool();
    let (start, _) = test_source_port_bounds();
    let start = start + 10;
    // 11-ответ п.3: TCP take идёт по кругу start→start+1→start+2→start,
    // а не достаёт всегда первый свободный.
    let mut sockets = Vec::new();
    for expected in [start, start + 1, start + 2] {
        let (port, _, socket) = pool.take_tcp_after(&[]).expect("TCP round robin");
        assert_eq!(port, expected, "RR должен раздавать порты по кругу");
        sockets.push(socket);
    }
    assert!(pool.take_tcp_after(&[]).is_err(), "все TCP в lease: честный exhausted");
    // Даже с пустыми lease следующий выбор продолжает круг (wraparound).
    drop(sockets);
    pool.ports.get_mut(&start).expect("start slot").tcp =
        Some(bound_socket(start, Type::STREAM, Protocol::TCP).expect("возврат резерва"));
    let (port, _, socket) = pool.take_tcp_after(&[]).expect("wrap");
    assert_eq!(port, start, "курсор заворачивается на начало диапазона");
    drop(socket);
    // UDP-курсор независим: TCP take не должен смещать очередь UDP.
    let (udp_port, _, udp) = pool.take_udp().expect("UDP курсор");
    assert_eq!(udp_port, start, "UDP стартует со своего начала");
    drop(udp);
}

#[test]
fn expired_tcp_cooldown_slots_are_lazily_rebound() {
    let mut pool = local_pool();
    let (start, _) = test_source_port_bounds();
    let start = start + 10;
    // Опустошаем пул (lease-socket без lease просто закрывается — слоты пустые).
    for _ in 0..3 { let _ = pool.take_tcp_after(&[]).expect("lease").0; }
    assert!(pool.ports.values().all(|r| r.tcp.is_none()), "все TCP вне пула");
    // Просроченный cooldown на первом слоте: replace_reservation при 10048
    // так и ставит tcp_cooldown_until = now + 65s; старше 65с старый слот обязан
    // перебиндиться внутри следующего take_tcp_after (<=4 слотов за вызов).
    pool.ports.get_mut(&start).expect("слот")
        .tcp_cooldown_until = Some(Instant::now() - Duration::from_secs(1));
    let (port, _, socket) = pool.take_tcp_after(&[])
        .expect("просроченный слот обязан перебиндиться");
    assert_eq!(port, start, "единственный перебинженный слот");
    drop(socket);
    assert!(pool.ports.get(&start).is_none() || pool.ports.get(&start)
        .is_some_and(|r| r.tcp_cooldown_until.is_none()),
        "после rebind cooldown снят");
}

#[test]
fn connect_attempt_timeout_is_capped_by_shared_10s_budget() {
    assert_eq!(TCP_CONNECT_BUDGET, Duration::from_secs(10));
    let now = Instant::now();
    assert_eq!(remaining_attempt_timeout(now), Some(TCP_SINGLE_ATTEMPT_TIMEOUT),
        "первая попытка 5с, но не шире общего бюджета");
    let old = now - Duration::from_secs(9);
    assert!(remaining_attempt_timeout(old).is_some_and(|timeout| {
        timeout > Duration::ZERO && timeout <= Duration::from_secs(1)
    }), "последняя попытка не выходит за остаток 10-секундного бюджета");
    let expired = now - Duration::from_secs(10);
    assert_eq!(remaining_attempt_timeout(expired), None,
        "10048-перебор не может продолжаться 256×5с");
    let too_old = now - Duration::from_secs(60);
    assert_eq!(remaining_attempt_timeout(too_old), None);
}

#[test]
fn production_range_is_bounded_and_outside_windows_ephemeral() {
    assert_eq!(SRC_PORT_START, 38100);
    assert_eq!(SRC_PORT_END, 38355);
    assert_eq!(SRC_PORT_END - SRC_PORT_START + 1, 256);
    assert!(SRC_PORT_END < 49152);
}

#[test]
fn dpi_shared_clones_do_not_create_inheritable_handles() {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};

    fn assert_not_inheritable<T: AsRawSocket>(socket: &T, who: &str) {
        let mut flags = 0u32;
        let ok = unsafe { GetHandleInformation(socket.as_raw_socket() as isize, &mut flags) };
        assert_ne!(ok, 0, "{}: GetHandleInformation failed", who);
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0, "{}: handle inheritable!", who);
    }

    reset_pool();
    ensure_source_port_pool().expect("prepare pool");

    let udp = bind_udp().expect("reserved UDP socket");
    let udp_clone = udp.try_clone().expect("shared UDP clone");
    assert_eq!(udp.as_raw_socket(), udp_clone.as_raw_socket(),
        "DpiUdpSocket обязан делить один OS-хэндл");
    assert_not_inheritable(&*udp, "DpiUdpSocket original");
    assert_not_inheritable(&*udp_clone, "DpiUdpSocket clone");
    drop(udp);
    drop(udp_clone);

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("temporary listener");
    let target = listener.local_addr().expect("target");
    let tcp = connect_tcp(target).expect("пул TCP");
    let _accepted = listener.accept().expect("accept pool tcp");
    let tcp_clone = tcp.try_clone_stream().expect("shared TCP clone");
    assert_eq!(tcp.as_raw_socket(), tcp_clone.as_raw_socket(),
        "DpiTcpStream обязан делить один OS-хэндл");
    assert_not_inheritable(&*tcp, "DpiTcpStream original");
    assert_not_inheritable(&*tcp_clone, "DpiTcpStream clone");
    drop(tcp);
    drop(tcp_clone);
    reset_pool();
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
fn tcp_connect_retries_next_port_when_first_tuple_in_time_wait() {
    // Живой инцидент 14.12: порт пула после закрытия соединения остался в
    // TIME_WAIT для того же target, connect на забинженном сокете получил
    // 10048, а take_tcp вечно брал именно его первым. connect_tcp обязан
    // попробовать СЛЕДУЮЩИЙ порт.
    //
    // TIME_WAIT на loopback при RST-close может не возникать стабильно,
    // поэтому здесь детерминированно проверяем сам механизм перебора:
    // take_tcp_after с excluded=[первый порт] обязан дать другой порт,
    // а полностью исключённый пул — честную ошибку исчерпания.
    reset_pool();
    ensure_source_port_pool().expect("prepare pool");
    let (start, end) = test_source_port_bounds();
    let mut pool_guard = POOL.lock().expect("test pool");
    let pool = pool_guard.as_mut().expect("prepared pool");
    let (first, _g, _s) = pool.take_tcp_after(&[]).expect("первый порт");
    assert_eq!(first, start);
    drop(_s);
    let (second, _g2, _s2) = pool.take_tcp_after(&[first]).expect("следующий порт");
    assert_eq!(second, (start..=end).find(|p| *p != first).expect("другой порт в пуле"));
    drop(_s2);
    let all: Vec<u16> = (start..=end).collect();
    assert!(
        pool.take_tcp_after(&all).is_err(),
        "полностью исключённый пул должен дать исчерпание, а не зацикливаться"
    );
    drop(pool_guard);

    // И сквозной connect после закрытия первого соединения по тому же
    // target обязан завершаться успехом на каком-либо порту пула.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("temporary listener");
    let accepted_target = listener.local_addr().expect("target");
    let stream = connect_tcp(accepted_target).expect("первый connect через пул");
    let accepted = listener.accept().expect("принять соединение пула");
    drop(accepted.0);
    drop(stream);
    let second_stream = connect_tcp(accepted_target)
        .expect("второй connect обязан попробовать следующий порт пула при 10048");
    drop(second_stream);
    reset_pool();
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
    let (source_port, old_generation, socket) =
        with_pool_kind(PoolKind::Live, SourcePortPool::take_udp).expect("old slot");
    let old_lease = UdpPortLease::new(PoolKind::Live, socket.into(), source_port, old_generation);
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

