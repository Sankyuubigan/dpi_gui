//! Мок-SOCKS5 тесты combo-сервера: только 127.0.0.1, без внештельной сети и DNS.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{
    Ipv4Addr, Ipv6Addr, IpAddr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream,
    UdpSocket,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::combo_policy::PolicyConfig;
use crate::combo_socks::{ComboServer, MemberPortResolver};
use crate::dpi_socks_framing as wire;
use crate::dpi_socks_framing::{append_target, encode_udp_reply_target, parse_udp_request};
use crate::dpi_socks_framing::{Target, CONNECT, UDP_ASSOCIATE};

const IO_POLL: Duration = Duration::from_millis(100);

fn zero() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

#[derive(Debug, Clone, PartialEq)]
enum Seen {
    Connect(Target),
    UdpAssociate(Target),
    UdpDatagram(Target, Vec<u8>),
}

#[derive(Clone)]
enum MockMode {
    Echo,
    Reject(u8),
    Silent,
    EofReply(Vec<u8>),
    UdpEcho,
}

struct MockSocks {
    port: u16,
    stop: Arc<AtomicBool>,
    accept: Option<JoinHandle<()>>,
    seen: Arc<Mutex<Vec<Seen>>>,
    connections: Arc<AtomicUsize>,
}

impl MockSocks {
    fn start(mode: MockMode) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let stop2 = Arc::clone(&stop);
        let seen2 = Arc::clone(&seen);
        let conn2 = Arc::clone(&connections);
        let accept = thread::Builder::new()
            .name("mock-socks-accept".into())
            .spawn(move || {
                while !stop2.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            conn2.fetch_add(1, Ordering::SeqCst);
                            let mode = mode.clone();
                            let seen = Arc::clone(&seen2);
                            let stop = Arc::clone(&stop2);
                            let _ = thread::Builder::new()
                                .name("mock-socks-session".into())
                                .spawn(move || handle_mock_conn(stream, mode, seen, stop));
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            })
            .unwrap();
        Self {
            port,
            stop,
            accept: Some(accept),
            seen,
            connections,
        }
    }

    fn port(&self) -> u16 {
        self.port
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for MockSocks {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(job) = self.accept.take() {
            let _ = job.join();
        }
    }
}

fn read_mock_exact(
    stream: &mut TcpStream,
    mut buf: &mut [u8],
    stop: &AtomicBool,
) -> Result<(), ()> {
    let deadline = Instant::now() + Duration::from_secs(4);
    while !buf.is_empty() {
        if stop.load(Ordering::SeqCst) {
            return Err(());
        }
        if Instant::now() >= deadline {
            return Err(());
        }
        match stream.read(buf) {
            Ok(0) => return Err(()),
            Ok(n) => {
                let (_, rest) = std::mem::take(&mut buf).split_at_mut(n);
                buf = rest;
            }
            Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(()),
        }
    }
    Ok(())
}

fn read_mock_request(stream: &mut TcpStream, stop: &AtomicBool) -> Result<(u8, Target), ()> {
    let mut version = [0u8; 1];
    read_mock_exact(stream, &mut version, stop)?;
    if version[0] != 5 {
        return Err(());
    }
    let mut head = [0u8; 3];
    read_mock_exact(stream, &mut head, stop)?;
    if head[1] != 0 {
        return Err(());
    }
    let target = match head[2] {
        1 => {
            let mut ip = [0u8; 4];
            let mut port = [0u8; 2];
            read_mock_exact(stream, &mut ip, stop)?;
            read_mock_exact(stream, &mut port, stop)?;
            Target::Address(
                SocketAddrV4::new(Ipv4Addr::from(ip), u16::from_be_bytes(port)).into(),
            )
        }
        3 => {
            let mut len = [0u8; 1];
            read_mock_exact(stream, &mut len, stop)?;
            let mut host = vec![0u8; len[0] as usize];
            let mut port = [0u8; 2];
            read_mock_exact(stream, &mut host, stop)?;
            read_mock_exact(stream, &mut port, stop)?;
            let host = String::from_utf8(host).map_err(|_| ())?;
            Target::Domain(host, u16::from_be_bytes(port))
        }
        4 => {
            let mut ip = [0u8; 16];
            let mut port = [0u8; 2];
            read_mock_exact(stream, &mut ip, stop)?;
            read_mock_exact(stream, &mut port, stop)?;
            Target::Address(SocketAddr::from((
                Ipv6Addr::from(ip),
                u16::from_be_bytes(port),
            )))
        }
        _ => return Err(()),
    };
    Ok((head[0], target))
}

fn handle_mock_conn(
    mut stream: TcpStream,
    mode: MockMode,
    seen: Arc<Mutex<Vec<Seen>>>,
    stop: Arc<AtomicBool>,
) {
    stream.set_nonblocking(false).ok();
    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(IO_POLL)).ok();
    stream.set_write_timeout(Some(Duration::from_secs(2))).ok();

    let mut greeting = [0u8; 2];
    if read_mock_exact(&mut stream, &mut greeting, &stop).is_err() {
        return;
    }
    if greeting[0] != 5 {
        return;
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    if read_mock_exact(&mut stream, &mut methods, &stop).is_err() {
        return;
    }
    if stream.write_all(&[5, wire::NO_AUTH]).is_err() {
        return;
    }

    let Ok((command, target)) = read_mock_request(&mut stream, &stop) else {
        return;
    };

    if command == CONNECT {
        seen.lock().unwrap().push(Seen::Connect(target));
        match mode {
            MockMode::Echo => {
                if wire::ReplyCodec::write(
                    &mut stream,
                    wire::REP_OK,
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                )
                .is_err()
                {
                    return;
                }
                let mut buf = [0u8; 4096];
                while !stop.load(Ordering::SeqCst) {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        Err(e)
                            if is_timeout(&e)
                                || e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            }
            MockMode::Reject(rep) => {
                let _ = wire::ReplyCodec::write(
                    &mut stream,
                    rep,
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                );
            }
            MockMode::Silent => {
                let mut byte = [0u8; 1];
                while !stop.load(Ordering::SeqCst) {
                    match stream.read(&mut byte) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e)
                            if is_timeout(&e)
                                || e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
            }
            MockMode::EofReply(marker) => {
                if wire::ReplyCodec::write(
                    &mut stream,
                    wire::REP_OK,
                    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                )
                .is_err()
                {
                    return;
                }
                let mut buf = [0u8; 1024];
                loop {
                    if stop.load(Ordering::SeqCst) {
                        return;
                    }
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(_) => {}
                        Err(e)
                            if is_timeout(&e)
                                || e.kind() == io::ErrorKind::Interrupted => {}
                        Err(_) => return,
                    }
                }
                let _ = stream.write_all(&marker);
                let _ = stream.flush();
                let _ = stream.shutdown(Shutdown::Write);
            }
            MockMode::UdpEcho => {
                let _ = wire::ReplyCodec::write(
                    &mut stream,
                    wire::REP_COMMAND_NOT_SUPPORTED,
                    zero(),
                );
            }
        }
        return;
    }

    if command == UDP_ASSOCIATE {
        seen.lock()
            .unwrap()
            .push(Seen::UdpAssociate(target.clone()));
        if !matches!(mode, MockMode::UdpEcho) {
            let _ = wire::ReplyCodec::write(&mut stream, wire::REP_COMMAND_NOT_SUPPORTED, zero());
            return;
        }
        let udp = match UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)) {
            Ok(socket) => socket,
            Err(_) => return,
        };
        udp.set_read_timeout(Some(IO_POLL)).ok();
        let Ok(udp_addr) = udp.local_addr() else {
            return;
        };
        if wire::ReplyCodec::write(&mut stream, wire::REP_OK, udp_addr).is_err() {
            return;
        }
        let mut buf = [0u8; 4096];
        while !stop.load(Ordering::SeqCst) {
            match udp.recv_from(&mut buf) {
                Ok((n, sender)) => {
                    let Ok((target, payload)) = parse_udp_request(&buf[..n]) else {
                        continue;
                    };
                    seen.lock()
                        .unwrap()
                        .push(Seen::UdpDatagram(target, payload.to_vec()));
                    let reply_target = Target::Domain("reply.invalid".into(), 53);
                    if let Ok(reply) = encode_udp_reply_target(&reply_target, b"pong-udp") {
                        let _ = udp.send_to(&reply, sender);
                    }
                }
                Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    }
}

fn fast_config() -> PolicyConfig {
    PolicyConfig {
        member_down_base_ms: 80,
        member_down_cap_ms: 200,
        tunnel_fail_base_ms: 80,
        tunnel_fail_cap_ms: 200,
        tunnel_fail_threshold: 2,
        tunnel_fail_distinct_hosts: 2,
        host_unreachable_threshold: 3,
    }
}

type PortMap = Arc<Mutex<HashMap<String, u16>>>;

fn start_combo(members: &[&str], map: &PortMap, config: PolicyConfig) -> Arc<ComboServer> {
    let ports = Arc::clone(map);
    let resolver: Arc<dyn MemberPortResolver> =
        Arc::new(move |id: &str| ports.lock().unwrap().get(id).copied());
    let server = ComboServer::bind_test(
        members.iter().map(|s| s.to_string()).collect(),
        resolver,
        config,
    )
    .expect("bind_test");
    server.start().expect("start");
    server
}

fn connect_control(port: u16) -> TcpStream {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
    stream.set_nodelay(true).ok();
    stream
}

fn socks_greeting(stream: &mut TcpStream) {
    stream.write_all(&[5, 1, wire::NO_AUTH]).unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [5, wire::NO_AUTH]);
}

fn read_socks_reply(stream: &mut TcpStream) -> (u8, SocketAddr) {
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).unwrap();
    assert_eq!(head[0], 5);
    let ip: IpAddr = match head[3] {
        1 => {
            let mut bytes = [0u8; 4];
            stream.read_exact(&mut bytes).unwrap();
            IpAddr::from(bytes)
        }
        4 => {
            let mut bytes = [0u8; 16];
            stream.read_exact(&mut bytes).unwrap();
            IpAddr::from(bytes)
        }
        other => panic!("неожиданный BND.ATYP={other}"),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).unwrap();
    (head[1], SocketAddr::new(ip, u16::from_be_bytes(port)))
}

fn socks_connect(port: u16, target: &Target) -> (TcpStream, u8) {
    let mut stream = connect_control(port);
    socks_greeting(&mut stream);
    let mut request = vec![5, CONNECT, 0];
    append_target(&mut request, target).unwrap();
    stream.write_all(&request).unwrap();
    let (rep, _) = read_socks_reply(&mut stream);
    (stream, rep)
}

fn echo_roundtrip(stream: &mut TcpStream, payload: &[u8]) {
    stream.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    stream.write_all(payload).unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, payload);
}

#[test]
fn failover_dead_to_live_echoes() {
    let live = MockSocks::start(MockMode::Echo);
    let dead_port = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let map: PortMap = Arc::new(Mutex::new(HashMap::from([
        ("dead".to_string(), dead_port),
        ("live".to_string(), live.port()),
    ])));
    let server = start_combo(&["dead", "live"], &map, fast_config());
    let target = Target::Domain("example.com".into(), 80);
    let (mut client, rep) = socks_connect(server.bound_port(), &target);
    assert_eq!(rep, wire::REP_OK);
    echo_roundtrip(&mut client, b"ping");
    assert_eq!(server.last_active_member().as_deref(), Some("live"));
    assert_eq!(live.seen(), vec![Seen::Connect(target)]);
    let details = server.unavailable_details();
    assert!(
        details
            .iter()
            .any(|d| d.starts_with("dead: карантин MemberDown")),
        "{details:?}"
    );
    drop(client);
    server.stop().unwrap();
}

#[test]
fn member_returns_after_quarantine_without_breaking_existing_session() {
    let mock_a = MockSocks::start(MockMode::Echo);
    let mock_b = MockSocks::start(MockMode::Echo);
    let a_port = mock_a.port();
    let dead_port = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let map: PortMap = Arc::new(Mutex::new(HashMap::from([
        ("a".to_string(), a_port),
        ("b".to_string(), mock_b.port()),
    ])));
    let server = start_combo(&["a", "b"], &map, fast_config());

    let (mut c1, rep) = socks_connect(
        server.bound_port(),
        &Target::Domain("one.example".into(), 80),
    );
    assert_eq!(rep, wire::REP_OK);
    echo_roundtrip(&mut c1, b"one");
    assert_eq!(server.last_active_member().as_deref(), Some("a"));
    drop(c1);

    map.lock().unwrap().insert("a".to_string(), dead_port);
    let (mut c2, rep) = socks_connect(
        server.bound_port(),
        &Target::Domain("two.example".into(), 80),
    );
    assert_eq!(rep, wire::REP_OK);
    echo_roundtrip(&mut c2, b"two");
    assert_eq!(server.last_active_member().as_deref(), Some("b"));

    map.lock().unwrap().insert("a".to_string(), a_port);
    thread::sleep(Duration::from_millis(200));
    let (mut c3, rep) = socks_connect(
        server.bound_port(),
        &Target::Domain("three.example".into(), 80),
    );
    assert_eq!(rep, wire::REP_OK);
    echo_roundtrip(&mut c3, b"three");
    assert_eq!(server.last_active_member().as_deref(), Some("a"));

    echo_roundtrip(&mut c2, b"still-b");
    assert_eq!(mock_b.connections(), 1);
    assert_eq!(mock_a.connections(), 2);

    drop(c2);
    drop(c3);
    server.stop().unwrap();
}

#[test]
fn domain_and_ipv6_targets_forwarded_as_atyp_without_dns() {
    let mock = MockSocks::start(MockMode::Echo);
    let map: PortMap = Arc::new(Mutex::new(HashMap::from([(
        "m".to_string(),
        mock.port(),
    )])));
    let server = start_combo(&["m"], &map, fast_config());
    let domain = Target::Domain("definitely-not-resolvable.invalid".into(), 443);
    let (mut c1, rep) = socks_connect(server.bound_port(), &domain);
    assert_eq!(rep, wire::REP_OK);
    echo_roundtrip(&mut c1, b"d");
    let v6 = Target::Address(SocketAddr::from((
        Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
        443,
    )));
    let (mut c2, rep) = socks_connect(server.bound_port(), &v6);
    assert_eq!(rep, wire::REP_OK);
    echo_roundtrip(&mut c2, b"6");
    assert_eq!(mock.seen(), vec![Seen::Connect(domain), Seen::Connect(v6)]);
    drop(c1);
    drop(c2);
    server.stop().unwrap();
}

#[test]
fn half_close_fin_is_propagated_and_response_is_readable() {
    let mock = MockSocks::start(MockMode::EofReply(b"after-eof".to_vec()));
    let map: PortMap = Arc::new(Mutex::new(HashMap::from([(
        "m".to_string(),
        mock.port(),
    )])));
    let server = start_combo(&["m"], &map, fast_config());
    let (mut client, rep) = socks_connect(
        server.bound_port(),
        &Target::Domain("half.example".into(), 80),
    );
    assert_eq!(rep, wire::REP_OK);
    client.write_all(b"request-body").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).unwrap();
    assert_eq!(out, b"after-eof");
    drop(client);
    server.stop().unwrap();
}

#[test]
fn stop_finishes_under_500ms_and_closes_listener() {
    let mock = MockSocks::start(MockMode::Echo);
    let map: PortMap = Arc::new(Mutex::new(HashMap::from([(
        "m".to_string(),
        mock.port(),
    )])));
    let server = start_combo(&["m"], &map, fast_config());
    let port = server.bound_port();
    let (mut client, rep) = socks_connect(port, &Target::Domain("stop.example".into(), 80));
    assert_eq!(rep, wire::REP_OK);
    echo_roundtrip(&mut client, b"hi");

    let started = Instant::now();
    server.stop().unwrap();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "stop занял {elapsed:?}"
    );
    assert!(!server.is_alive());
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    assert!(
        TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_err(),
        "listener должен быть закрыт после stop"
    );
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut buf = [0u8; 16];
    let _ = client.read(&mut buf);
}

#[test]
fn three_silent_members_exhaust_connect_budget() {
    let m1 = MockSocks::start(MockMode::Silent);
    let m2 = MockSocks::start(MockMode::Silent);
    let m3 = MockSocks::start(MockMode::Silent);
    let map: PortMap = Arc::new(Mutex::new(HashMap::from([
        ("m1".to_string(), m1.port()),
        ("m2".to_string(), m2.port()),
        ("m3".to_string(), m3.port()),
    ])));
    let server = start_combo(&["m1", "m2", "m3"], &map, fast_config());
    let started = Instant::now();
    let (_, rep) = socks_connect(
        server.bound_port(),
        &Target::Domain("slow.example".into(), 80),
    );
    let elapsed = started.elapsed();
    assert_eq!(rep, wire::REP_NETWORK_UNREACHABLE);
    assert!(
        elapsed <= Duration::from_millis(8_600),
        "3 молчащих участника обязаны уложиться в бюджет 8 с, вышло {elapsed:?}"
    );
    assert_eq!(server.last_active_member(), None);
    assert_eq!(m1.connections(), 1);
    assert_eq!(m2.connections(), 1);
    assert_eq!(m3.connections(), 1);
    server.stop().unwrap();
}

#[test]
fn single_target_reject_reply_is_forwarded_when_exhausted() {
    let mock = MockSocks::start(MockMode::Reject(wire::REP_CONNECTION_REFUSED));
    let map: PortMap = Arc::new(Mutex::new(HashMap::from([(
        "m".to_string(),
        mock.port(),
    )])));
    let server = start_combo(&["m"], &map, fast_config());
    let (_, rep) = socks_connect(
        server.bound_port(),
        &Target::Domain("blocked.example".into(), 80),
    );
    assert_eq!(rep, wire::REP_CONNECTION_REFUSED);
    assert_eq!(server.last_active_member(), None);
    server.stop().unwrap();
}

#[test]
fn udp_associate_preserves_domain_and_drops_frag() {
    let mock = MockSocks::start(MockMode::UdpEcho);
    let map: PortMap = Arc::new(Mutex::new(HashMap::from([(
        "m".to_string(),
        mock.port(),
    )])));
    let server = start_combo(&["m"], &map, fast_config());
    let mut control = connect_control(server.bound_port());
    socks_greeting(&mut control);
    let mut request = vec![5, UDP_ASSOCIATE, 0];
    append_target(
        &mut request,
        &Target::Address(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))),
    )
    .unwrap();
    control.write_all(&request).unwrap();
    let (rep, relay_addr) = read_socks_reply(&mut control);
    assert_eq!(rep, wire::REP_OK);
    assert!(relay_addr.ip().is_loopback());

    let client_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    client_udp
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let dest = Target::Domain("dns.invalid".into(), 5300);
    let datagram = encode_udp_reply_target(&dest, b"hello-udp").unwrap();
    client_udp.send_to(&datagram, relay_addr).unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = client_udp.recv_from(&mut buf).unwrap();
    let (reply_target, payload) = parse_udp_request(&buf[..n]).unwrap();
    assert_eq!(reply_target, Target::Domain("reply.invalid".into(), 53));
    assert_eq!(payload, b"pong-udp");

    let seen = mock.seen();
    assert!(
        seen.iter().any(|s| matches!(
            s,
            Seen::UdpDatagram(Target::Domain(host, 5300), p)
                if host == "dns.invalid" && p == b"hello-udp"
        )),
        "{seen:?}"
    );

    let mut frag = datagram.clone();
    frag[2] = 1;
    client_udp.send_to(&frag, relay_addr).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let stats = server.stats();
        if stats.udp_frag_dropped == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "udp_frag_dropped не инкрементирован: {stats:?}"
        );
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(200));
    let after = mock.seen();
    let count = after
        .iter()
        .filter(|s| matches!(s, Seen::UdpDatagram(..)))
        .count();
    assert_eq!(count, 1, "FRAG-датаграмма дошла до upstream: {after:?}");

    drop(control);
    server.stop().unwrap();
}

#[test]
fn unavailable_details_calls_resolver_outside_policy_lock() {
    // Резолвер, который реентерно зовёт методы сервера (те берут `policy`-лок).
    // Старый код звал резолвер ПОД `policy`-локом → гарантированный самодедлок
    // (кейс 27.12: combo_status → unavailable_details → instance_port → COMBOS).
    let slot: Arc<Mutex<Option<Weak<ComboServer>>>> = Arc::new(Mutex::new(None));
    let slot_for_resolver = Arc::clone(&slot);
    let resolver: Arc<dyn MemberPortResolver> = Arc::new(move |id: &str| -> Option<u16> {
        let server = slot_for_resolver
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|w| w.upgrade());
        if let Some(server) = server {
            let _ = server.members();
            let _ = server.last_active_member();
        }
        (id == "live").then_some(7900)
    });
    let server = ComboServer::bind_test(
        vec!["live".to_string(), "dead".to_string()],
        resolver,
        fast_config(),
    )
    .expect("bind_test");
    *slot.lock().unwrap() = Some(Arc::downgrade(&server));

    let (tx, rx) = std::sync::mpsc::channel::<Vec<String>>();
    let srv = Arc::clone(&server);
    thread::spawn(move || {
        let _ = tx.send(srv.unavailable_details());
    });
    let details = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("резолвер вызван под policy-локом: самодедлок в unavailable_details");
    assert!(
        details.iter().any(|d| d == "dead: остановлен"),
        "{details:?}"
    );
    assert!(
        details.iter().any(|d| d == "live: доступен"),
        "{details:?}"
    );
}

#[test]
fn select_calls_resolver_outside_policy_lock() {
    // Тот же инвариант для select(): реентерный резолвер + живая SOCKS-сессия.
    // Под `policy`-локом сессия зависала бы на этапе выбора участника.
    let refused_port = {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let slot: Arc<Mutex<Option<Weak<ComboServer>>>> = Arc::new(Mutex::new(None));
    let slot_for_resolver = Arc::clone(&slot);
    let resolver: Arc<dyn MemberPortResolver> = Arc::new(move |_id: &str| -> Option<u16> {
        let server = slot_for_resolver
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|w| w.upgrade());
        if let Some(server) = server {
            let _ = server.members();
        }
        Some(refused_port)
    });
    let server = ComboServer::bind_test(
        vec!["member".to_string()],
        resolver,
        fast_config(),
    )
    .expect("bind_test");
    server.start().expect("start");
    *slot.lock().unwrap() = Some(Arc::downgrade(&server));

    let (tx, rx) = std::sync::mpsc::channel::<u8>();
    let port = server.bound_port();
    thread::spawn(move || {
        let target = Target::Domain("example.com".into(), 80);
        let (_stream, rep) = socks_connect(port, &target);
        let _ = tx.send(rep);
    });
    let rep = rx
        .recv_timeout(Duration::from_secs(3))
        .expect("резолвер вызван под policy-локом: самодедлок в select");
    assert_ne!(rep, wire::REP_OK);
    server.stop().unwrap();
}
