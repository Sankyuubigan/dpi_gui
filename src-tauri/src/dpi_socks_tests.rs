//! Все network endpoints здесь созданы внутри теста на 127.0.0.1.
//! Внешние DNS, winws, WinDivert и пользовательские каналы не запускаются.

use crate::dpi_direct;
use crate::dpi_socks::{DpiSocksServer, SHUTDOWN_WAIT};
use crate::dpi_socks_resolver::DomainResolver;
use crate::dpi_socks_framing::{self as wire, Target};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Default)]
struct FakeResolver {
    answers: HashMap<String, Result<Vec<Ipv4Addr>, String>>,
}

impl DomainResolver for FakeResolver {
    fn resolve_ipv4(&self, host: &str) -> Result<Vec<Ipv4Addr>, String> {
        self.answers.get(host).cloned()
            .unwrap_or_else(|| Err(format!("fake DNS не знает {}", host)))
    }
    fn label(&self) -> &'static str { "fake_loopback" }
}

struct Fixture { server: Arc<DpiSocksServer> }

impl Fixture {
    fn new(resolver: FakeResolver) -> Self {
        let server = DpiSocksServer::start_test(Arc::new(resolver)).expect("loopback test server");
        Self { server }
    }
    fn finish(self) {
        self.server.stop().expect("все SOCKS5 workers завершаются");
        assert_eq!(dpi_direct::active_leases(), (0, 0));
        dpi_direct::release_source_port_pool().expect("все reservation возвращены");
    }
}

// Даже если assert упал посреди теста, закрываем control/upstream перед pool release.
// Повторный stop явно идемпотентен; при активном lease pool не уничтожается.
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(error) = self.server.stop() {
            log::warn!("[DPI SOCKS5 test] stop: {}", error);
        }
        if dpi_direct::active_leases() == (0, 0) {
            if let Err(error) = dpi_direct::release_source_port_pool() {
                log::warn!("[DPI SOCKS5 test] pool release: {}", error);
            }
        }
    }
}

fn fixture() -> Fixture { Fixture::new(FakeResolver::default()) }

#[test]
fn occupied_bind_releases_only_the_pool_created_by_that_attempt() {
    if dpi_direct::source_port_pool_is_active() {
        assert_eq!(dpi_direct::active_leases(), (0, 0));
        dpi_direct::release_source_port_pool().expect("чистая начальная фикстура");
    }
    let occupied = TcpListener::bind("127.0.0.1:0").expect("occupied loopback port");
    let address = occupied.local_addr().expect("occupied address");
    assert!(DpiSocksServer::bind_at(address, Arc::new(FakeResolver::default()), true).is_err());
    assert!(!dpi_direct::source_port_pool_is_active(), "новый пул не должен осиротеть");

    dpi_direct::ensure_source_port_pool().expect("preexisting pool");
    let before = dpi_direct::source_pool_stats_json();
    assert!(DpiSocksServer::bind_at(address, Arc::new(FakeResolver::default()), true).is_err());
    assert!(dpi_direct::source_port_pool_is_active(), "чужой пул нельзя удалить");
    assert_eq!(
        dpi_direct::source_pool_stats_json()["generation"], before["generation"],
        "повторный occupied bind не может подменить preexisting pool",
    );
    assert_eq!(dpi_direct::active_leases(), (0, 0));
    dpi_direct::release_source_port_pool().expect("fixture pool release");
}

fn greeting(server: &DpiSocksServer) -> TcpStream {
    let mut control = TcpStream::connect_timeout(&server.bound(), Duration::from_secs(2)).expect("local control");
    control.set_read_timeout(Some(Duration::from_secs(2))).expect("read timeout");
    control.set_write_timeout(Some(Duration::from_secs(2))).expect("write timeout");
    control.write_all(&[5, 1, 0]).expect("greeting");
    let mut reply = [0u8; 2];
    control.read_exact(&mut reply).expect("greeting reply");
    assert_eq!(reply, [5, 0]);
    control
}

fn send_request(control: &mut TcpStream, command: u8, target: Target) -> (u8, SocketAddr) {
    let mut request = vec![5, command, 0];
    match target {
        Target::Address(SocketAddr::V4(address)) => {
            request.push(1);
            request.extend_from_slice(&address.ip().octets());
            request.extend_from_slice(&address.port().to_be_bytes());
        }
        Target::Address(SocketAddr::V6(address)) => {
            request.push(4);
            request.extend_from_slice(&address.ip().octets());
            request.extend_from_slice(&address.port().to_be_bytes());
        }
        Target::Domain(host, port) => {
            request.push(3);
            request.push(host.len() as u8);
            request.extend_from_slice(host.as_bytes());
            request.extend_from_slice(&port.to_be_bytes());
        }
    }
    control.write_all(&request).expect("SOCKS request");
    let mut head = [0u8; 4];
    control.read_exact(&mut head).expect("SOCKS reply head");
    assert_eq!(head[0], 5);
    assert_eq!(head[2], 0);
    let address = match head[3] {
        1 => {
            let mut data = [0u8; 6];
            control.read_exact(&mut data).expect("SOCKS IPv4 reply");
            SocketAddr::from((Ipv4Addr::from([data[0], data[1], data[2], data[3]]), u16::from_be_bytes([data[4], data[5]])))
        }
        4 => {
            let mut data = [0u8; 18];
            control.read_exact(&mut data).expect("SOCKS IPv6 reply");
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&data[..16]);
            SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), u16::from_be_bytes([data[16], data[17]]))
        }
        atyp => panic!("reply ATYP {}", atyp),
    };
    (head[1], address)
}

fn udp_command(server: &DpiSocksServer, client: &UdpSocket, declared: bool) -> (TcpStream, SocketAddr) {
    let mut control = greeting(server);
    let assumed = if declared {
        Target::Address(client.local_addr().expect("client endpoint"))
    } else {
        Target::Address((Ipv4Addr::UNSPECIFIED, 0).into())
    };
    let (rep, relay) = send_request(&mut control, 3, assumed);
    assert_eq!(rep, 0, "UDP ASSOCIATE должен дать настоящий local relay");
    assert_eq!(relay.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_ne!(relay.port(), 0);
    (control, relay)
}

fn udp_packet(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(target) = target else { panic!("IPv4 UDP test target") };
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(&target.ip().octets());
    packet.extend_from_slice(&target.port().to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

fn receive_udp(client: &UdpSocket) -> (SocketAddr, Vec<u8>) {
    let mut packet = vec![0u8; 65535];
    let (n, _) = client.recv_from(&mut packet).expect("UDP SOCKS response");
    let (target, payload) = wire::parse_udp_request(&packet[..n]).expect("UDP SOCKS response format");
    let Target::Address(sender) = target else { panic!("TCP не упакован в UDP frame") };
    (sender, payload.to_vec())
}

fn echo_udp(socket: UdpSocket, replies: usize) -> std::thread::JoinHandle<Vec<u16>> {
    socket.set_read_timeout(Some(Duration::from_secs(2))).expect("echo timeout");
    std::thread::spawn(move || {
        let mut sources = Vec::new();
        for _ in 0..replies {
            let mut packet = [0u8; 65535];
            let (n, sender) = socket.recv_from(&mut packet).expect("echo UDP request");
            sources.push(sender.port());
            socket.send_to(&packet[..n], sender).expect("echo UDP response");
        }
        sources
    })
}

#[test]
fn no_auth_and_unsupported_method_have_distinct_handshakes() {
    let fixture = fixture();
    let no_auth = greeting(&fixture.server);
    drop(no_auth);
    let mut reject = TcpStream::connect(fixture.server.bound()).expect("reject control");
    reject.write_all(&[5, 1, 2]).expect("unsupported greeting");
    reject.set_read_timeout(Some(Duration::from_secs(2))).expect("reject timeout");
    let mut response = [0u8; 2];
    reject.read_exact(&mut response).expect("reject response");
    assert_eq!(response, [5, 0xff]);
    drop(reject);
    fixture.finish();
}

#[test]
fn production_bind_never_accepts_port_zero_or_wildcard() {
    assert!(DpiSocksServer::bind(0, Arc::new(FakeResolver::default())).is_err());
    assert!(DpiSocksServer::bind_at(
        (Ipv4Addr::UNSPECIFIED, 7903).into(), Arc::new(FakeResolver::default()), false,
    ).is_err());
    assert!(!dpi_direct::source_port_pool_is_active(), "invalid preflight не создаёт пул");
}

#[test]
fn tcp_ipv4_and_domain_reach_echo_with_reserved_source() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("TCP echo");
    let target = listener.local_addr().expect("echo endpoint");
    let echo = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().expect("echo accept");
            let mut bytes = [0u8; 64];
            let n = stream.read(&mut bytes).expect("echo client payload");
            stream.write_all(&bytes[..n]).expect("echo output");
        }
    });
    let fixture = Fixture::new(FakeResolver {
        answers: HashMap::from([("tcp.test".into(), Ok(vec![Ipv4Addr::LOCALHOST]))]),
    });
    for (destination, payload) in [
        (Target::Address(target), b"ipv4" as &[u8]),
        (Target::Domain("tcp.test".into(), target.port()), b"domain"),
    ] {
        let mut control = greeting(&fixture.server);
        let (rep, bound) = send_request(&mut control, 1, destination);
        assert_eq!(rep, 0);
        let bounds = dpi_direct::test_source_port_bounds();
        assert!((bounds.0..=bounds.1).contains(&bound.port()));
        control.write_all(payload).expect("send through SOCKS");
        let mut answer = vec![0u8; payload.len()];
        control.read_exact(&mut answer).expect("TCP through SOCKS");
        assert_eq!(answer, payload);
        drop(control);
        let deadline = Instant::now() + SHUTDOWN_WAIT;
        while fixture.server.session_stats().tcp != 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(fixture.server.session_stats().tcp, 0, "старая сессия снята с учёта");
        assert_eq!(fixture.server.registered_session_count(), 0);
    }
    echo.join().expect("two echo clients");
    fixture.finish();
}

#[test]
fn dns_failure_and_ipv6_do_not_become_fictitious_success() {
    let fixture = Fixture::new(FakeResolver {
        answers: HashMap::from([("broken.test".into(), Err("synthetic DNS failure".into()))]),
    });
    let mut dns = greeting(&fixture.server);
    let (rep, _) = send_request(&mut dns, 1, Target::Domain("broken.test".into(), 443));
    assert_eq!(rep, wire::REP_HOST_UNREACHABLE);
    drop(dns);
    let mut ipv6 = greeting(&fixture.server);
    let (rep, _) = send_request(&mut ipv6, 1, Target::Address((Ipv6Addr::LOCALHOST, 443).into()));
    assert_eq!(rep, wire::REP_ADDRESS_NOT_SUPPORTED);
    drop(ipv6);
    assert_eq!(dpi_direct::active_leases(), (0, 0));
    fixture.finish();
}

#[test]
fn unsupported_command_does_not_open_direct_socket() {
    let fixture = fixture();
    let mut control = greeting(&fixture.server);
    let (rep, _) = send_request(&mut control, 2, Target::Address((Ipv4Addr::LOCALHOST, 443).into()));
    assert_eq!(rep, wire::REP_COMMAND_NOT_SUPPORTED);
    drop(control);
    assert_eq!(dpi_direct::active_leases(), (0, 0));
    fixture.finish();
}

#[test]
fn udp_a_b_a_preserves_actual_sender_and_domain_targets() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("UDP remote A");
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("UDP remote B");
    let addr_a = a.local_addr().expect("A address");
    let addr_b = b.local_addr().expect("B address");
    let echo_a = echo_udp(a, 2);
    let echo_b = echo_udp(b, 2);
    let fixture = Fixture::new(FakeResolver {
        answers: HashMap::from([("voice-b.test".into(), Ok(vec![Ipv4Addr::LOCALHOST]))]),
    });
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("SOCKS UDP client");
    client.set_read_timeout(Some(Duration::from_secs(2))).expect("client timeout");
    let (control, relay) = udp_command(&fixture.server, &client, false);
    let mut domain = vec![0, 0, 0, 3, 12];
    domain.extend_from_slice(b"voice-b.test");
    domain.extend_from_slice(&addr_b.port().to_be_bytes());
    domain.extend_from_slice(b"B-domain");
    for frame in [
        udp_packet(addr_a, b"A-first"),
        wire::encode_udp_reply(addr_b, b"B-middle").expect("B request"),
        udp_packet(addr_a, b"A-last"),
        domain,
    ] { client.send_to(&frame, relay).expect("voice datagram"); }
    let mut responses = Vec::new();
    for _ in 0..4 { responses.push(receive_udp(&client)); }
    let source_a = echo_a.join().expect("A requests");
    let source_b = echo_b.join().expect("B request");
    assert_eq!(source_a[0], source_a[1], "A подтверждает multi-remote на одном upstream");
    assert_eq!(source_b.len(), 2);
    assert!(source_b.iter().all(|port| *port == source_a[0]), "A/B/domain используют один leased UDP");
    for payload in [b"A-first" as &[u8], b"A-last" as &[u8]] {
        assert!(responses.iter().any(|(from, bytes)| *from == addr_a && bytes == payload));
    }
    for payload in [b"B-middle" as &[u8], b"B-domain" as &[u8]] {
        assert!(responses.iter().any(|(from, bytes)| *from == addr_b && bytes == payload));
    }
    drop(control);
    for _ in 0..20 {
        if fixture.server.session_stats().udp == 0 { break; }
        std::thread::sleep(Duration::from_millis(20));
    }
    fixture.finish();
}

#[test]
fn udp_declared_and_first_loopback_clients_reject_other_ports() {
    for declared in [true, false] {
        let remote = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("remote");
        let target = remote.local_addr().expect("remote address");
        let echo = if declared { echo_udp(remote, 1) } else { echo_udp(remote, 2) };
        let fixture = fixture();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("declared client");
        client.set_read_timeout(Some(Duration::from_secs(2))).expect("client deadline");
        let rogue = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("another local sender");
        rogue.set_read_timeout(Some(Duration::from_millis(200))).expect("rogue deadline");
        let (control, relay) = udp_command(&fixture.server, &client, declared);
        client.send_to(&udp_packet(target, b"client"), relay).expect("learn client");
        assert_eq!(receive_udp(&client).1, b"client");
        rogue.send_to(&udp_packet(target, b"rogue"), relay).expect("rogue packet");
        if !declared { client.send_to(&udp_packet(target, b"after-rogue"), relay).expect("real client continues"); }
        assert!(rogue.recv_from(&mut [0u8; 128]).is_err(), "другой loopback port не должен стать клиентом");
        if declared { assert!(client.recv_from(&mut [0u8; 128]).is_err(), "rogue не отправляется наружу"); }
        else { assert_eq!(receive_udp(&client).1, b"after-rogue"); }
        echo.join().expect("one legitimate request");
        drop(control);
        fixture.finish();
    }
}

#[test]
fn udp_fragment_and_ipv6_are_dropped_without_breaking_valid_next_packet() {
    for ipv6 in [false, true] {
        let remote = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("remote");
        let target = remote.local_addr().expect("remote address");
        let echo = echo_udp(remote, 1);
        let fixture = fixture();
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
        client.set_read_timeout(Some(Duration::from_millis(200))).expect("client timeout");
        let (control, relay) = udp_command(&fixture.server, &client, false);
        let invalid = if ipv6 {
            let mut packet = vec![0, 0, 0, 4];
            packet.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
            packet.extend_from_slice(&target.port().to_be_bytes());
            packet.extend_from_slice(b"invalid");
            packet
        } else {
            let mut packet = udp_packet(target, b"fragment");
            packet[2] = 1;
            packet
        };
        client.send_to(&invalid, relay).expect("invalid UDP packet");
        client.send_to(&udp_packet(target, b"valid"), relay).expect("valid after invalid");
        assert_eq!(receive_udp(&client).1, b"valid");
        echo.join().expect("only valid datagram forwarded");
        drop(control);
        fixture.finish();
    }
}

#[test]
fn control_eof_returns_udp_reservation_and_closes_workers() {
    let fixture = fixture();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
    let (control, _) = udp_command(&fixture.server, &client, false);
    for _ in 0..50 {
        if fixture.server.session_stats().udp == 1 { break; }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(fixture.server.session_stats().udp, 1);
    let (_, before) = dpi_direct::active_leases();
    assert_eq!(before, 1);
    control.shutdown(std::net::Shutdown::Both).expect("control EOF");
    drop(control);
    let deadline = Instant::now() + SHUTDOWN_WAIT;
    while dpi_direct::active_leases().1 != 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(dpi_direct::active_leases(), (0, 0), "EOF закрыл upstream и reader");
    let recovered = dpi_direct::bind_udp().expect("source port доступен снова");
    let bounds = dpi_direct::test_source_port_bounds();
    assert!((bounds.0..=bounds.1).contains(&recovered.source_port()));
    drop(recovered);
    fixture.finish();
}

#[test]
fn session_limit_rejects_257th_control_without_allocating_upstream() {
    let fixture = fixture();
    let controls: Vec<TcpStream> = (0..crate::dpi_socks::SESSION_LIMIT)
        .map(|_| greeting(&fixture.server))
        .collect();
    let deadline = Instant::now() + SHUTDOWN_WAIT;
    while fixture.server.registered_session_count() < crate::dpi_socks::SESSION_LIMIT
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(fixture.server.registered_session_count(), crate::dpi_socks::SESSION_LIMIT);
    let mut excess = TcpStream::connect(fixture.server.bound()).expect("loopback excess control");
    excess.set_read_timeout(Some(SHUTDOWN_WAIT)).expect("excess timeout");
    excess.write_all(&[5, 1, 0]).expect("excess greeting");
    let mut reply = [0u8; 2];
    assert!(excess.read(&mut reply).unwrap_or(0) != 2 || reply != [5, 0],
        "полный registry не должен принимать новую SOCKS-сессию");
    assert_eq!(fixture.server.session_stats().tcp, 0, "greeting ещё не TCP CONNECT");
    drop(excess);
    drop(controls);
    fixture.finish();
}

#[test]
fn udp_refuses_129th_remote_without_evicting_known_peers() {
    let remotes: Vec<UdpSocket> = (0..129)
        .map(|_| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bounded remote"))
        .collect();
    for remote in &remotes {
        remote.set_read_timeout(Some(Duration::from_millis(100))).expect("remote timeout");
    }
    let fixture = fixture();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
    let (control, relay) = udp_command(&fixture.server, &client, true);
    for remote in &remotes {
        client.send_to(&udp_packet(remote.local_addr().expect("remote address"), b"one"), relay)
            .expect("bounded datagram");
    }
    std::thread::sleep(Duration::from_millis(150));
    for (index, remote) in remotes.iter().enumerate() {
        let mut payload = [0u8; 16];
        let received = remote.recv_from(&mut payload);
        if index < 128 {
            assert_eq!(received.expect("first 128 remotes allowed").0, 3, "remote {}", index);
            assert_eq!(&payload[..3], b"one");
        } else {
            assert!(received.is_err(), "129-й remote не должен вытеснять уже известные");
        }
    }
    drop(control);
    fixture.finish();
}

#[test]
fn udp_ignores_reverse_datagram_from_unrequested_remote() {
    let remote = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("requested remote");
    let address = remote.local_addr().expect("requested address");
    let echo = echo_udp(remote, 1);
    let foreign = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("unrequested remote");
    let fixture = fixture();
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
    client.set_read_timeout(Some(Duration::from_millis(200))).expect("client timeout");
    let (control, relay) = udp_command(&fixture.server, &client, false);
    client.send_to(&udp_packet(address, b"requested"), relay).expect("learn remote");
    assert_eq!(receive_udp(&client).1, b"requested");
    let upstream_port = echo.join().expect("requested reply")[0];
    foreign.send_to(b"spoofed", (Ipv4Addr::LOCALHOST, upstream_port)).expect("reverse spoof attempt");
    assert!(client.recv_from(&mut [0u8; 256]).is_err(), "unknown sender не передаётся клиенту");
    drop(control);
    fixture.finish();
}

#[test]
fn server_stop_is_bounded_with_live_tcp_and_udp_associations() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("idle server");
    let target = listener.local_addr().expect("idle address");
    let idle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("idle accept");
        stream
    });
    let fixture = fixture();
    let mut tcp = greeting(&fixture.server);
    let (rep, _) = send_request(&mut tcp, 1, Target::Address(target));
    assert_eq!(rep, 0);
    let udp_client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("UDP client");
    let (udp_control, _) = udp_command(&fixture.server, &udp_client, false);
    let started = Instant::now();
    fixture.server.stop().expect("bounded shutdown closes both sessions");
    assert!(started.elapsed() < Duration::from_secs(3), "общий срок не умножается на клиентов");
    drop(tcp);
    drop(udp_control);
    drop(idle.join().expect("remote accepted"));
    assert_eq!(dpi_direct::active_leases(), (0, 0));
    fixture.finish();
}
