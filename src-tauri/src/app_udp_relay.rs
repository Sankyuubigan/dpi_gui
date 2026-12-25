//! UDP-часть streamdump-релея. Локальный destination из IP_PKTINFO плюс
//! peer=(remote_ip,client_port) образуют точный оригинальный flow. Вне прокси
//! подключённый UDP-сокет НИКОГДА не создаётся: send_to сохраняет multi-remote.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::app_capture::CaptureState;
use crate::app_socks::UdpAssociate;

type ClientKey = ([u8; 4], u16);

/// UDP-сессия живёт меньше TCP-флоу (P0, 02-ответ спеца): голос/STUN
/// пересоздают сокеты часто, а мёртвая сессия держит source-port lease и
/// поток чтения. 45с простоя — с запасом на паузы в разговоре.
const UDP_SESSION_IDLE_SECS: u64 = 45;
/// Жёсткий потолок числа сессий на канал (защита от утечки при шторме
/// короткоживущих UDP-сокетов). При переполнении вытесняется самая старая.
const UDP_SESSIONS_MAX: usize = 192;

/// Ошибка отправки: транспортную (сокет/SOCKS) нельзя путать с логической
/// («flow истёк»). Только транспортная означает «UDP через канал не работает»
/// и только она эвиктит сессию и увеличивает `udp_associate_errors`.
enum SendError {
    Transport(String),
    Flow(String),
}

impl SendError {
    fn text(&self) -> &str {
        match self {
            SendError::Transport(s) | SendError::Flow(s) => s,
        }
    }
}

/// Гасит `alive` при любом выходе reader-потока (включая панику): serve()
/// по этому флагу вытесняет мёртвую сессию, а не шлёт в неё пакеты вечно.
struct AliveGuard(Arc<AtomicBool>);

impl Drop for AliveGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

#[cfg(windows)]
mod reflected {
    use super::*;
    use std::mem::{align_of, size_of};
    use std::os::windows::io::AsRawSocket;
    use std::ptr;
    use std::sync::LazyLock;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Networking::WinSock::{
        self as wsa, WSAIoctl, LPFN_WSARECVMSG,
    };

    // Используем фактическую сигнатуру через LPFN ниже, не самодельный alias.
    static RECVMSG_ADDRESS: LazyLock<Result<usize, String>> = LazyLock::new(|| unsafe {
        let socket = wsa::socket(wsa::AF_INET as i32, wsa::SOCK_DGRAM as i32, wsa::IPPROTO_UDP as i32);
        if socket == wsa::INVALID_SOCKET { return Err(io::Error::last_os_error().to_string()); }
        let guid = GUID {
            data1: 0xf689d7c8, data2: 0x6f1f, data3: 0x436b,
            data4: [0x8a, 0x53, 0xe5, 0x4f, 0xe3, 0x51, 0xc3, 0x22],
        };
        let mut function = 0usize;
        let mut bytes = 0u32;
        let rc = WSAIoctl(
            socket, wsa::SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&guid as *const GUID).cast(), size_of::<GUID>() as u32,
            (&mut function as *mut usize).cast(), size_of::<usize>() as u32,
            &mut bytes, ptr::null_mut(), None,
        );
        wsa::closesocket(socket);
        if rc == wsa::SOCKET_ERROR {
            return Err(format!("WSARecvMsg extension: {}", io::Error::last_os_error()));
        }
        if bytes as usize != size_of::<usize>() || function == 0 {
            return Err(format!("WSARecvMsg: неверный указатель ({} байт)", bytes));
        }
        Ok(function)
    });

    /// Подготовить reflected listener. Без pktinfo маршрутизация запрещена,
    /// потому что угадывание (client_ip,cp) смешивает чужие UDP-флоу.
    pub fn prepare(socket: &UdpSocket) -> io::Result<()> {
        let raw = socket.as_raw_socket() as wsa::SOCKET;
        unsafe {
            let enabled = 1u32;
            if wsa::setsockopt(
                raw, wsa::IPPROTO_IP, wsa::IP_PKTINFO,
                (&enabled as *const u32).cast(), size_of::<u32>() as i32,
            ) != 0 {
                return Err(io::Error::last_os_error());
            }
            let disabled = 0u32;
            let mut returned = 0u32;
            if WSAIoctl(
                raw, 0x9800_000C, // SIO_UDP_CONNRESET
                (&disabled as *const u32).cast(), size_of::<u32>() as u32,
                ptr::null_mut(), 0, &mut returned, ptr::null_mut(), None,
            ) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[repr(align(8))]
    struct Aligned([u8; 256]);

    /// Возвращает payload, peer=(remote_ip,client_port), local destination.
    pub fn recv(socket: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddrV4Ref, Ipv4Addr)> {
        let address = RECVMSG_ADDRESS.as_ref().map_err(|e| io::Error::new(io::ErrorKind::Unsupported, e.clone()))?;
        let recvmsg: LPFN_WSARECVMSG = Some(unsafe { std::mem::transmute(*address) });
        let recvmsg = recvmsg.ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "WSARecvMsg недоступен"))?;
        let mut source: wsa::SOCKADDR_STORAGE = unsafe { std::mem::zeroed() };
        let mut data = wsa::WSABUF { len: buf.len() as u32, buf: buf.as_mut_ptr() };
        let mut control = Aligned([0; 256]);
        let mut message = wsa::WSAMSG {
            name: (&mut source as *mut wsa::SOCKADDR_STORAGE).cast(),
            namelen: size_of::<wsa::SOCKADDR_STORAGE>() as i32,
            lpBuffers: &mut data,
            dwBufferCount: 1,
            Control: wsa::WSABUF { len: control.0.len() as u32, buf: control.0.as_mut_ptr() },
            dwFlags: 0,
        };
        let mut received = 0u32;
        if unsafe { recvmsg(
            socket.as_raw_socket() as wsa::SOCKET, &mut message, &mut received,
            ptr::null_mut(), None,
        ) } == wsa::SOCKET_ERROR {
            return Err(io::Error::last_os_error());
        }
        if message.namelen < size_of::<wsa::SOCKADDR_IN>() as i32
            || source.ss_family != wsa::AF_INET {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "UDP reflected peer не IPv4"));
        }
        let source = unsafe { &*((&source as *const wsa::SOCKADDR_STORAGE).cast::<wsa::SOCKADDR_IN>()) };
        let peer = SocketAddrV4Ref {
            ip: Ipv4Addr::from(u32::from_be(unsafe { source.sin_addr.S_un.S_addr })),
            port: u16::from_be(source.sin_port),
        };
        let mut destination = None;
        let header_len = size_of::<wsa::CMSGHDR>();
        let data_offset = align_up(header_len, align_of::<usize>());
        let end = message.Control.len as usize;
        let mut offset = 0usize;
        while offset + header_len <= end {
            let header = unsafe { ptr::read_unaligned(control.0.as_ptr().add(offset).cast::<wsa::CMSGHDR>()) };
            if header.cmsg_len < header_len || offset + header.cmsg_len > end { break; }
            if header.cmsg_level == wsa::IPPROTO_IP
                && header.cmsg_type == wsa::IP_PKTINFO
                && data_offset + size_of::<wsa::IN_PKTINFO>() <= header.cmsg_len {
                let info = unsafe { ptr::read_unaligned(
                    control.0.as_ptr().add(offset + data_offset).cast::<wsa::IN_PKTINFO>(),
                ) };
                destination = Some(Ipv4Addr::from(u32::from_be(unsafe { info.ipi_addr.S_un.S_addr })));
            }
            let next = offset + align_up(header.cmsg_len, align_of::<wsa::CMSGHDR>());
            if next <= offset { break; }
            offset = next;
        }
        let destination = destination.ok_or_else(|| io::Error::new(
            io::ErrorKind::InvalidData, "IP_PKTINFO отсутствует: client_ip не угадывается",
        ))?;
        Ok((received as usize, peer, destination))
    }

    fn align_up(value: usize, alignment: usize) -> usize {
        (value + alignment - 1) & !(alignment - 1)
    }

    #[derive(Clone, Copy)]
    pub struct SocketAddrV4Ref { pub ip: Ipv4Addr, pub port: u16 }
}

#[cfg(not(windows))]
mod reflected {
    use super::*;
    pub struct SocketAddrV4Ref { pub ip: Ipv4Addr, pub port: u16 }
    pub fn prepare(_: &UdpSocket) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "перехват доступен только на Windows"))
    }
    pub fn recv(_: &UdpSocket, _: &mut [u8]) -> io::Result<(usize, SocketAddrV4Ref, Ipv4Addr)> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "перехват доступен только на Windows"))
    }
}

#[derive(Clone)]
enum Outbound {
    Direct(crate::dpi_direct::DpiUdpSocket),
    Socks(UdpAssociate),
}

impl Outbound {
    fn open(channel: &str) -> Result<Self, String> {
        if channel == crate::channels::DPI {
            // bind_udp() сам отключает SIO_UDP_CONNRESET и держит source-port lease.
            Ok(Self::Direct(crate::dpi_direct::bind_udp()?))
        } else {
            let port = if crate::channels::instance_kind(channel).as_deref()
                == Some(crate::channels::COMBO)
            {
                crate::proxy_core::instance_port(channel)
                    .ok_or_else(|| format!("combo-канал «{}» не поднят", channel))?
            } else {
                crate::proxy_core::port_for_channel_id(channel)
            };
            Ok(Self::Socks(UdpAssociate::open_with_port(
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)), port,
            )?))
        }
    }

    fn send(&self, payload: &[u8], target: SocketAddr) -> Result<(), String> {
        match self {
            Self::Direct(socket) => {
                let sent = socket.send_to(payload, target)
                    .map_err(|e| format!("DPI UDP send_to: {}", e))?;
                if sent != payload.len() {
                    return Err(format!("DPI UDP отправлено {} из {} байт", sent, payload.len()));
                }
            }
            Self::Socks(associate) => associate.send_payload(payload, target)?,
        }
        Ok(())
    }

    /// Совместное владение без OS-клона: DpiUdpSocket — Arc-lease,
    /// UdpAssociate — Arc на сокет/control.
    fn shared_clone(&self) -> Self { self.clone() }

    fn recv(&self, buf: &mut [u8]) -> io::Result<Option<(Vec<u8>, SocketAddr)>> {
        match self {
            Self::Direct(socket) => socket.recv_from(buf)
                .map(|(n, from)| Some((buf[..n].to_vec(), from))),
            Self::Socks(associate) => associate.recv_payload(buf),
        }
    }
}

struct UdpSession {
    client: ClientKey,
    channel: String,
    outbound: Option<Arc<Outbound>>,
    stop: Arc<AtomicBool>,
    /// Reader-поток жив. false = сессия мертва и подлежит вытеснению.
    alive: Arc<AtomicBool>,
    last_seen: Arc<Mutex<Instant>>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl UdpSession {
    fn open(
        client: ClientKey, flow: &crate::app_capture::RelayFlow,
        listener: &Arc<UdpSocket>, state: Arc<CaptureState>,
    ) -> Result<Self, String> {
        let channel = flow.channel.clone();
        // Последующий target НЕ выбирает канал — сессия привязана к первому flow.
        let outbound = Arc::new(Outbound::open(&channel)?);
        let reader_socket = outbound.shared_clone();
        let sender = Arc::clone(listener);
        let stop = Arc::new(AtomicBool::new(false));
        let alive = Arc::new(AtomicBool::new(true));
        let last_seen = Arc::new(Mutex::new(Instant::now()));
        let reader_stop = Arc::clone(&stop);
        let reader_alive = Arc::clone(&alive);
        let reader_seen = Arc::clone(&last_seen);
        let reader_state = Arc::clone(&state);
        let reader_channel = channel.clone();
        let reader = std::thread::Builder::new()
            .name("dpi-app-udp-read".into())
            .spawn(move || {
                let _alive_guard = AliveGuard(reader_alive);
                let mut buf = vec![0u8; 65535];
                while !reader_stop.load(Ordering::Relaxed) {
                    match reader_socket.recv(&mut buf) {
                        Ok(Some((payload, actual_from))) if !payload.is_empty() => {
                            let IpAddr::V4(actual_ip) = actual_from.ip() else { continue; };
                            if reader_state.find_exact_flow(
                                17, client.0, client.1, actual_ip.octets(),
                            ).is_none() {
                                reader_state.bump_stat(|s| s.relay_unknown = s.relay_unknown.saturating_add(1));
                                continue;
                            }
                            reader_state.remember_udp_reply(
                                client.0, client.1, actual_from, reader_channel.clone(),
                            );
                            // 11-ответ Q10: relay_reply_udp считается ТОЛЬКО при
                            // фактическом restore в app_capture_loop (один инжект
                            // одному счётчику). Здесь мы получили датаграмму от
                            // upstream, но до реального клиента её ещё должен
                            // отправить диспетчер — считать её ЗДЕСЬ = 2×.
                            // Реальный remote_ip открывает exact restore; relay-порт и local-port
                            // берём из listener, а из captured flow — исходный remote_port.
                            let reply_via = SocketAddr::new(actual_from.ip(), client.1);
                            if let Err(e) = sender.send_to(&payload, reply_via) {
                                if reader_stop.load(Ordering::Relaxed) { break; }
                                log::debug!("[AppRouting] UDP ответ клиенту: {}", e);
                            }
                            if let Ok(mut seen) = reader_seen.lock() { *seen = Instant::now(); }
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {}
                        Err(e) => {
                            if !reader_stop.load(Ordering::Relaxed) {
                                log::debug!("[AppRouting] UDP upstream recv: {}", e);
                            }
                            break;
                        }
                    }
                }
            })
            .map_err(|e| format!("UDP reader thread: {}", e))?;
        Ok(Self { client, channel, outbound: Some(outbound), stop, alive, last_seen, reader: Some(reader) })
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    fn send_current(
        &self, local_ip: [u8; 4], peer: reflected::SocketAddrV4Ref,
        state: &CaptureState, payload: &[u8],
    ) -> Result<(), SendError> {
        if local_ip != self.client.0 || peer.port != self.client.1 {
            return Err(SendError::Flow("UDP session: точный ключ клиента не совпал".into()));
        }
        let flow = state.find_exact_flow(17, local_ip, peer.port, peer.ip.octets())
            .ok_or_else(|| SendError::Flow("UDP-flow истёк: destination не угадывается".into()))?;
        if flow.channel != self.channel {
            return Err(SendError::Flow("UDP session: destination требует другой канал".into()));
        }
        let target = SocketAddr::new(IpAddr::V4(peer.ip), flow.remote_port);
        self.outbound.as_ref()
            .ok_or_else(|| SendError::Flow("UDP-сессия уже закрыта".into()))?
            .send(payload, target)
            .map_err(SendError::Transport)?;
        if let Ok(mut seen) = self.last_seen.lock() { *seen = Instant::now(); }
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.outbound.take(); // закрыть control/leases до ожидания reader
        if let Some(reader) = self.reader.take() {
            if reader.join().is_err() { log::warn!("[AppRouting] UDP reader завершился с паникой"); }
        }
    }
}

/// Единственный владелец relay-порта (07-Q6): reuse выключен перед bind.
fn bind_exclusive_udp(port: u16) -> Result<Arc<UdpSocket>, String> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4, socket2::Type::DGRAM, Some(socket2::Protocol::UDP),
    ).map_err(|e| format!("UDP-релей {} socket: {}", port, e))?;
    socket.set_reuse_address(false)
        .map_err(|e| format!("UDP-релей {} reuse off: {}", port, e))?;
    socket.bind(&std::net::SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())
        .map_err(|e| format!("UDP-релей {} bind: {}", port, e))?;
    Ok(Arc::new(socket.into()))
}

fn report_udp_start_failure(
    state: &CaptureState,
    msg: String,
    owner: Option<crate::port_owner::PortOwner>,
    ready: &Option<SyncSender<Result<(), String>>>,
) -> String {
    state.udp_running.store(false, Ordering::Relaxed);
    if let Ok(mut slot) = state.udp_error.lock() {
        *slot = Some(msg.clone());
    }
    if let Ok(mut slot) = state.udp_owner.lock() {
        *slot = owner;
    }
    log::error!("[AppRouting] UDP-релей не запущен: {}", msg);
    if let Some(tx) = ready.as_ref() {
        let _ = tx.try_send(Err(msg.clone()));
    }
    msg
}

pub fn serve(
    state: Arc<CaptureState>,
    ready: Option<SyncSender<Result<(), String>>>,
) -> Result<(), String> {
    let bind = SocketAddr::from((Ipv4Addr::UNSPECIFIED, state.relay_port));
    let listener = match bind_exclusive_udp(state.relay_port) {
        Ok(listener) => listener,
        Err(raw) => {
            let (msg, owner) =
                crate::port_owner::describe_bind_conflict("UDP", state.relay_port, &raw);
            return Err(report_udp_start_failure(&state, msg, owner, &ready));
        }
    };
    if let Err(e) = reflected::prepare(&listener) {
        let msg = format!("UDP IP_PKTINFO/CONNRESET: {}", e);
        return Err(report_udp_start_failure(&state, msg, None, &ready));
    }
    if let Err(e) = listener.set_read_timeout(Some(Duration::from_millis(100))) {
        let msg = format!("UDP-релей timeout: {}", e);
        return Err(report_udp_start_failure(&state, msg, None, &ready));
    }
    state.udp_running.store(true, Ordering::Relaxed);
    if let Ok(mut slot) = state.udp_error.lock() {
        *slot = None;
    }
    if let Ok(mut slot) = state.udp_owner.lock() {
        *slot = None;
    }
    if let Some(tx) = ready.as_ref() {
        let _ = tx.try_send(Ok(()));
    }
    log::info!("[AppRouting] UDP streamdump-релей слушает {}", bind);
    let mut sessions: HashMap<ClientKey, UdpSession> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    while !state.stop.load(Ordering::Relaxed) {
        match reflected::recv(&listener, &mut buf) {
            Ok((n, peer, local_ip)) if n > 0 => {
                let key = (local_ip.octets(), peer.port);
                let Some(flow) = state.find_exact_flow(17, key.0, key.1, peer.ip.octets()) else {
                    state.bump_stat(|s| s.relay_unknown = s.relay_unknown.saturating_add(1));
                    continue;
                };
                // Мёртвую сессию не переиспользуем: закрываем и открываем заново.
                let needs_open = sessions.get(&key).map(|s| !s.is_alive()).unwrap_or(true);
                if needs_open {
                    if let Some(mut dead) = sessions.remove(&key) { dead.stop(); }
                    match UdpSession::open(key, &flow, &listener, Arc::clone(&state)) {
                        Ok(session) => { sessions.insert(key, session); }
                        Err(e) => {
                            log::debug!("[AppRouting] UDP session: {}", e);
                            // SOCKS-ветка = UDP ASSOCIATE mihomo (13-ответ §5.4 п.5):
                            // её отказ значит «UDP через канал не работает», и UI
                            // обязан сказать это явно, а не только в debug-логе.
                            let is_socks = flow.channel != crate::channels::DPI;
                            state.bump_stat(|s| {
                                s.errors += 1; s.upstream_errors += 1;
                                if is_socks {
                                    s.udp_associate_errors = s.udp_associate_errors.saturating_add(1);
                                }
                            });
                            continue;
                        }
                    }
                }
                if let Some(session) = sessions.get(&key) {
                    if let Err(e) = session.send_current(key.0, peer, &state, &buf[..n]) {
                        log::debug!("[AppRouting] UDP exact send: {}", e.text());
                        let is_socks = session.channel != crate::channels::DPI;
                        let transport = matches!(e, SendError::Transport(_));
                        state.bump_stat(|s| {
                            s.errors += 1; s.upstream_errors += 1;
                            if transport && is_socks {
                                s.udp_associate_errors = s.udp_associate_errors.saturating_add(1);
                            }
                        });
                        // Транспортная ошибка = сессия нерабочая: вытесняем,
                        // иначе каждый следующий пакет будет падать так же.
                        if transport {
                            if let Some(mut dead) = sessions.remove(&key) { dead.stop(); }
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => {}
            Err(e) => {
                log::warn!("[AppRouting] UDP accept: {}", e);
                state.bump_stat(|s| s.errors += 1);
            }
        }
        // Эвикция (P0, 02-ответ спеца): мёртвый reader, простой > 45с,
        // переполнение LRU-потолка. Раньше мёртвая сессия жила до 120с
        // FLOW_IDLE_SECS и продолжала получать пакеты в закрытый сокет.
        let mut expired: Vec<ClientKey> = sessions.iter().filter_map(|(key, session)| {
            let dead = !session.is_alive();
            let idle = session.last_seen.lock()
                .map(|t| t.elapsed() > Duration::from_secs(UDP_SESSION_IDLE_SECS))
                .unwrap_or(true);
            (dead || idle).then_some(*key)
        }).collect();
        if sessions.len() > UDP_SESSIONS_MAX {
            let mut by_age: Vec<(ClientKey, Instant)> = sessions.iter()
                .map(|(key, session)| {
                    (*key, session.last_seen.lock().map(|t| *t).unwrap_or_else(|_| Instant::now()))
                })
                .collect();
            by_age.sort_by_key(|(_, seen)| *seen);
            let excess = sessions.len() - UDP_SESSIONS_MAX;
            expired.extend(by_age.into_iter().take(excess).map(|(key, _)| key));
        }
        for key in expired {
            if let Some(mut session) = sessions.remove(&key) { session.stop(); }
        }
    }
    for (_, mut session) in sessions { session.stop(); }
    state.udp_running.store(false, Ordering::Relaxed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_and_tcp_relays_can_share_a_port() {
        let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("TCP");
        let port = tcp.local_addr().expect("адрес").port();
        let udp = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).expect("UDP с тем же номером");
        assert_eq!(udp.local_addr().expect("адрес").port(), port);
    }

    fn ipv4_octets(addr: SocketAddr) -> [u8; 4] {
        match addr.ip() {
            IpAddr::V4(ip) => ip.octets(),
            IpAddr::V6(_) => panic!("тестовый destination не IPv4"),
        }
    }

    #[test]
    fn multi_remote_dpi_session_forwards_both_destinations() {
        crate::dpi_direct::ensure_source_port_pool().expect("bounded source pool");
        let state = CaptureState::new_with_port(u16::MAX - 7);
        let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("first echo");
        let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("second echo");
        let destination1 = first.local_addr().expect("target1");
        let destination2 = second.local_addr().expect("target2");
        let client_port = 53555;
        // local_port — клиентский порт приложения, как в process_packet (07-Q2).
        state.remember_flow_ch(
            (17, [192, 168, 1, 5], client_port, ipv4_octets(destination1), destination1.port()),
            client_port, (destination1.ip(), destination1.port()), crate::channels::DPI.into(),
        );
        let outbound = Outbound::Direct(crate::dpi_direct::bind_udp().expect("DPI UDP"));
        for (payload, destination, socket) in [
            (&b"stun"[..], destination1, &first),
            (&b"voice"[..], destination2, &second),
        ] {
            state.remember_udp_reply(
                [192, 168, 1, 5], client_port, destination, crate::channels::DPI.into(),
            );
            outbound.send(payload, destination).expect("destination send");
            let mut buf = [0u8; 128];
            let (n, from) = socket.recv_from(&mut buf).expect("echo request");
            assert_eq!(&buf[..n], payload);
            socket.send_to(payload, from).expect("echo reply");
            let (received, actual) = outbound.recv(&mut buf).expect("receive").expect("payload");
            assert_eq!(received, payload);
            assert_eq!(actual, destination);
            assert!(state.find_exact_flow(
                17, [192, 168, 1, 5], client_port, ipv4_octets(destination),
            ).is_some());
        }
        drop(outbound);
        crate::dpi_direct::release_source_port_pool().expect("lease released");
    }

    #[test]
    fn pktinfo_returns_exact_local_destination_and_peer() {
        let listener = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("listener");
        reflected::prepare(&listener).expect("IP_PKTINFO");
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), listener.local_addr().expect("addr").port());
        for payload in [&b"first"[..], &b"second"[..]] {
            let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("client");
            client.send_to(payload, target).expect("datagram");
            let mut buf = [0u8; 128];
            let (n, peer, local) = reflected::recv(&listener, &mut buf).expect("reflected packet");
            assert_eq!(&buf[..n], payload);
            assert_eq!(local, Ipv4Addr::LOCALHOST);
            assert_eq!(peer.port, client.local_addr().expect("client addr").port());
            assert_eq!(peer.ip, Ipv4Addr::LOCALHOST);
        }
    }

    #[test]
    fn udp_bind_conflict_records_error_owner_and_ready_failure() {
        let occupied = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).expect("occupied UDP");
        let port = occupied.local_addr().expect("addr").port();
        let state = Arc::new(CaptureState::new_with_port(port));
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let err = serve(Arc::clone(&state), Some(tx)).expect_err("порт занят — честная ошибка");
        assert!(err.contains("10048"), "ошибка должна нести исходный код: {}", err);
        assert!(!state.udp_running.load(Ordering::Relaxed));
        let recorded = state.udp_error.lock().unwrap().clone().expect("udp_error записан");
        assert_eq!(recorded, err);
        let owner = state.udp_owner.lock().unwrap().clone().expect("владелец порта найден");
        assert_eq!(owner.proto, "UDP");
        assert!(owner.is_self);
        let ready = rx.recv_timeout(Duration::from_secs(1)).expect("ready получен");
        assert_eq!(ready.expect_err("ready должен быть Err"), err);
        drop(occupied);
    }

    #[test]
    fn socks_socket_subtype_is_not_direct() {
        let target = "192.0.2.1:50000".parse().expect("адрес");
        let wrapped = crate::app_socks::UdpAssociate::wrap(b"voice", target).expect("SOCKS UDP header");
        let (payload, received_target) = crate::app_socks::UdpAssociate::unwrap(&wrapped).expect("SOCKS UDP reply");
        assert_eq!(payload, b"voice");
        assert_eq!(received_target, target);
    }
}
