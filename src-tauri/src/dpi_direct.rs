//! Прямой upstream для per-app DPI.
//!
//! Relay-listener (58000+) НЕ входит в этот пул. Пока пул активен, свободные
//! TCP/UDP-порты зарезервированы нашими сокетами: иначе Windows могла бы выдать
//! такой же ephemeral-порт программе вне правил, а winws фильтрует именно порты.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};

pub const SRC_PORT_START: u16 = 58100;
pub const SRC_PORT_END: u16 = 58999;

static POOL: LazyLock<Mutex<Option<SourcePortPool>>> = LazyLock::new(|| Mutex::new(None));

#[derive(Default)]
struct ReservedPort {
    tcp: Option<Socket>,
    udp: Option<Socket>,
}

struct SourcePortPool {
    start: u16,
    end: u16,
    ports: BTreeMap<u16, ReservedPort>,
}

impl SourcePortPool {
    fn reserve(start: u16, end: u16) -> Result<Self, String> {
        if start == 0 || end < start {
            return Err(format!("некорректный диапазон исходящих портов {}-{}", start, end));
        }
        let mut ports = BTreeMap::new();
        for port in start..=end {
            let reserved = ReservedPort {
                tcp: Some(bound_socket(port, Type::STREAM, Protocol::TCP)?),
                udp: Some(bound_socket(port, Type::DGRAM, Protocol::UDP)?),
            };
            ports.insert(port, reserved);
        }
        Ok(Self { start, end, ports })
    }

    fn take_tcp(&mut self) -> Result<(u16, Socket), String> {
        let port = self.ports.iter().find_map(|(p, r)| r.tcp.is_some().then_some(*p));
        let port = port.ok_or_else(|| self.exhausted("TCP"))?;
        let socket = self.ports.get_mut(&port).and_then(|r| r.tcp.take())
            .ok_or_else(|| format!("порт {} исчез из пула DPI", port))?;
        Ok((port, socket))
    }

    fn take_udp(&mut self) -> Result<(u16, Socket), String> {
        let port = self.ports.iter().find_map(|(p, r)| r.udp.is_some().then_some(*p));
        let port = port.ok_or_else(|| self.exhausted("UDP"))?;
        let socket = self.ports.get_mut(&port).and_then(|r| r.udp.take())
            .ok_or_else(|| format!("порт {} исчез из пула DPI", port))?;
        Ok((port, socket))
    }

    fn exhausted(&self, proto: &str) -> String {
        format!(
            "свободные исходящие {}-порты DPI {}-{} закончились; случайный порт использован НЕ будет",
            proto, self.start, self.end
        )
    }
}

fn bound_socket(port: u16, kind: Type, protocol: Protocol) -> Result<Socket, String> {
    let socket = Socket::new(Domain::IPV4, kind, Some(protocol))
        .map_err(|e| format!("DPI {} socket: {}", protocol_name(protocol), e))?;
    #[cfg(windows)]
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            setsockopt, SO_REUSEADDR, SOL_SOCKET,
        };
        // WinSock: SO_EXCLUSIVEADDRUSE = ~SO_REUSEADDR (-5). В windows-sys
        // 0.52 этой константы нет; сохраняем выражение C-заголовка явно.
        const SO_EXCLUSIVEADDRUSE: i32 = !SO_REUSEADDR;
        let enabled: i32 = 1;
        // socket2 0.6 не экспортирует этот Windows-флаг. Без него резерв
        // защищён только от обычных bind; SO_EXCLUSIVEADDRUSE запрещает и
        // повторный bind со стороны процесса, включившего SO_REUSEADDR.
        let result = unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&enabled as *const i32).cast(),
                std::mem::size_of::<i32>() as i32,
            )
        };
        if result != 0 {
            return Err(format!(
                "DPI {}:{} SO_EXCLUSIVEADDRUSE: {}",
                protocol_name(protocol), port, std::io::Error::last_os_error(),
            ));
        }
    }
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())
        .map_err(|e| format!(
            "исходящий {}-порт DPI {} уже занят; per-app режим безопасно не запущен: {}",
            protocol_name(protocol), port, e
        ))?;
    let actual = socket.local_addr()
        .map_err(|e| format!("DPI {}:{} local_addr: {}", protocol_name(protocol), port, e))?
        .as_socket()
        .ok_or_else(|| format!("DPI {}:{} адрес не IPv4", protocol_name(protocol), port))?;
    if actual.port() != port {
        return Err(format!("DPI: запрошен порт {}, ОС выдала {}", port, actual.port()));
    }
    Ok(socket)
}

fn protocol_name(protocol: Protocol) -> &'static str {
    if protocol == Protocol::TCP { "TCP" } else { "UDP" }
}

fn with_pool<T>(f: impl FnOnce(&mut SourcePortPool) -> Result<T, String>) -> Result<T, String> {
    let mut guard = POOL.lock().map_err(|_| "пул DPI-портов повреждён".to_string())?;
    let pool = guard.as_mut().ok_or_else(|| {
        "пул DPI-портов не подготовлен: сначала включи per-app DPI".to_string()
    })?;
    f(pool)
}

pub fn ensure_source_port_pool() -> Result<(), String> {
    let mut guard = POOL.lock().map_err(|_| "пул DPI-портов повреждён".to_string())?;
    if guard.is_none() {
        *guard = Some(SourcePortPool::reserve(SRC_PORT_START, SRC_PORT_END)?);
    }
    Ok(())
}

pub fn source_port_pool_is_active() -> bool {
    POOL.lock().map(|pool| pool.is_some()).unwrap_or(false)
}

pub fn release_source_port_pool() {
    match POOL.lock() {
        Ok(mut guard) => *guard = None,
        Err(_) => log::error!("[DPI] нельзя освободить пул: mutex повреждён"),
    }
}

pub fn windivert_filter() -> String {
    format!(
        "(tcp.SrcPort >= {0} and tcp.SrcPort <= {1}) or (udp.SrcPort >= {0} and udp.SrcPort <= {1})",
        SRC_PORT_START, SRC_PORT_END
    )
}

/// Владеет исходным портом на всё время TCP-сессии: ОС не отдаст его чужой
/// программе после открытия соединения или позднего закрытия релея.
pub struct DpiTcpStream {
    lease: std::sync::Arc<TcpPortLease>,
}

struct TcpPortLease {
    stream: Option<TcpStream>,
    source_port: u16,
}

impl TcpPortLease {
    fn stream(&self) -> &TcpStream { self.stream.as_ref().expect("TCP жив до Drop") }
}

impl Drop for TcpPortLease {
    fn drop(&mut self) {
        self.stream.take();
        replace_tcp_reservation(self.source_port);
    }
}

impl DpiTcpStream {
    pub fn try_clone_stream(&self) -> std::io::Result<Self> {
        Ok(Self { lease: std::sync::Arc::clone(&self.lease) })
    }

    pub fn shutdown_write(&self) -> std::io::Result<()> {
        self.lease.stream().shutdown(std::net::Shutdown::Write)
    }
}

impl Read for DpiTcpStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let mut stream = self.lease.stream();
        stream.read(buf)
    }
}

impl Write for DpiTcpStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut stream = self.lease.stream();
        stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let mut stream = self.lease.stream();
        stream.flush()
    }
}


pub fn connect_tcp(target: SocketAddr) -> Result<DpiTcpStream, String> {
    let (port, socket) = with_pool(SourcePortPool::take_tcp)?;
    if let Err(e) = socket.connect_timeout(&target.into(), Duration::from_secs(5)) {
        let _ = with_pool(|pool| {
            pool.ports.entry(port).or_default().tcp = Some(socket);
            Ok(())
        });
        return Err(format!("прямой TCP {} через DPI-порт {}: {}", target, port, e));
    }
    let stream: TcpStream = socket.into();
    let source = stream.local_addr()
        .map_err(|e| format!("DPI TCP local_addr после connect: {}", e))?
        .port();
    if source != port {
        return Err(format!("DPI TCP: пул назначил {}, фактический порт {}", port, source));
    }
    let _ = stream.set_nodelay(true);
    Ok(DpiTcpStream {
        lease: std::sync::Arc::new(TcpPortLease { stream: Some(stream), source_port: port }),
    })
}

fn replace_tcp_reservation(port: u16) {
    let replacement = match bound_socket(port, Type::STREAM, Protocol::TCP) {
        Ok(s) => s,
        Err(e) => {
            log::warn!("[DPI] TCP-порт {} не возвращён в пул: {}", port, e);
            return;
        }
    };
    match POOL.lock() {
        Ok(mut guard) => {
            if let Some(pool) = guard.as_mut() {
                pool.ports.entry(port).or_default().tcp = Some(replacement);
            }
        }
        Err(_) => log::error!("[DPI] освобождение TCP {}: mutex повреждён", port),
    }
}

pub fn bind_udp() -> Result<(UdpSocket, u16), String> {
    let (port, socket) = with_pool(SourcePortPool::take_udp)?;
    let socket: UdpSocket = socket.into();
    socket.set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|e| format!("DPI UDP read timeout: {}", e))?;
    let actual = socket.local_addr()
        .map_err(|e| format!("DPI UDP local_addr: {}", e))?
        .port();
    if actual != port {
        return Err(format!("DPI UDP: пул назначил {}, фактический порт {}", port, actual));
    }
    Ok((socket, port))
}

/// Вернуть порт ПОСЛЕ закрытия всех try_clone() этой UDP-розетки.
pub fn release_udp(port: u16) {
    let replacement = match bound_socket(port, Type::DGRAM, Protocol::UDP) {
        Ok(s) => s,
        Err(e) => {
            log::warn!("[DPI] порт {} не возвращён в пул: {}", port, e);
            return;
        }
    };
    match POOL.lock() {
        Ok(mut guard) => {
            if let Some(pool) = guard.as_mut() {
                pool.ports.entry(port).or_default().udp = Some(replacement);
            }
        }
        Err(_) => log::error!("[DPI] освобождение UDP {}: mutex повреждён", port),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn filter_matches_the_same_pool_as_socket_binds() {
        let filter = windivert_filter();
        assert!(filter.contains(&format!("tcp.SrcPort >= {}", SRC_PORT_START)));
        assert!(filter.contains(&format!("udp.SrcPort <= {}", SRC_PORT_END)));
        assert!(crate::app_capture::relay_port_for(crate::channels::DPI) < SRC_PORT_START);
    }

    fn free_port() -> u16 {
        // Номер выдаёт ОС, а не жёсткая константа теста — параллельный прогон
        // не дерётся за один локальный порт. TCP и UDP независимы, поэтому
        // временная TCP-розетка сразу освобождается перед резервом обоих типов.
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("free test port")
            .local_addr().expect("test address").port()
    }

    #[test]
    fn reserved_udp_port_cannot_be_taken_twice_or_replaced_by_random_port() {
        let requested_port = free_port();
        let mut pool = SourcePortPool::reserve(requested_port, requested_port).expect("тестовый диапазон свободен");
        let (port, socket) = pool.take_udp().expect("первый bind");
        assert_eq!(port, requested_port);
        let err = pool.take_udp().expect_err("не должен уходить на порт 0");
        assert!(err.contains("НЕ будет"));
        pool.ports.get_mut(&port).expect("порт").udp = Some(socket);
        assert_eq!(pool.take_udp().expect("повторный bind").0, port);
    }

    #[test]
    fn occupied_pool_is_an_honest_startup_error() {
        let port = free_port();
        let reserved = SourcePortPool::reserve(port, port).expect("первая резервация");
        let error = match SourcePortPool::reserve(port, port) {
            Err(error) => error,
            Ok(_) => panic!("занятый порт не должен молча пропускаться"),
        };
        assert!(error.contains("уже занят"), "{}", error);
        drop(reserved);
    }

    #[test]
    fn direct_tcp_uses_bound_source_port_on_loopback_socket() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback listener");
        let target = listener.local_addr().expect("listener address");
        let server = std::thread::spawn(move || {
            let (mut stream, client) = listener.accept().expect("accept");
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).expect("read");
            stream.write_all(&byte).expect("write");
            client.port()
        });
        let port = free_port();
        let mut pool = SourcePortPool::reserve(port, port).expect("тестовый пул");
        let (port, socket) = pool.take_tcp().expect("зарезервированный порт");
        socket.connect_timeout(&target.into(), Duration::from_secs(2)).expect("local TCP connect");
        let mut stream: TcpStream = socket.into();
        assert_eq!(stream.local_addr().expect("bound source").port(), port);
        stream.write_all(&[7]).expect("write");
        let mut reply = [0u8; 1];
        stream.read_exact(&mut reply).expect("reply");
        assert_eq!(reply, [7]);
        assert_eq!(server.join().expect("server join"), port);
    }
}
