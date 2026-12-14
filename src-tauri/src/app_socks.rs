//! Минимальный SOCKS5-клиент для локального релея вкладки «Программы».
//! Завершает TARGET-соединение на `127.0.0.1:7897` (mihomo mixed).
//! v1: только CONNECT (TCP); UDP ASSOCIATE — отдельная итерация.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

const SOCKS5_PORT: u16 = 7897;

/// Результат подключения к SOCKS5: готовый туннель к исходному destination.
pub fn connect(target: SocketAddr) -> Result<TcpStream, String> {
    connect_with_port(target, SOCKS5_PORT)
}

pub fn connect_with_port(target: SocketAddr, port: u16) -> Result<TcpStream, String> {
    let proxy = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&proxy, Duration::from_secs(5))
        .map_err(|e| format!("SOCKS5 {}: не подключиться: {}", proxy, e))?;
    stream.set_nodelay(true).ok();
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(5))).ok();

    // Hello: VERSION=5, NMETHODS=1, METHODS=[NO_AUTH]
    stream.write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("SOCKS5 hello: {}", e))?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply)
        .map_err(|e| format!("SOCKS5 hello-reply: {}", e))?;
    if reply[0] != 0x05 || reply[1] != 0x00 {
        return Err(format!("SOCKS5: метод не принят ({:?})", reply));
    }

    // CONNECT: VER CMD RSV ATYP ADDR PORT
    let mut req: Vec<u8> = vec![0x05, 0x01, 0x00];
    match target.ip() {
        IpAddr::V4(ip) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
        }
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&req).map_err(|e| format!("SOCKS5 CONNECT: {}", e))?;

    // Reply: VER REP RSV ATYP ... — читаем заголовок и адрес, порт.
    let mut head = [0u8; 4];
    stream.read_exact(&mut head)
        .map_err(|e| format!("SOCKS5 CONNECT-reply: {}", e))?;
    if head[1] != 0 {
        return Err(format!("SOCKS5 CONNECT отклонён (REP={})", head[1]));
    }
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).map_err(|e| format!("SOCKS5 domain-len: {}", e))?;
            l[0] as usize
        }
        other => return Err(format!("SOCKS5 ATYP={} неизвестен", other)),
    };
    let mut tail = vec![0u8; addr_len + 2];
    stream.read_exact(&mut tail).map_err(|e| format!("SOCKS5 CONNECT-bind: {}", e))?;
    // Тоннель живёт долго: таймаут handshake снимаем, иначе idle-пауза >30с
    // рвала бы YouTube/Discord-соединения.
    stream.set_read_timeout(None).ok();
    Ok(stream)
}

/// Общий для SOCKS и bound-direct поток: специальный try_clone нужен потому,
/// что DPI-source-port возвращается в пул только после закрытия обеих половин.
pub trait RelayStream: Read + Write + Send + Sized + 'static {
    fn try_clone_stream(&self) -> io::Result<Self>;
    fn shutdown_write(&self) -> io::Result<()>;
}

impl RelayStream for TcpStream {
    fn try_clone_stream(&self) -> io::Result<Self> { self.try_clone() }
    fn shutdown_write(&self) -> io::Result<()> { self.shutdown(std::net::Shutdown::Write) }
}

impl RelayStream for crate::dpi_direct::DpiTcpStream {
    fn try_clone_stream(&self) -> io::Result<Self> { self.try_clone_stream() }
    fn shutdown_write(&self) -> io::Result<()> { self.shutdown_write() }
}

/// Итог перекачки одного relay-соединения (11-ответ §2 п.1): байты в обе
/// стороны и машинная причина закрытия. Возвращается из `pump`, логируется
/// bounded (первые 16 потоков + все ошибки) в `app_tcp_relay::handle_connection`.
#[derive(Debug, Clone)]
pub struct PumpStats {
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub close_up: &'static str,
    pub close_down: &'static str,
}

impl PumpStats {
    fn clone_failure(direction: &'static str) -> Self {
        // Конкретные направления ставит pump в месте ошибки клонирования.
        Self { bytes_up: 0, bytes_down: 0, close_up: direction, close_down: direction }
    }

    pub fn has_error(&self) -> bool {
        for reason in [self.close_up, self.close_down] {
            if reason != "eof" && reason != "peer_closed" {
                return true;
            }
        }
        false
    }

    pub fn reason(&self) -> String {
        format!("up={} down={}", self.close_up, self.close_down)
    }
}

/// Устойчивое чтение одного направления: `WouldBlock`/`TimedOut`/`Interrupted`
/// НЕ являются обрывом соединения (на Windows принятый от nonblocking-listener
/// сокет наследует FIONBIO, а у других каналов могут остаться handshake-
/// таймауты). Спим коротко и читаем заново — раньше здесь был `break` + FIN,
/// из-за чего каждый TCP-поток Vesktop умирал на первом ожидании ответа
/// за ~1 мс после handshake (живой инцидент 14.12, 11-ответ Q1).
fn read_retry<S: RelayStream>(reader: &mut S, buf: &mut [u8]) -> Result<usize, String> {
    loop {
        match reader.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            ) => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Двунаправленная перекачка: `local` — прикладной сокет (наш listener),
/// `upstream` — SOCKS5-туннель в mihomo или direct-сокет per-app DPI.
/// Возвращает статистику потока для bounded close-лога релея.
pub fn pump<L: RelayStream, U: RelayStream>(local: L, upstream: U) -> PumpStats {
    let mut local_r = match local.try_clone_stream() {
        Ok(c) => c,
        Err(e) => {
            log::warn!("[AppRouting] relay: try_clone local: {}", e);
            return PumpStats::clone_failure("local_clone");
        }
    };
    let mut up_r = match upstream.try_clone_stream() {
        Ok(c) => c,
        Err(e) => {
            log::warn!("[AppRouting] relay: try_clone upstream: {}", e);
            return PumpStats::clone_failure("upstream_clone");
        }
    };
    let up_thread = std::thread::spawn(move || -> (u64, &'static str) {
        let mut buf = [0u8; 8192];
        let mut up_w = upstream;
        let mut bytes = 0u64;
        let reason = loop {
            match read_retry(&mut local_r, &mut buf) {
                Ok(0) => break "eof",
                Ok(n) => {
                    if let Err(e) = write_all_retry(&mut up_w, &buf[..n]) {
                        log::debug!("[AppRouting] relay up-write: {}", e);
                        break "write_error";
                    }
                    bytes += n as u64;
                }
                Err(e) => {
                    log::debug!("[AppRouting] relay local-read: {}", e);
                    break "read_error";
                }
            }
        };
        let _ = up_w.shutdown_write();
        (bytes, reason)
    });
    let mut local_w = local;
    let mut buf = [0u8; 8192];
    let mut bytes_down = 0u64;
    let close_down = loop {
        match read_retry(&mut up_r, &mut buf) {
            Ok(0) => break "eof",
            Ok(n) => {
                if let Err(e) = write_all_retry(&mut local_w, &buf[..n]) {
                    log::debug!("[AppRouting] relay down-write: {}", e);
                    break "write_error";
                }
                bytes_down += n as u64;
            }
            Err(e) => {
                log::debug!("[AppRouting] relay upstream-read: {}", e);
                break "read_error";
            }
        }
    };
    let _ = local_w.shutdown_write();
    let (bytes_up, close_up) = up_thread.join()
        .unwrap_or((0, "panicked"));
    PumpStats { bytes_up, bytes_down, close_up, close_down }
}

/// Запись с повтором при WouldBlock/Interrupted: после set_nonblocking(false)
/// write блокирующий, но защита нужна симметрично с read_retry —(timeout из
/// handshake на SOCKS-ветке не должен рвать туннель на первой большой записи).
fn write_all_retry<S: RelayStream>(writer: &mut S, mut buf: &[u8]) -> Result<(), String> {
    while !buf.is_empty() {
        match writer.write(buf) {
            Ok(0) => return Err("WriteZero: сокет закрыт на записи".into()),
            Ok(n) => buf = &buf[n..],
            Err(e) if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            ) => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

/// Устоявшаяся UDP ASSOCIATE: локальный сокет, для пересылки датаграмм через
/// SOCKS5-сервер. `relay` — адрес UDP-релея сервера.
pub struct UdpAssociate {
    pub socket: UdpSocket,
    pub relay: SocketAddr,
    _control: TcpStream,
}

impl UdpAssociate {
    /// Открыть UDP ASSOCIATE к `127.0.0.1:7897`. `client_udp` — адрес, который
    /// клиент (наш релей) уже слушает; mihomo вернёт адрес своего UDP-релея.
    pub fn open(client_udp: SocketAddr) -> Result<Self, String> {
        Self::open_with_port(client_udp, SOCKS5_PORT)
    }

    pub fn open_with_port(client_udp: SocketAddr, port: u16) -> Result<Self, String> {
        let proxy = SocketAddr::from(([127, 0, 0, 1], port));
        let mut control = TcpStream::connect_timeout(&proxy, Duration::from_secs(5))
            .map_err(|e| format!("SOCKS5 UDP ASSOCIATE connect: {}", e))?;
        control.write_all(&[0x05, 0x01, 0x00])
            .map_err(|e| format!("SOCKS5 hello: {}", e))?;
        let mut hs = [0u8; 2];
        control.read_exact(&mut hs).map_err(|e| format!("SOCKS5 hello-reply: {}", e))?;
        if hs[1] != 0 {
            return Err(format!("SOCKS5: метод не принят ({})", hs[1]));
        }
        let mut req = vec![0x05, 0x03, 0x00]; // CMD=UDP ASSOCIATE, ATYP=IPv4
        match client_udp.ip() {
            IpAddr::V4(ip) => {
                req.push(0x01);
                req.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(_) => {
                req.push(0x04);
                req.extend_from_slice(&[0u8; 16]); // v1: IPv6 не поддерживаем
            }
        }
        req.extend_from_slice(&client_udp.port().to_be_bytes());
        control.write_all(&req).map_err(|e| format!("SOCKS5 UDP ASSOC request: {}", e))?;

        let mut head = [0u8; 4];
        control.read_exact(&mut head).map_err(|e| format!("SOCKS5 UDP ASSOC reply: {}", e))?;
        if head[1] != 0 {
            return Err(format!("SOCKS5 UDP ASSOC отклонён (REP={})", head[1]));
        }
        let ip = match head[3] {
            0x01 => {
                let mut b = [0u8; 4];
                control.read_exact(&mut b).map_err(|e| format!("SOCKS5 BND.ADDR: {}", e))?;
                IpAddr::from(b)
            }
            0x04 => {
                let mut b = [0u8; 16];
                control.read_exact(&mut b).map_err(|e| format!("SOCKS5 BND.ADDR6: {}", e))?;
                IpAddr::from(b)
            }
            0x03 => {
                let mut l = [0u8; 1];
                control.read_exact(&mut l).map_err(|e| format!("SOCKS5 BND.LEN: {}", e))?;
                let mut b = vec![0u8; l[0] as usize];
                control.read_exact(&mut b).map_err(|e| format!("SOCKS5 BND.ADDR(domain): {}", e))?;
                let name = std::str::from_utf8(&b).map_err(|_| "SOCKS5 BND.ADDR не UTF-8".to_string())?;
                // mihomo обычно возвращает 127.0.0.1; домен резолвим как best-effort.
                name.to_socket_addrs()
                    .ok().and_then(|mut it| it.next()).map(|s| s.ip())
                    .unwrap_or(IpAddr::from([127, 0, 0, 1]))
            }
            other => return Err(format!("SOCKS5 BND.ATYP={} неизвестен", other)),
        };
        let mut port = [0u8; 2];
        control.read_exact(&mut port).map_err(|e| format!("SOCKS5 BND.PORT: {}", e))?;
        let relay = SocketAddr::new(ip, u16::from_be_bytes(port));
        let bind = SocketAddr::from(([127, 0, 0, 1], 0));
        let socket = UdpSocket::bind(bind).map_err(|e| format!("UDP bind: {}", e))?;
        socket.set_read_timeout(Some(Duration::from_millis(500))).ok();
        Ok(Self { socket, relay, _control: control })
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            socket: self.socket.try_clone()?,
            relay: self.relay,
            _control: self._control.try_clone()?,
        })
    }

    pub fn send_payload(&self, payload: &[u8], target: SocketAddr) -> Result<(), String> {
        let datagram = Self::wrap(payload, target)?;
        let sent = self.socket.send_to(&datagram, self.relay)
            .map_err(|e| format!("SOCKS5 UDP send: {}", e))?;
        if sent != datagram.len() {
            return Err(format!("SOCKS5 UDP отправлено {} из {} байт", sent, datagram.len()));
        }
        Ok(())
    }

    pub fn recv_payload(&self, buf: &mut [u8]) -> io::Result<Option<(Vec<u8>, SocketAddr)>> {
        let (n, _) = self.socket.recv_from(buf)?;
        Self::unwrap(&buf[..n])
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Инкапсулировать датаграмму в SOCKS5 UDP Request header.
    pub fn wrap(payload: &[u8], target: SocketAddr) -> Result<Vec<u8>, String> {
        let mut out = vec![0u8, 0, 0]; // RSV, FRAG
        match target.ip() {
            IpAddr::V4(ip) => {
                out.push(0x01);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(0x04);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.extend_from_slice(&target.port().to_be_bytes());
        out.extend_from_slice(payload);
        // v1: проверка длины (SOCKS5 UDP — максимум 65507 полезных байт).
        if out.len() > 65535 {
            return Err("UDP-пакет слишком большой для SOCKS5".into());
        }
        Ok(out)
    }

    /// Распаковать SOCKS5 UDP Response: вернуть (payload, source).
    pub fn unwrap(datagram: &[u8]) -> Result<(Vec<u8>, SocketAddr), String> {
        if datagram.len() < 10 {
            return Err("SOCKS5 UDP reply короче заголовка".into());
        }
        if datagram[2] != 0 {
            return Err(format!("SOCKS5 UDP FRAG={} не поддерживается", datagram[2]));
        }
        let mut off = 4;
        let ip = match datagram[3] {
            0x01 => {
                if datagram.len() < off + 4 + 2 { return Err("короткий IPv4 UDP reply".into()); }
                let mut b = [0u8; 4];
                b.copy_from_slice(&datagram[off..off + 4]);
                off += 4;
                IpAddr::from(b)
            }
            0x04 => {
                if datagram.len() < off + 16 + 2 { return Err("короткий IPv6 UDP reply".into()); }
                let mut b = [0u8; 16];
                b.copy_from_slice(&datagram[off..off + 16]);
                off += 16;
                IpAddr::from(b)
            }
            0x03 => {
                let n = datagram[off] as usize;
                off += 1;
                if datagram.len() < off + n + 2 { return Err("короткий domain UDP reply".into()); }
                let name = std::str::from_utf8(&datagram[off..off + n])
                    .map_err(|_| "SOCKS5 BND.ADDR — не UTF-8".to_string())?;
                off += n;
                let addr = std::net::ToSocketAddrs::to_socket_addrs(&(name, 0))
                    .ok().and_then(|mut it| it.next()).map(|s| s.ip())
                    .unwrap_or(IpAddr::from([127, 0, 0, 1]));
                addr
            }
            other => return Err(format!("SOCKS5 UDP ATYP={} неизвестен", other)),
        };
        let port = u16::from_be_bytes([datagram[off], datagram[off + 1]]);
        off += 2;
        Ok((datagram[off..].to_vec(), SocketAddr::new(ip, port)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks5_port_is_mihomo() {
        assert_eq!(SOCKS5_PORT, 7897);
    }

    #[test]
    fn udp_wrap_unwrap_roundtrip() {
        let target = SocketAddr::from(([8, 8, 8, 8], 443));
        let frame = UdpAssociate::wrap(b"hello", target).unwrap();
        let (payload, src) = UdpAssociate::unwrap(&frame).unwrap();
        assert_eq!(payload, b"hello");
        assert_eq!(src, target);
    }
}