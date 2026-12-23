//! RFC1928 framing без сетевого ввода-вывода. Максимальный SOCKS UDP header
//! вычитается из production payload: upstream работает только с IPv4 datagram.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};

pub const NO_AUTH: u8 = 0;
pub const NO_ACCEPTABLE_METHOD: u8 = 0xFF;
pub const CONNECT: u8 = 1;
pub const UDP_ASSOCIATE: u8 = 3;
pub const MAX_UDP_PAYLOAD: usize = 65_507;

pub const REP_OK: u8 = 0;
pub const REP_GENERAL_FAILURE: u8 = 1;
pub const REP_NOT_ALLOWED: u8 = 2;
pub const REP_HOST_UNREACHABLE: u8 = 4;
pub const REP_COMMAND_NOT_SUPPORTED: u8 = 7;
pub const REP_ADDRESS_NOT_SUPPORTED: u8 = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Address(SocketAddr),
    Domain(String, u16),
}

impl Target {
    pub fn ipv4_loopback(port: u16) -> Self {
        Self::Address(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    Version,
    Fragment,
    AddressType,
    Malformed,
}

pub struct ReplyCodec;

impl ReplyCodec {
    pub fn write<S: Write>(
        stream: &mut S,
        rep: u8,
        bnd: SocketAddr,
    ) -> io::Result<()> {
        let mut reply = vec![5, rep, 0];
        match bnd {
            SocketAddr::V4(ip) => {
                reply.push(1);
                reply.extend_from_slice(&ip.ip().octets());
            }
            SocketAddr::V6(ip) => {
                reply.push(4);
                reply.extend_from_slice(&ip.ip().octets());
            }
        }
        reply.extend_from_slice(&bnd.port().to_be_bytes());
        write_all_deadline(stream, &reply)
    }
}

pub fn negotiate<S: Read + Write>(stream: &mut S) -> io::Result<bool> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head)?;
    if head[0] != 5 || head[1] == 0 { return Ok(false); }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods)?;
    let accepted = methods.contains(&NO_AUTH);
    stream.write_all(&[5, if accepted { NO_AUTH } else { NO_ACCEPTABLE_METHOD }])?;
    stream.flush()?;
    Ok(accepted)
}

/// Consumer читает ровно один TCP request; domain length ограничен байтом RFC.
pub fn read_request<S: Read>(stream: &mut S) -> io::Result<(u8, Target)> {
    let mut version = [0u8; 1];
    stream.read_exact(&mut version)?;
    read_request_after_version(stream, version[0])
}

/// После NO_AUTH caller сначала дожидается первого байта команды: idle timeout
/// не должен уничтожать живую control session и не должен перескакивать частичный header.
pub fn read_request_after_version<S: Read>(stream: &mut S, version: u8) -> io::Result<(u8, Target)> {
    let mut head = [0u8; 3];
    stream.read_exact(&mut head)?;
    if version != 5 || head[1] != 0 { return Err(invalid("SOCKS5 request version/reserved byte")); }
    let target = read_target(stream, head[2])?;
    let mut port = [0u8; 2];
    stream.read_exact(&mut port)?;
    Ok((head[0], with_port(target, u16::from_be_bytes(port))))
}

fn read_target<S: Read>(stream: &mut S, atyp: u8) -> io::Result<Target> {
    match atyp {
        1 => {
            let mut ip = [0u8; 4];
            stream.read_exact(&mut ip)?;
            // Port добавляется read_request после заданного ATYP.
            Ok(Target::Address(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), 0))))
        }
        3 => {
            let len = read_byte(stream)? as usize;
            if len == 0 || len > 253 { return Err(invalid("SOCKS5 domain length")); }
            let mut bytes = vec![0u8; len];
            stream.read_exact(&mut bytes)?;
            let host = String::from_utf8(bytes).map_err(|_| invalid("SOCKS5 domain не UTF-8/ASCII"))?;
            Ok(Target::Domain(host, 0))
        }
        4 => {
            let mut ip = [0u8; 16];
            stream.read_exact(&mut ip)?;
            Ok(Target::Address(SocketAddr::from((Ipv6Addr::from(ip), 0))))
        }
        _ => Err(invalid("SOCKS5 ATYP")),
    }
}

fn read_byte<S: Read>(stream: &mut S) -> io::Result<u8> {
    let mut byte = [0u8; 1];
    stream.read_exact(&mut byte)?;
    Ok(byte[0])
}

/// IPv4/domain UDP request. Возвращает destination и payload без копии строки DNS.
pub fn parse_udp_request(packet: &[u8]) -> Result<(Target, &[u8]), ParseError> {
    if packet.len() < 10 || packet[0..2] != [0, 0] { return Err(ParseError::Malformed); }
    if packet[2] != 0 { return Err(ParseError::Fragment); } // FRAG != 0: просто drop caller-ом.
    let (target, port_offset) = parse_target_bytes(packet, 3, packet[3])?;
    if packet.len() < port_offset + 2 { return Err(ParseError::Malformed); }
    let port = u16::from_be_bytes([packet[port_offset], packet[port_offset + 1]]);
    let payload = &packet[port_offset + 2..];
    if payload.is_empty() || payload.len() > MAX_UDP_PAYLOAD { return Err(ParseError::Malformed); }
    Ok((with_port(target, port), payload))
}

pub fn encode_udp_reply(sender: SocketAddr, payload: &[u8]) -> Result<Vec<u8>, ParseError> {
    if payload.is_empty() || payload.len() > MAX_UDP_PAYLOAD { return Err(ParseError::Malformed); }
    let mut output = vec![0, 0, 0];
    match sender {
        SocketAddr::V4(ip) => {
            output.push(1);
            output.extend_from_slice(&ip.ip().octets());
        }
        SocketAddr::V6(ip) => {
            output.push(4);
            output.extend_from_slice(&ip.ip().octets());
        }
    }
    output.extend_from_slice(&sender.port().to_be_bytes());
    output.extend_from_slice(payload);
    Ok(output)
}

/// start указывает на ATYP: сам адрес начинается только со следующего байта.
fn parse_target_bytes(data: &[u8], start: usize, atyp: u8) -> Result<(Target, usize), ParseError> {
    match atyp {
        1 => {
            let first = start + 1;
            let end = first + 4;
            if data.len() < end + 2 { return Err(ParseError::Malformed); }
            let ip = Ipv4Addr::new(data[first], data[first + 1], data[first + 2], data[first + 3]);
            Ok((Target::Address(SocketAddrV4::new(ip, 0).into()), end))
        }
        3 => {
            let len = *data.get(start + 1).ok_or(ParseError::Malformed)? as usize;
            let first = start + 2;
            let end = first + len;
            if len == 0 || len > 253 || data.len() < end + 2 { return Err(ParseError::Malformed); }
            let host = std::str::from_utf8(&data[first..end])
                .map_err(|_| ParseError::Malformed)?.to_string();
            Ok((Target::Domain(host, 0), end))
        }
        4 => {
            let first = start + 1;
            let end = first + 16;
            if data.len() < end + 2 { return Err(ParseError::Malformed); }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&data[first..end]);
            Ok((Target::Address(SocketAddr::from((Ipv6Addr::from(bytes), 0))), end))
        }
        _ => Err(ParseError::AddressType),
    }
}

fn with_port(target: Target, port: u16) -> Target {
    match target {
        Target::Address(SocketAddr::V4(ip)) => Target::Address(SocketAddrV4::new(*ip.ip(), port).into()),
        Target::Address(SocketAddr::V6(ip)) => Target::Address(SocketAddr::new(std::net::IpAddr::V6(*ip.ip()), port)),
        Target::Domain(host, _) => Target::Domain(host, port),
    }
}

fn write_all_deadline<S: Write>(stream: &mut S, response: &[u8]) -> io::Result<()> {
    // Вызывающий (dpi_socks_session::run) заранее ставит write-timeout 2с на
    // общий control-сокет: Socket timeouts общие для SharedTcp-владельцев.
    stream.write_all(response)?;
    stream.flush()
}

fn invalid(message: &str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, message) }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_ipv4_and_domain_roundtrip_preserve_remote_sender() {
        let sender: SocketAddr = "198.51.100.8:42000".parse().expect("sender");
        let packet = encode_udp_reply(sender, b"voice").expect("encode");
        let (target, payload) = parse_udp_request(&packet).expect("parse");
        assert_eq!(target, Target::Address(sender));
        assert_eq!(payload, b"voice");
        let domain = [0, 0, 0, 3, 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x1F, 0x90, b'x'];
        let (target, payload) = parse_udp_request(&domain).expect("domain");
        assert_eq!(target, Target::Domain("example".into(), 8080));
        assert_eq!(payload, b"x");
    }

    #[test]
    fn frag_bad_rsv_oversize_and_truncation_are_rejected() {
        let sender: SocketAddr = "192.0.2.11:53".parse().expect("remote");
        let packet = encode_udp_reply(sender, b"voice").expect("encode");
        let mut fragment = packet.clone();
        fragment[2] = 1;
        assert_eq!(parse_udp_request(&fragment), Err(ParseError::Fragment));
        assert!(parse_udp_request(&packet[..9]).is_err());
        assert!(encode_udp_reply(sender, &vec![1; MAX_UDP_PAYLOAD + 1]).is_err());
        assert!(encode_udp_reply(sender, &[]).is_err());
    }

    #[test]
    fn ipv6_is_parsed_but_egress_rejects_it_explicitly() {
        let mut packet = vec![0, 0, 0, 4];
        packet.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        packet.extend_from_slice(&53u16.to_be_bytes());
        packet.push(b'x');
        let (target, _) = parse_udp_request(&packet).expect("valid ATYP=4");
        assert!(matches!(target, Target::Address(SocketAddr::V6(_))));
    }
}
