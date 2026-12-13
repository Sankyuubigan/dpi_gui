//! Пользовательская TCP-проба явного DPI SOCKS5 endpoint.
//! Не подменяет UDP, WinDivert wire, Discord или суточную проверку канала.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

pub fn probe_tcp(host: String, port: u16) -> Result<serde_json::Value, String> {
    let endpoint = crate::dpi_channel::live_endpoint()?;
    probe_endpoint(endpoint, &host, port)
}

fn probe_endpoint(endpoint: SocketAddr, host: &str, port: u16) -> Result<serde_json::Value, String> {
    if !endpoint.is_ipv4() || !endpoint.ip().is_loopback() || endpoint.port() == 0 {
        return Err("DPI probe разрешён только к фактически bound IPv4 loopback endpoint".into());
    }
    let host = host.trim();
    if port == 0 { return Err("Удалённый TCP-порт probe не должен быть :0".into()); }
    if host.is_empty() || host.len() > 253 || !host.is_ascii()
        || host.bytes().any(|b| b == 0 || b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("Укажите корректный ASCII hostname или IPv4 для TCP probe".into());
    }
    let started = Instant::now();
    let mut client = TcpStream::connect_timeout(&endpoint, PROBE_TIMEOUT)
        .map_err(|e| format!("DPI listener {} недоступен: {}", endpoint, e))?;
    client.set_read_timeout(Some(PROBE_TIMEOUT)).map_err(|e| e.to_string())?;
    client.set_write_timeout(Some(PROBE_TIMEOUT)).map_err(|e| e.to_string())?;
    client.write_all(&[5, 1, 0]).map_err(|e| format!("SOCKS5 greeting: {}", e))?;
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting).map_err(|e| format!("SOCKS5 greeting reply: {}", e))?;
    if greeting != [5, 0] {
        return Err(format!("DPI endpoint не принял SOCKS5 NO_AUTH: {:02x?}", greeting));
    }

    let mut request = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(_)) => return Err("DPI egress IPv4-only: IPv6 target probe не поддержан".into()),
        Err(_) => {
            request.extend_from_slice(&[3, host.len() as u8]);
            request.extend_from_slice(host.as_bytes());
        }
    }
    request.extend_from_slice(&port.to_be_bytes());
    client.write_all(&request).map_err(|e| format!("SOCKS5 CONNECT request: {}", e))?;
    let mut head = [0u8; 4];
    client.read_exact(&mut head).map_err(|e| format!("SOCKS5 CONNECT reply: {}", e))?;
    if head[0] != 5 || head[2] != 0 {
        return Err(format!("Некорректный SOCKS5 CONNECT reply: {:02x?}", head));
    }
    let bound = read_bound_address(&mut client, head[3])?;
    if head[1] != 0 {
        return Err(format!("SOCKS5 CONNECT {}:{} отклонён: REP=0x{:02x}", host, port, head[1]));
    }
    let target = format!("{}:{}", host, port);
    let result = format!(
        "SOCKS5 TCP CONNECT через {} к {} успешен; исходящий source port {}. Не UDP/Discord/WinDivert-wire/24ч.",
        endpoint, target, bound.port()
    );
    Ok(serde_json::json!({
        "ok": true,
        "scope": "socks5_tcp_connect_only",
        "endpoint": endpoint.to_string(),
        "target": target,
        "source_port": bound.port(),
        "duration_ms": started.elapsed().as_millis(),
        "result": result,
    }))
}

fn read_bound_address(stream: &mut TcpStream, atyp: u8) -> Result<SocketAddr, String> {
    let target = match atyp {
        1 => {
            let mut data = [0u8; 6];
            stream.read_exact(&mut data).map_err(|e| format!("SOCKS5 BND IPv4: {}", e))?;
            SocketAddr::from(([data[0], data[1], data[2], data[3]], u16::from_be_bytes([data[4], data[5]])))
        }
        4 => {
            let mut data = [0u8; 18];
            stream.read_exact(&mut data).map_err(|e| format!("SOCKS5 BND IPv6: {}", e))?;
            SocketAddr::from((std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&data[..16]).expect("16 bytes")), u16::from_be_bytes([data[16], data[17]])))
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).map_err(|e| format!("SOCKS5 BND domain len: {}", e))?;
            let mut data = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut data).map_err(|e| format!("SOCKS5 BND domain: {}", e))?;
            return Err("DPI server не должен отвечать доменным BND вместо leased address".into());
        }
        _ => return Err(format!("SOCKS5 BND ATYP={} не поддержан", atyp)),
    };
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dpi_socks::DpiSocksServer;
    use crate::dpi_socks_resolver::DomainResolver;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::Arc;

    struct Resolver { target: Ipv4Addr }
    impl DomainResolver for Resolver {
        fn resolve_ipv4(&self, host: &str) -> Result<Vec<Ipv4Addr>, String> {
            assert_eq!(host, "tcp-probe.test");
            Ok(vec![self.target])
        }
        fn label(&self) -> &'static str { "fake_loopback" }
    }

    #[test]
    fn probe_does_real_tcp_connect_with_reserved_source() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("loopback target");
        let target = listener.local_addr().expect("target");
        let remote = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accepted through SOCKS");
            stream
        });
        let server = DpiSocksServer::start_test(Arc::new(Resolver { target: Ipv4Addr::LOCALHOST }))
            .expect("loopback SOCKS");
        let result = probe_endpoint(server.bound(), "tcp-probe.test", target.port())
            .expect("real TCP CONNECT");
        assert_eq!(result["scope"], "socks5_tcp_connect_only");
        assert!(result["ok"].as_bool().unwrap_or(false));
        let source = result["source_port"].as_u64().expect("source port") as u16;
        let bounds = crate::dpi_direct::test_source_port_bounds();
        assert!((bounds.0..=bounds.1).contains(&source));
        drop(remote.join().expect("remote connection"));
        server.stop().expect("stop probe session");
        assert_eq!(crate::dpi_direct::active_leases(), (0, 0));
        crate::dpi_direct::release_source_port_pool().expect("return reservations");
    }
}
