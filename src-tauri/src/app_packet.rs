//! Разбор/перезапись IPv4 TCP/UDP-пакетов для пер-process редиректа.
//! v1: только IPv4; IPv6 честно пропускается (лог в capture-слое).

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Info {
    pub ihl: usize,     // длина IP-заголовка в байтах
    pub total_len: usize,
    pub protocol: u8,
    pub src: [u8; 4],
    pub dst: [u8; 4],
}

fn read_u16be(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn write_u16be(b: &mut [u8], v: u16) {
    b.copy_from_slice(&v.to_be_bytes());
}

/// Контрольная сумма RFC 1071 (ones-complement sum big-endian u16).
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn parse_ipv4(pkt: &[u8]) -> Option<Ipv4Info> {
    if pkt.len() < 20 {
        return None;
    }
    if pkt[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    let total_len = read_u16be(&pkt[2..4]) as usize;
    if total_len < ihl || total_len > pkt.len() {
        return None;
    }
    let mut src = [0u8; 4];
    src.copy_from_slice(&pkt[12..16]);
    let mut dst = [0u8; 4];
    dst.copy_from_slice(&pkt[16..20]);
    Some(Ipv4Info { ihl, total_len, protocol: pkt[9], src, dst })
}

pub fn tcp_ports(pkt: &[u8], info: Ipv4Info) -> Option<(u16, u16)> {
    if info.protocol != IPPROTO_TCP || pkt.len() < info.ihl + 4 {
        return None;
    }
    Some((read_u16be(&pkt[info.ihl..info.ihl + 2]), read_u16be(&pkt[info.ihl + 2..info.ihl + 4])))
}

pub fn udp_ports(pkt: &[u8], info: Ipv4Info) -> Option<(u16, u16)> {
    if info.protocol != IPPROTO_UDP || pkt.len() < info.ihl + 4 {
        return None;
    }
    Some((read_u16be(&pkt[info.ihl..info.ihl + 2]), read_u16be(&pkt[info.ihl + 2..info.ihl + 4])))
}

fn fix_ip_checksum(pkt: &mut [u8], ihl: usize) {
    write_u16be(&mut pkt[10..12], 0);
    let sum = checksum(&pkt[..ihl]);
    write_u16be(&mut pkt[10..12], sum);
}

/// Пересчитать TCP/UDP checksum с новыми адресами псевдо-заголовка.
/// Вызывать ПОСЛЕ подмены port/ip и обнуления поля checksum сегмента.
fn fix_transport_checksum(pkt: &mut [u8], info: Ipv4Info, pseudo_src: [u8; 4], pseudo_dst: [u8; 4]) {
    let proto = info.protocol;
    let seg_len = info.total_len - info.ihl;
    let checksum_offset = match proto {
        IPPROTO_TCP => info.ihl + 16,
        IPPROTO_UDP => info.ihl + 6,
        _ => return,
    };
    if pkt.len() < checksum_offset + 2 {
        return;
    }
    write_u16be(&mut pkt[checksum_offset..checksum_offset + 2], 0);
    let mut pseudo = Vec::with_capacity(12 + seg_len);
    pseudo.extend_from_slice(&pseudo_src);
    pseudo.extend_from_slice(&pseudo_dst);
    pseudo.push(0);
    pseudo.push(proto);
    pseudo.extend_from_slice(&(seg_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&pkt[info.ihl..info.total_len]);
    let sum = checksum(&pseudo);
    write_u16be(&mut pkt[checksum_offset..checksum_offset + 2], sum);
}

/// Подменить IP-адрес назначения и порт TCP. Меняет `pkt` на месте.
pub fn rewrite_tcp_dst(pkt: &mut [u8], info: Ipv4Info, new_dst: [u8; 4], new_port: u16) -> Option<()> {
    if info.protocol != IPPROTO_TCP || pkt.len() < info.ihl + 20 {
        return None;
    }
    pkt[16..20].copy_from_slice(&new_dst);
    let port_off = info.ihl + 2;
    write_u16be(&mut pkt[port_off..port_off + 2], new_port);
    fix_ip_checksum(pkt, info.ihl);
    fix_transport_checksum(pkt, info, info.src, new_dst);
    Some(())
}

/// Подменить IP-адрес источника и порт TCP (обратный путь от релея).
pub fn rewrite_tcp_src(pkt: &mut [u8], info: Ipv4Info, new_src: [u8; 4], new_port: u16) -> Option<()> {
    if info.protocol != IPPROTO_TCP || pkt.len() < info.ihl + 20 {
        return None;
    }
    pkt[12..16].copy_from_slice(&new_src);
    let port_off = info.ihl;
    write_u16be(&mut pkt[port_off..port_off + 2], new_port);
    fix_ip_checksum(pkt, info.ihl);
    fix_transport_checksum(pkt, info, new_src, info.dst);
    Some(())
}

/// Подменить destination для UDP.
pub fn rewrite_udp_dst(pkt: &mut [u8], info: Ipv4Info, new_dst: [u8; 4], new_port: u16) -> Option<()> {
    if info.protocol != IPPROTO_UDP || pkt.len() < info.ihl + 8 {
        return None;
    }
    pkt[16..20].copy_from_slice(&new_dst);
    let port_off = info.ihl + 2;
    write_u16be(&mut pkt[port_off..port_off + 2], new_port);
    fix_ip_checksum(pkt, info.ihl);
    fix_transport_checksum(pkt, info, info.src, new_dst);
    Some(())
}

/// Подменить source для UDP (обратный путь от релея).
pub fn rewrite_udp_src(pkt: &mut [u8], info: Ipv4Info, new_src: [u8; 4], new_port: u16) -> Option<()> {
    if info.protocol != IPPROTO_UDP || pkt.len() < info.ihl + 8 {
        return None;
    }
    pkt[12..16].copy_from_slice(&new_src);
    let port_off = info.ihl;
    write_u16be(&mut pkt[port_off..port_off + 2], new_port);
    fix_ip_checksum(pkt, info.ihl);
    fix_transport_checksum(pkt, info, new_src, info.dst);
    Some(())
}

/// Приватный/loopback/link-local адрес — не трогаем (референс ProxiFyre LAN bypass).
pub fn is_lan_or_special(ip: [u8; 4]) -> bool {
    let a = ip[0];
    let b = ip[1];
    a == 0 || a == 10 || a == 127 || (a == 169 && b == 254) || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) || (a == 100 && (64..=127).contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_known_vector() {
        // RFC 1071-стиль:сумма 0x0001+0x0002 = 0x0003, инверсия = 0xFFFC.
        assert_eq!(checksum(&[0x00, 0x01, 0x00, 0x02]), 0xFFFC);
    }

    fn sample_tcp() -> Vec<u8> {
        // 20-byte IPv4 + 20-byte TCP, src 192.168.1.5:51000 → dst 8.8.8.8:443
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        write_u16be(&mut p[2..4], 40);
        p[8] = 64;
        p[9] = IPPROTO_TCP;
        p[12..16].copy_from_slice(&[192, 168, 1, 5]);
        p[16..20].copy_from_slice(&[8, 8, 8, 8]);
        write_u16be(&mut p[20..22], 51000);
        write_u16be(&mut p[22..24], 443);
        fix_ip_checksum(&mut p, 20);
        let sinfo = parse_ipv4(&p).unwrap();
        fix_transport_checksum(&mut p, sinfo, [192, 168, 1, 5], [8, 8, 8, 8]);
        p
    }

    #[test]
    fn parse_and_rewrite_tcp_dst() {
        let mut p = sample_tcp();
        let info = parse_ipv4(&p).unwrap();
        assert_eq!(info.protocol, IPPROTO_TCP);
        assert_eq!(tcp_ports(&p, info), Some((51000, 443)));
        rewrite_tcp_dst(&mut p, info, [127, 0, 0, 1], 58001).unwrap();
        let info2 = parse_ipv4(&p).unwrap();
        assert_eq!(info2.dst, [127, 0, 0, 1]);
        assert_eq!(tcp_ports(&p, info2), Some((51000, 58001)));
        assert_eq!(checksum(&p[..20]), 0); // валидный IP-checksum summing даёт 0
    }

    #[test]
    fn rewrite_tcp_src_restores_remote() {
        let mut p = sample_tcp();
        let info = parse_ipv4(&p).unwrap();
        rewrite_tcp_dst(&mut p, info, [127, 0, 0, 1], 58001).unwrap();
        // Симулируем пакет от релея: src=127.0.0.1:58001 → app 192.168.1.5:51000
        let mut back = p.clone();
        back[12..16].copy_from_slice(&[127, 0, 0, 1]);
        back[20..22].copy_from_slice(&58001u16.to_be_bytes());
        back[16..20].copy_from_slice(&[192, 168, 1, 5]);
        back[22..24].copy_from_slice(&51000u16.to_be_bytes());
        let info = parse_ipv4(&back).unwrap();
        rewrite_tcp_src(&mut back, info, [8, 8, 8, 8], 443).unwrap();
        assert_eq!(tcp_ports(&back, parse_ipv4(&back).unwrap()), Some((443, 51000)));
        assert_eq!(parse_ipv4(&back).unwrap().src, [8, 8, 8, 8]);
    }

    #[test]
    fn lan_detection() {
        assert!(is_lan_or_special([192, 168, 1, 5]));
        assert!(is_lan_or_special([127, 0, 0, 1]));
        assert!(!is_lan_or_special([8, 8, 8, 8]));
    }
}
