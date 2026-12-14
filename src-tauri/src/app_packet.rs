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
    // RFC 768: для UDP вычисленная сумма 0 передаётся как 0xFFFF
    // (0 на проводе означает «checksum не посчитан»).
    let sum = if proto == IPPROTO_UDP && sum == 0 { 0xFFFF } else { sum };
    write_u16be(&mut pkt[checksum_offset..checksum_offset + 2], sum);
}

/// Заменить весь IPv4 TCP/UDP tuple одной операцией. Псевдозаголовок checksum
/// вычисляется уже из НОВЫХ адресов; менять tuple двумя write_src/write_dst нельзя.
pub fn rewrite_tuple_and_checksums(
    pkt: &mut [u8], info: Ipv4Info,
    new_src: [u8; 4], new_src_port: u16,
    new_dst: [u8; 4], new_dst_port: u16,
) -> Option<()> {
    let transport_len = match info.protocol {
        IPPROTO_TCP => 20,
        IPPROTO_UDP => 8,
        _ => return None,
    };
    if pkt.len() < info.total_len || info.total_len < info.ihl + transport_len {
        return None;
    }
    pkt[12..16].copy_from_slice(&new_src);
    pkt[16..20].copy_from_slice(&new_dst);
    write_u16be(&mut pkt[info.ihl..info.ihl + 2], new_src_port);
    write_u16be(&mut pkt[info.ihl + 2..info.ihl + 4], new_dst_port);
    fix_ip_checksum(pkt, info.ihl);
    fix_transport_checksum(pkt, info, new_src, new_dst);
    Some(())
}

/// Приложение C:cport → R:rport отражается к локальному relay как
/// R:cport → C:relay_port. Направление устанавливает WinDivertAddress-владелец.
pub fn redirect_tuple_to_relay(
    pkt: &mut [u8], info: Ipv4Info, remote_ip: [u8; 4], relay_port: u16,
) -> Option<()> {
    let client_ip = info.src;
    let client_port = read_u16be(&pkt[info.ihl..info.ihl + 2]);
    rewrite_tuple_and_checksums(
        pkt, info, remote_ip, client_port, client_ip, relay_port,
    )
}

/// Ответ relay C:relay_port → R:cport возвращается приложению как
/// R:rport → C:cport. Flow lookup выполняется ДО этого преобразования.
pub fn restore_tuple_from_relay(
    pkt: &mut [u8], info: Ipv4Info, remote_port: u16, client_port: u16,
) -> Option<()> {
    rewrite_tuple_and_checksums(
        pkt, info, info.dst, remote_port, info.src, client_port,
    )
}

/// Приватный/loopback/link-local/multicast/broadcast — не трогаем.
/// `a >= 224` (11-ответ §2 п.4): multicast 224.0.0.0/4 + 255.255.255.255 —
/// системный шум svchost (mDNS/SSDP) раньше лез в owner-lookup и в статистику
/// owner_pid_missing, замусоривая диагностику настоящих потоков.
pub fn is_lan_or_special(ip: [u8; 4]) -> bool {
    let a = ip[0];
    let b = ip[1];
    a == 0 || a == 10 || a == 127 || (a == 169 && b == 254) || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) || (a == 100 && (64..=127).contains(&b)) || a >= 224
}

/// Новый TCP SYN без ACK (11-ответ §2 п.4): разрешение создавать intercept-flow
/// только для начала соединения. TCP flags byte = pkt[ihl + 13], ACK=0x10,
/// SYN=0x02. SYN+ACK (0x12) — это ответ сервера, не новое клиентское начало.
pub fn is_tcp_syn(pkt: &[u8], info: Ipv4Info) -> bool {
    pkt.get(info.ihl + 13).is_some_and(|flags| flags & 0x12 == 0x02)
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
    fn streamdump_redirect_and_full_reverse_restore_preserve_checksums() {
        let mut first = sample_tcp();
        let info = parse_ipv4(&first).unwrap();
        redirect_tuple_to_relay(&mut first, info, [8, 8, 8, 8], 58001).unwrap();
        let reflected = parse_ipv4(&first).unwrap();
        assert_eq!((reflected.src, reflected.dst), ([8, 8, 8, 8], [192, 168, 1, 5]));
        assert_eq!(tcp_ports(&first, reflected), Some((51000, 58001)));
        assert_eq!(checksum(&first[..20]), 0);

        // Каждый следующий кадр идёт тем же путём, включая повтор SYN/ACK/TLS.
        let mut second = sample_tcp();
        second[32] = 0x10;
        let second_info = parse_ipv4(&second).unwrap();
        redirect_tuple_to_relay(&mut second, second_info, [8, 8, 8, 8], 58001).unwrap();
        assert_eq!(parse_ipv4(&second).unwrap().dst, [192, 168, 1, 5]);
        assert_eq!(tcp_ports(&second, parse_ipv4(&second).unwrap()), Some((51000, 58001)));
        assert_eq!(checksum(&second[..20]), 0);

        let mut back = first;
        rewrite_tuple_and_checksums(
            &mut back, reflected, [192, 168, 1, 5], 58001, [8, 8, 8, 8], 51000,
        ).unwrap();
        let back_info = parse_ipv4(&back).unwrap();
        restore_tuple_from_relay(&mut back, back_info, 443, 51000).unwrap();
        assert_eq!((back[12..16].to_vec(), back[16..20].to_vec()),
            (vec![8, 8, 8, 8], vec![192, 168, 1, 5]));
        assert_eq!(tcp_ports(&back, parse_ipv4(&back).unwrap()), Some((443, 51000)));
        assert_eq!(checksum(&back[..20]), 0);
        assert_eq!((back[20..22].to_vec(), back[22..24].to_vec()),
            ((443u16.to_be_bytes().to_vec()), (51000u16.to_be_bytes().to_vec())));
    }

    #[test]
    fn streamdump_udp_uses_remote_identity_not_temporary_local_port() {
        let mut p = sample_tcp();
        p[9] = IPPROTO_UDP;
        p.truncate(28);
        write_u16be(&mut p[2..4], 28);
        write_u16be(&mut p[26..28], 8);
        write_u16be(&mut p[20..22], 51000);
        write_u16be(&mut p[22..24], 3478);
        let info = parse_ipv4(&p).unwrap();
        fix_ip_checksum(&mut p, info.ihl);
        fix_transport_checksum(&mut p, info, info.src, info.dst);
        let original = p.clone();
        redirect_tuple_to_relay(&mut p, info, [8, 8, 8, 8], 58001).unwrap();
        assert_eq!(udp_ports(&p, parse_ipv4(&p).unwrap()), Some((51000, 58001)));
        assert_eq!(parse_ipv4(&p).unwrap().src, [8, 8, 8, 8]);
        let info = parse_ipv4(&p).unwrap();
        rewrite_tuple_and_checksums(&mut p, info, info.dst, 58001, info.src, 51000).unwrap();
        let restored_info = parse_ipv4(&p).unwrap();
        restore_tuple_from_relay(&mut p, restored_info, 3478, 51000).unwrap();
        let restored = parse_ipv4(&p).unwrap();
        assert_eq!(udp_ports(&p, restored), Some((3478, 51000)), "UDP reply tuple восстановлен");
        assert_eq!((restored.src, restored.dst), ([8, 8, 8, 8], [192, 168, 1, 5]));
        assert_eq!(checksum(&p[..20]), 0);
        let _ = original;
    }

    #[test]
    fn lan_detection() {
        assert!(is_lan_or_special([192, 168, 1, 5]));
        assert!(is_lan_or_special([127, 0, 0, 1]));
        assert!(!is_lan_or_special([8, 8, 8, 8]));
        // 11-ответ §2 п.4: multicast/broadcast — сразу passthrough.
        assert!(is_lan_or_special([224, 0, 0, 251]));   // mDNS
        assert!(is_lan_or_special([239, 255, 255, 250])); // SSDP
        assert!(is_lan_or_special([255, 255, 255, 255])); // broadcast
    }

    #[test]
    fn tcp_syn_detection_distinguishes_start_from_midstream_and_syn_ack() {
        let mut p = sample_tcp();
        let info = parse_ipv4(&p).expect("референсный пакет читается");
        // Явный ACK (TCP flags = IP header 20 + offset 13) — mid-stream.
        p[33] = 0x10;
        assert_eq!(p[33], 0x10);
        assert!(!is_tcp_syn(&p, info));
        p[33] = 0x02;
        assert!(is_tcp_syn(&p, info), "SYN без ACK — начало нового потока");
        p[33] = 0x12;
        assert!(!is_tcp_syn(&p, info), "SYN+ACK — ответ сервера, не новый клиентский flow");
        // Короткий пакет (обрезанный TCP-заголовок) не паникует.
        let mut truncated = p.clone();
        truncated.truncate(30);
        let truncated_info = parse_ipv4(&p).expect("info от полного для bounds-теста");
        assert!(!is_tcp_syn(&truncated, truncated_info));
    }
}
