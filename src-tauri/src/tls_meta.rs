//! Пассивный разбор первых байт исходящего TCP-потока: определяет TLS
//! ClientHello, SNI и размер записи без таймаутов, peek и дампов payload.
//!
//! Используется релеем «Программы» (`app_tcp_relay.rs`) для самодостаточного
//! `relay-close`, а также синтетическим TLS-зондом (`voice_probe.rs`).

const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXT_SNI: u16 = 0x0000;
const TLS_EXT_PADDING: u16 = 0x0015;
const TLS_EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const TLS_EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const TLS_EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const TLS_EXT_KEY_SHARE: u16 = 0x0033;

/// Жёсткий потолок накапливаемого ClientHello (PQ-hello ~2 КБ + запас).
pub const CLIENT_HELLO_CAP: usize = 4096;
/// Порог «большого» ClientHello (PQ/ML-KEM padding у Electron/Vesktop).
pub const LARGE_HELLO_MIN: usize = 1200;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsClientHelloMeta {
    pub sni: Option<String>,
    pub record_len: usize,
    pub is_large_hello: bool,
}

/// Ограниченный накопитель первых байт исходящего потока (cap = 4096 B).
/// Освобождает буфер сразу после завершения парсинга или если поток не TLS.
pub struct ClientHelloSniffer {
    buf: Vec<u8>,
    done: bool,
    meta: Option<TlsClientHelloMeta>,
}

impl Default for ClientHelloSniffer {
    fn default() -> Self { Self::new() }
}

impl ClientHelloSniffer {
    pub fn new() -> Self {
        Self { buf: Vec::new(), done: false, meta: None }
    }

    /// Скармливает чанк исходящих байт (local → upstream).
    /// После `done == true` — дешёвый early return, без копирования.
    pub fn observe(&mut self, chunk: &[u8]) {
        if self.done || chunk.is_empty() { return; }
        if self.buf.is_empty() && chunk[0] != TLS_RECORD_HANDSHAKE {
            self.disable();
            return;
        }
        if self.buf.len() + chunk.len() > CLIENT_HELLO_CAP {
            // Даже если валидный ClientHello помещается в первые байты —
            // кап жёсткий: больше не копим и не разбираем поток.
            let room = CLIENT_HELLO_CAP.saturating_sub(self.buf.len());
            self.buf.extend_from_slice(&chunk[..room]);
            match self.try_finish() {
                SniffStep::NeedMore => self.disable(),
                SniffStep::Finished(meta) => {
                    self.meta = meta;
                    self.done = true;
                    self.buf = Vec::new();
                    self.buf.shrink_to_fit();
                }
            }
            return;
        }
        self.buf.extend_from_slice(chunk);
        match self.try_finish() {
            SniffStep::NeedMore => {}
            SniffStep::Finished(meta) => {
                self.meta = meta;
                self.done = true;
                self.buf = Vec::new();
                self.buf.shrink_to_fit();
            }
        }
    }

    pub fn take_meta(&self) -> Option<&TlsClientHelloMeta> { self.meta.as_ref() }

    fn disable(&mut self) {
        self.done = true;
        self.buf = Vec::new();
        self.buf.shrink_to_fit();
    }

    fn try_finish(&mut self) -> SniffStep {
        if self.buf.len() < 5 {
            return SniffStep::NeedMore;
        }
        if self.buf[0] != TLS_RECORD_HANDSHAKE || self.buf[1] != 0x03 {
            return SniffStep::Finished(None);
        }
        let record_len = u16::from_be_bytes([self.buf[3], self.buf[4]]) as usize;
        if record_len == 0 || 5 + record_len > CLIENT_HELLO_CAP {
            return SniffStep::Finished(None);
        }
        if self.buf.len() < 5 + record_len {
            return SniffStep::NeedMore;
        }
        let meta = parse_client_hello_sni(&self.buf[..5 + record_len]);
        SniffStep::Finished(meta)
    }
}

enum SniffStep {
    NeedMore,
    Finished(Option<TlsClientHelloMeta>),
}

/// Чистая функция: парсит один TLS ClientHello из record (0x16 0x03 ..).
/// Возвращает None, если это не TLS, запись неполная или битая.
pub fn parse_client_hello_sni(data: &[u8]) -> Option<TlsClientHelloMeta> {
    if data.len() < 5 || data[0] != TLS_RECORD_HANDSHAKE || data[1] != 0x03 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if record_len == 0 || data.len() < 5 + record_len {
        return None;
    }
    let record = &data[5..5 + record_len];
    if record.len() < 4 || record[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let hs_len = ((record[1] as usize) << 16) | ((record[2] as usize) << 8) | record[3] as usize;
    if hs_len == 0 || 4 + hs_len > record.len() {
        return None;
    }
    let body = &record[4..4 + hs_len];
    let mut cur = Cursor::new(body);
    cur.skip(2)?; // legacy_version
    cur.skip(32)?; // random
    let sid_len = cur.u8()? as usize;
    cur.skip(sid_len)?;
    let cs_len = cur.u16()? as usize;
    if cs_len == 0 || cs_len % 2 != 0 { return None; }
    cur.skip(cs_len)?;
    let comp_len = cur.u8()? as usize;
    cur.skip(comp_len)?;
    let ext_len = cur.u16()? as usize;
    if cur.remaining() < ext_len { return None; }
    let mut exts = Cursor::new(&cur.rest()[..ext_len]);
    let mut sni: Option<String> = None;
    while exts.remaining() >= 4 {
        let ext_type = exts.u16()?;
        let len = exts.u16()? as usize;
        if exts.remaining() < len { return None; }
        let ext_data = exts.take(len)?;
        if ext_type == TLS_EXT_SNI && sni.is_none() {
            sni = parse_sni_extension(ext_data);
        }
    }
    Some(TlsClientHelloMeta {
        sni,
        record_len,
        is_large_hello: record_len >= LARGE_HELLO_MIN,
    })
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 2 { return None; }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if 2 + list_len > data.len() { return None; }
    let mut cur = Cursor::new(&data[2..2 + list_len]);
    while cur.remaining() >= 3 {
        let name_type = cur.u8()?;
        let name_len = cur.u16()? as usize;
        if cur.remaining() < name_len { return None; }
        let name = cur.take(name_len)?;
        if name_type == 0 {
            return sanitize_sni(name);
        }
    }
    None
}

fn sanitize_sni(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || bytes.len() > 253 { return None; }
    if !bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'-') {
        return None;
    }
    std::str::from_utf8(bytes).ok().map(|s| s.to_string())
}

struct Cursor<'a> { data: &'a [u8], pos: usize }

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self { Self { data, pos: 0 } }
    fn remaining(&self) -> usize { self.data.len().saturating_sub(self.pos) }
    fn u8(&mut self) -> Option<u8> {
        if self.remaining() < 1 { return None; }
        let v = self.data[self.pos];
        self.pos += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        if self.remaining() < 2 { return None; }
        let v = u16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
        self.pos += 2;
        Some(v)
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        if self.remaining() < n { return None; }
        self.pos += n;
        Some(())
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.remaining() < n { return None; }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Some(s)
    }
    fn rest(&self) -> &'a [u8] { &self.data[self.pos..] }
}

/// Строит валидный TLS 1.3 ClientHello (legacy_version=0x0303, supported_versions=TLS1.3,
/// SNI=host, key_share=x25519 stub, padding до target_len байт).
pub fn build_large_tls13_client_hello(host: &str, target_len: usize) -> Result<Vec<u8>, String> {
    if host.is_empty() || host.len() > 253
        || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(format!("некорректный SNI host: {:?}", host));
    }
    if target_len < 128 {
        return Err(format!("target_len {} слишком мал для TLS ClientHello", target_len));
    }
    // Расширения без padding.
    let mut exts: Vec<u8> = Vec::new();
    let mut sn_list = Vec::with_capacity(3 + host.len());
    sn_list.push(0u8); // host_name
    sn_list.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sn_list.extend_from_slice(host.as_bytes());
    push_extension(&mut exts, TLS_EXT_SNI, &{
        let mut d = Vec::with_capacity(2 + sn_list.len());
        d.extend_from_slice(&(sn_list.len() as u16).to_be_bytes());
        d.extend_from_slice(&sn_list);
        d
    });
    // supported_versions: [list_len=2][0x0304 TLS 1.3]
    push_extension(&mut exts, TLS_EXT_SUPPORTED_VERSIONS, &[0x02, 0x03, 0x04]);
    // supported_groups: x25519
    push_extension(&mut exts, TLS_EXT_SUPPORTED_GROUPS, &[0x00, 0x02, 0x00, 0x1d]);
    // signature_algorithms: ecdsa_secp256r1_sha256 (0x0403), rsa_pss_rsae_sha256 (0x0804)
    push_extension(
        &mut exts,
        TLS_EXT_SIGNATURE_ALGORITHMS,
        &[0x00, 0x04, 0x04, 0x03, 0x08, 0x04],
    );
    // key_share: x25519 stub 32 bytes
    let mut key_share = Vec::with_capacity(38);
    key_share.extend_from_slice(&36u16.to_be_bytes());
    key_share.extend_from_slice(&0x001du16.to_be_bytes());
    key_share.extend_from_slice(&32u16.to_be_bytes());
    key_share.extend_from_slice(&[0x42u8; 32]);
    push_extension(&mut exts, TLS_EXT_KEY_SHARE, &key_share);

    let session_len = 32usize;
    let cipher_len = 4usize; // 2 suites × 2 байта
    let comp_len = 1usize;
    // 5 record header + 4 handshake header + 2 legacy + 32 random + 1 sid_len
    // + session_len + 2 cs_len + cipher_len + 1 comp_len + comp_len + 2 ext_len
    let fixed = 5 + 4 + 2 + 32 + 1 + session_len + 2 + cipher_len + 1 + comp_len + 2;
    if target_len < fixed + exts.len() + 4 {
        return Err(format!(
            "target_len {} меньше минимального ClientHello ({})",
            target_len, fixed + exts.len() + 4
        ));
    }
    let pad_data_len = target_len - fixed - exts.len() - 4;
    let pad_data = vec![0u8; pad_data_len];
    push_extension(&mut exts, TLS_EXT_PADDING, &pad_data);

    let body_len = fixed - 5 - 4 + exts.len(); // всё тело ClientHello
    let hs_len = body_len;
    let record_len = 4 + body_len;
    if record_len > u16::MAX as usize {
        return Err(format!("target_len {} превышает лимит TLS record", target_len));
    }
    let mut out = Vec::with_capacity(5 + record_len);
    out.extend_from_slice(&[TLS_RECORD_HANDSHAKE, 0x03, 0x01]);
    out.extend_from_slice(&(record_len as u16).to_be_bytes());
    out.push(TLS_HANDSHAKE_CLIENT_HELLO);
    out.push(((hs_len >> 16) & 0xff) as u8);
    out.push(((hs_len >> 8) & 0xff) as u8);
    out.push((hs_len & 0xff) as u8);
    out.extend_from_slice(&[0x03, 0x03]); // legacy_version
    for i in 0..32u8 { out.push(i.wrapping_mul(7).wrapping_add(0x11)); }
    out.push(session_len as u8);
    for i in 0..session_len { out.push((i as u8).wrapping_mul(13).wrapping_add(3)); }
    out.extend_from_slice(&(cipher_len as u16).to_be_bytes());
    out.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
    out.push(comp_len as u8);
    out.push(0x00);
    out.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    out.extend_from_slice(&exts);
    debug_assert_eq!(out.len(), target_len);
    Ok(out)
}

fn push_extension(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_client_hello_sni() {
        let hello = build_large_tls13_client_hello("gateway.discord.gg", 300).unwrap();
        assert!(hello.len() <= 300);
        let meta = parse_client_hello_sni(&hello).expect("valid hello");
        assert_eq!(meta.sni.as_deref(), Some("gateway.discord.gg"));
        assert_eq!(meta.record_len, hello.len() - 5);
        assert!(!meta.is_large_hello);
    }

    #[test]
    fn parses_large_pq_fragmented_client_hello_across_two_chunks() {
        let hello = build_large_tls13_client_hello("c-rot01-1234.discord.media", 1992).unwrap();
        assert_eq!(hello.len(), 1992);
        let mut sniffer = ClientHelloSniffer::new();
        sniffer.observe(&hello[..1460]);
        assert!(sniffer.take_meta().is_none());
        sniffer.observe(&hello[1460..]);
        let meta = sniffer.take_meta().expect("meta after second chunk");
        assert_eq!(meta.sni.as_deref(), Some("c-rot01-1234.discord.media"));
        assert_eq!(meta.record_len, 1992 - 5);
        assert!(meta.is_large_hello);
    }

    #[test]
    fn non_tls_immediately_disables_and_frees_buffer() {
        let mut sniffer = ClientHelloSniffer::new();
        sniffer.observe(b"GET / HTTP/1.1\r\n");
        assert!(sniffer.take_meta().is_none());
        assert!(sniffer.done);
        assert!(sniffer.buf.is_empty());
        sniffer.observe(b"more bytes");
        assert!(sniffer.take_meta().is_none());
        assert!(sniffer.buf.is_empty());
    }

    #[test]
    fn sanitizes_invalid_sni_and_caps_buffer_at_4096() {
        // Невалидный SNI (пробел/подчёркивание/не-ASCII) не попадает в meta.
        let mut bad_host = build_large_tls13_client_hello("good.example", 300).unwrap();
        // Подменим имя в записи на "bad_host" (8 символов вместо 12? возьмём
        // отдельный хелло с той же длиной и заменим на недопустимые байты).
        let hello = build_large_tls13_client_hello("good.example", 300).unwrap();
        let pos = hello.windows(12).position(|w| w == b"good.example").unwrap();
        bad_host[pos] = b'_';
        let meta = parse_client_hello_sni(&bad_host).expect("record still parsed");
        assert_eq!(meta.sni, None);

        // Запись больше 4096 байт: буфер очищен, разбор прекращён.
        let mut sniffer = ClientHelloSniffer::new();
        let mut hdr = vec![TLS_RECORD_HANDSHAKE, 0x03, 0x01, 0x10, 0x00];
        hdr.extend(std::iter::repeat(0xA5u8).take(4096));
        sniffer.observe(&hdr);
        assert!(sniffer.done);
        assert!(sniffer.take_meta().is_none());
        assert!(sniffer.buf.is_empty());
    }

    #[test]
    fn header_matches_expected_lengths_and_extensions() {
        let hello = build_large_tls13_client_hello("gateway.discord.gg", 1800).unwrap();
        assert_eq!(hello.len(), 1800);
        assert_eq!(&hello[..3], &[0x16, 0x03, 0x01]);
        assert_eq!(u16::from_be_bytes([hello[3], hello[4]]) as usize, 1800 - 5);
        assert_eq!(hello[5], 0x01);
        let meta = parse_client_hello_sni(&hello).unwrap();
        assert_eq!(meta.sni.as_deref(), Some("gateway.discord.gg"));
        assert!(meta.is_large_hello);
        // supported_versions extension 0x002b с TLS 1.3 внутри.
        let ext_marker = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
        assert!(hello.windows(ext_marker.len()).any(|w| w == ext_marker));
    }
}
