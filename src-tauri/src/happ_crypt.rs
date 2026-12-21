//! HAPP-подписки по ссылке (21.12.26): разворачивание диплинков `happ://`
//! и расшифровка «зашифрованных» подписок Happ.
//!
//! Провайдеры отдают ссылку подписки не только как `https://…`, но и как
//! диплинк:
//! - `happ://add/<url>` — обычная ссылка в обёртке (percent-encoding допустим);
//! - `happ://crypt/…` … `happ://crypt5/…` — зашифрованная ссылка: клиент Happ
//!   сам расшифровывает её RSA-ключом из своего бинарника и только потом идёт
//!   в сеть. Без этого импорт в сторонний клиент падает на «получено happ»
//!   (живой кейс юзера 21.12.26: лог `добавление подписки не удалось:
//!   поддерживаются только http/https-ссылки, получено «happ»`).
//! - Тело ответа подписки тоже может быть зашифровано AES-128-GCM
//!   (`Encrypt-Tag` + `?key=keyNN`) — см. `decrypt_body`.
//!
//! Формат и ключи — публичное реверс-исследование:
//! `github.com/loss-and-quick/happ-sub` (MIT/Apache): `src/url_crypt.rs`,
//! `src/keys/url-keys.json` (SHA-256 `dd8639af…5282`), `src/keys/gen1.rs`.
//! Реализация здесь самодостаточна (без крейта happ-sub).
//!
//! Приватность: сюда и обратно ходят только строки; в логи/ошибки полный URL
//! не пишем (маскирование делает `proxy_core::mask_subscription_url`).

use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Encrypt, RsaPrivateKey};
use std::collections::HashMap;
use std::sync::OnceLock;

#[path = "happ_body_keys.rs"]
mod body_keys;

/// Встроенные RSA-ключи Happ (`url-keys.json` из happ-sub): `pkcs1_0..3` +
/// 36 восьмисимвольных маркеров crypt5.
const URL_KEYS_JSON: &str = include_str!("keys/url-keys.json");

/// Толерантный Base64 (standard/url-safe, с/без padding, игнор пробелов) —
/// провайдеры Happ отдают все варианты, как и Android-декодер клиента.
fn b64_lenient(s: &str) -> Option<Vec<u8>> {
    const LENIENT: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let normalized: String = s
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    LENIENT.decode(normalized).ok()
}

fn keyring() -> &'static HashMap<String, RsaPrivateKey> {
    static KEYRING: OnceLock<HashMap<String, RsaPrivateKey>> = OnceLock::new();
    KEYRING.get_or_init(|| {
        let map: HashMap<String, String> = serde_json::from_str(URL_KEYS_JSON)
            .expect("встроенный url-keys.json валиден (проверяется тестом)");
        let mut out = HashMap::with_capacity(map.len());
        for (name, b64) in map {
            let der = b64_lenient(&b64).unwrap_or_else(|| panic!("ключ {} не Base64", name));
            let key = RsaPrivateKey::from_pkcs1_der(&der)
                .or_else(|_| RsaPrivateKey::from_pkcs8_der(&der))
                .unwrap_or_else(|e| panic!("ключ {} не RSA DER: {}", name, e));
            out.insert(name, key);
        }
        out
    })
}

/// `ABCD` → `BADC` (инволюция; нечётный хвост не трогается).
fn swap_adjacent(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    let limit = out.len() - (out.len() % 2);
    for i in (0..limit).step_by(2) {
        out.swap(i, i + 1);
    }
    out
}

/// `ABCD` → `CDAB` в каждом полном 4-байтном блоке (инволюция).
fn swap_block_halves(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    let limit = out.len() - (out.len() % 4);
    for i in (0..limit).step_by(4) {
        out[i..i + 4].rotate_left(2);
    }
    out
}

/// Расшифровать `happ://crypt…`-ссылку в исходный URL подписки.
pub fn decrypt_happ_url(link: &str) -> Result<String, String> {
    let link = link.trim();
    let lower = link.to_ascii_lowercase();
    if lower.starts_with("happ://crypt5/") {
        let payload = &link["happ://crypt5/".len()..];
        return decrypt_crypt5(payload).map_err(|e| format!("не расшифровать ссылку Happ (crypt5): {}", e));
    }
    for (prefix, ordinal) in [
        ("happ://crypt4/", 3u8),
        ("happ://crypt3/", 2u8),
        ("happ://crypt2/", 1u8),
        ("happ://crypt/", 0u8),
    ] {
        if lower.starts_with(prefix) {
            let payload = &link[prefix.len()..];
            return decrypt_crypt1to4(ordinal, payload)
                .map_err(|e| format!("не расшифровать ссылку Happ (crypt{}): {}", ordinal, e));
        }
    }
    // Голый payload crypt5 без префикса (юзер скопировал только тело ссылки) —
    // форма `happ://crypt5/<base64>`: пробуем как crypt5 честно по формату тела.
    Err(String::from(
        "неизвестный формат ссылки Happ (ожидается happ://crypt…/… или https://…)",
    ))
}

fn decrypt_crypt1to4(ordinal: u8, payload_b64: &str) -> Result<String, String> {
    let key_name = format!("pkcs1_{}", ordinal);
    let priv_key = keyring()
        .get(&key_name)
        .ok_or_else(|| format!("нет ключа {}", key_name))?;
    let cipher = b64_lenient(payload_b64).ok_or("payload не Base64")?;
    let key_size = priv_key.size();
    if cipher.is_empty() || cipher.len() % key_size != 0 {
        return Err(format!(
            "длина payload {} не кратна модулю RSA {}",
            cipher.len(),
            key_size
        ));
    }
    let mut plain = Vec::with_capacity(cipher.len());
    for chunk in cipher.chunks(key_size) {
        let dec = priv_key
            .decrypt(Pkcs1v15Encrypt, chunk)
            .map_err(|e| format!("RSA: {}", e))?;
        plain.extend(dec);
    }
    String::from_utf8(plain).map_err(|_| String::from("расшифровка не UTF-8"))
}

fn decrypt_crypt5(payload: &str) -> Result<String, String> {
    let payload = payload.trim();
    if payload.is_empty() {
        return Err(String::from("пустой payload"));
    }
    let swapped = swap_block_halves(payload.as_bytes());
    if swapped.len() < 8 {
        return Err(String::from("payload слишком короткий"));
    }
    let mut marker_buf = [0u8; 8];
    marker_buf[..4].copy_from_slice(&swapped[..4]);
    marker_buf[4..].copy_from_slice(&swapped[swapped.len() - 4..]);
    let marker = std::str::from_utf8(&marker_buf)
        .map_err(|_| String::from("маркер не ASCII"))?
        .to_string();
    let priv_key = keyring()
        .get(&marker)
        .ok_or("неизвестный ключ (маркер не из набора Happ)")?;
    let body = &swapped[4..swapped.len() - 4];
    if body.len() < 13 {
        return Err(String::from("тело crypt5 слишком короткое"));
    }
    // Salted-раскладка: body[12] — не цифра (там filler), seg_len начинается с 22.
    let prefer_salted = body.len() > 22 && !body[12].is_ascii_digit();
    decrypt_crypt5_body(body, priv_key, prefer_salted)
        .or_else(|e| decrypt_crypt5_body(body, priv_key, !prefer_salted).map_err(|_| e))
}

fn decrypt_crypt5_body(body: &[u8], priv_key: &RsaPrivateKey, salted: bool) -> Result<String, String> {
    let nonce = &body[0..12];
    let (salt, pos): (&[u8], usize) = if salted {
        if body.len() < 22 {
            return Err(String::from("тело коротко для salted-раскладки"));
        }
        (&body[14..22], 22)
    } else {
        (&[], 12)
    };
    let mut p = pos;
    while p < body.len() && body[p].is_ascii_digit() {
        p += 1;
    }
    if p == pos {
        return Err(String::from("нет seg_len"));
    }
    let seg_len: usize = std::str::from_utf8(&body[pos..p])
        .map_err(|_| String::from("seg_len не UTF-8"))?
        .parse()
        .map_err(|_| String::from("seg_len не число"))?;
    let packed = &body[p..];
    if seg_len >= packed.len() {
        return Err(String::from("сегмент обрезан"));
    }
    let enc_url = std::str::from_utf8(&packed[1..1 + seg_len])
        .map_err(|_| String::from("enc_url не ASCII"))?;
    let enc_skey = std::str::from_utf8(&packed[1 + seg_len..])
        .map_err(|_| String::from("enc_skey не ASCII"))?;

    let raw_skey_ct = b64_lenient(enc_skey).ok_or("enc_skey не Base64")?;
    let raw_skey_pt = priv_key
        .decrypt(Pkcs1v15Encrypt, &raw_skey_ct)
        .map_err(|e| format!("RSA сессионного ключа: {}", e))?;
    let swapped_skey = swap_adjacent(&raw_skey_pt);
    let skey_b64 =
        std::str::from_utf8(&swapped_skey).map_err(|_| String::from("RSA-plain не ASCII"))?;
    let session_key = b64_lenient(skey_b64).ok_or("сессионный ключ не Base64")?;
    if session_key.len() != 32 {
        return Err(format!("сессионный ключ {} байт вместо 32", session_key.len()));
    }

    let mut chacha_key = session_key;
    if !salt.is_empty() {
        for i in 0..32 {
            chacha_key[i] ^= salt[i % salt.len()];
        }
    }
    let cipher = ChaCha20Poly1305::new_from_slice(&chacha_key)
        .map_err(|_| String::from("ChaCha-ключ отклонён"))?;
    let ct = b64_lenient(enc_url).ok_or("enc_url не Base64")?;
    let intermediate = cipher
        .decrypt(Nonce::from_slice(nonce), ct.as_ref())
        .map_err(|_| String::from("ChaCha20-Poly1305: тег не сошёлся"))?;
    let swapped_inner = swap_adjacent(&intermediate);
    let inner_b64 =
        std::str::from_utf8(&swapped_inner).map_err(|_| String::from("внутренний payload не ASCII"))?;
    let url_bytes = b64_lenient(inner_b64).ok_or("внутренний payload не Base64")?;
    String::from_utf8(url_bytes).map_err(|_| String::from("URL не UTF-8"))
}

/// Расшифровать тело подписки Happ (`Encrypt-Tag` + `?key=keyNN`).
/// `body` — base64-шифротекста, `tag_b64` — base64 16-байтного GCM-тега.
pub fn decrypt_body(key_id: &str, tag_b64: &str, body: &str) -> Result<String, String> {
    use aes_gcm::aead::{Aead as _, KeyInit as _};
    use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
    let (_, key) = body_keys::KEYS_GEN1
        .iter()
        .find(|(id, _)| *id == key_id)
        .ok_or_else(|| format!("неизвестный key=«{}» (нет в таблице Happ)", key_id))?;
    let mut ct = b64_lenient(body).ok_or("зашифрованное тело не Base64")?;
    let tag = b64_lenient(tag_b64).ok_or("Encrypt-Tag не Base64")?;
    if tag.len() != 16 {
        return Err(format!("Encrypt-Tag {} байт вместо 16", tag.len()));
    }
    ct.extend_from_slice(&tag);
    let cipher = Aes128Gcm::new_from_slice(*key).map_err(|_| String::from("AES-ключ отклонён"))?;
    // IV фиксированный: ASCII "kkkkkkkkkkkk" (12 байт).
    let plain = cipher
        .decrypt(AesNonce::from_slice(b"kkkkkkkkkkkk"), ct.as_ref())
        .map_err(|_| String::from("AES-128-GCM: тег не сошёлся"))?;
    String::from_utf8(plain).map_err(|_| String::from("тело подписки не UTF-8"))
}

/// Привести вставленную юзером ссылку к обычному http(s)-URL подписки:
/// `https://…` как есть, `happ://add/<url>` — развернуть (percent-decode),
/// `happ://crypt…` — расшифровать, ссылка без схемы (`domain.tld/…`) — `https://`.
/// Прочие `happ://`-диплинки (routing/toggle/…) — честная ошибка.
pub fn normalize_subscription_input(raw: &str) -> Result<String, String> {
    let t = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    let lower = t.to_ascii_lowercase();
    if lower.starts_with("happ://crypt") {
        let url = decrypt_happ_url(t)?;
        return Ok(url.trim().to_string());
    }
    if lower.starts_with("happ://add/") {
        let rest = percent_decode_str(&t["happ://add/".len()..]);
        let rest_trim = rest.trim();
        let rest_lower = rest_trim.to_ascii_lowercase();
        if rest_lower.starts_with("happ://crypt") {
            return Ok(decrypt_happ_url(rest_trim)?.trim().to_string());
        }
        if rest_lower.starts_with("http://") || rest_lower.starts_with("https://") {
            return Ok(rest_trim.to_string());
        }
        // В некоторых рассылках после add/ кладут base64(URL).
        if let Some(bytes) = b64_lenient(rest_trim) {
            if let Ok(decoded) = String::from_utf8(bytes) {
                let d = decoded.trim();
                let dl = d.to_ascii_lowercase();
                if dl.starts_with("http://") || dl.starts_with("https://") || dl.starts_with("happ://crypt") {
                    return normalize_subscription_input(d);
                }
            }
        }
        return Ok(rest_trim.to_string());
    }
    if lower.starts_with("happ://") {
        return Err(String::from(
            "этот happ://-диплинк не является подпиской (нужна ссылка https://… или зашифрованная happ://crypt…)",
        ));
    }
    if t.contains("://") {
        return Ok(t.to_string());
    }
    // Ссылка без схемы (копипаст «host.tld/path?token=…», как в логе юзера
    // 21.12.26: «relative URL without a base»): дополняем https://, если
    // похоже на URL; иначе отдаём как есть — validate отвалится честно.
    if !t.is_empty() && !t.chars().any(|c| c.is_whitespace()) && t.contains('.') {
        return Ok(format!("https://{}", t));
    }
    Ok(t.to_string())
}

/// Процентное декодирование (для `happ://add/https%3A%2F%2F…`).
fn percent_decode_str(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use rand::Rng;

    /// Вендорские ссылки из публичных фикстур happ-sub
    /// (`tests/fixtures/crypt5-samples.json`, цель — example.com; секретов нет).
    const VENDOR_CRYPT5_SAMPLES: &[(&str, &str)] = &[
        (
            "happ://crypt5/fzvd3yxN4D1czBH9VMsYU9US92O71xw1QspMpXf3a9PkZfJ9aJynfWtHwlg94qZEycNqqYapciRebqs0hZyxJTJF3fezsc8jMtCB7E0e6OH/FQRnMcxgkcEP/d=nek5FSQ384dOxZuK+f23OxuD1q8ettHs5hAIyw1aIbQHyOu6Zf7sddh50d6aB2srjAQWWtCgDKJWKLjz4/J3DHKl2a//HqJ3884iVkBbxavt2fZgqIE9BoqVJmTyS+7GS2HYtbQBSjGruRg85goGNT0Xx/JpdrvfmWVhlcY3DpUvFoHnz6IbC+SNkQkvMKndONUSi21+ppUI9KaOVCHpBUfsTv/rckKnU8UonDZEfDMLqzjLQtfgVYjHH17/8E/lwrcnjAyB3D03Zw4Qs+Fz/tm6UBdnHRKbwxyPJwM+TJUJuckfEhJxqlnwhAyx3h9Xe7k+Lh4ZqrhppAk/DApBQ5uF7tounxFJO1tYxXc5kDHiBVdr9nqE56I/JesxyaoouAXVVbvmhBYIqdJ1agkXDSrUX5FP8fDbOX/hHMYPBrc0/XGEJlRbz8oExoyEhrXXYMI++gHM772cyo233ZGhClSyu2Qek4XHWCvu6WODEI8X7vK/Xg3twibq29zy5aT5628L9vPGzfvrQKOYQDEi0PCvGtLDZbAEcj2Q1vgCdGvkE02DNZMpjDW5i9sky6orUAsTOvWm52IvJJAGGAyJd6TNM7YKMRqBmMFQFbuxcW/XZimFyMVoxMP1BcCTXu6ZRsvHcEx0uu/o8wobm/GKQrm8kQDlcvaVq6QeDtYFMof=ff",
            "https://example.com/happ-crypt5-probe-2",
        ),
        (
            "happ://crypt5/fzvd1f8We9bufSPXOAdM2UGg125yDY0hCKVhjmSxli9oLoL9wzQdNKpsy/zCkTqVuLh8evuAoiFKVO+o2J4y4sW8J47HFGYmt+fnhYhiGuEhfqHekASvx+nq1nP/zQXoo/hcx1QTlGNWilw2kQ7LrH==WZTq5ijGPC3eKIz/zGo0Lc3sA9XRfZ4BRb9VGwGZ8ILmh5j3bhTMr/WK87ymHzxF7EDR7ABLtnI4T9IB9jrmXebhhuC+0bKSnpFerv9h6rKSC17tPQr7jeMACG+UToPL5uQRGJCFXtLaV1TWDmnA8kAi3sk+pvKcMa+e49fpmvqABr/jYahWa5hWOXgo8DS6C4G9UfCSB/TEkoOxVgJnGSbycmnN77JcOMAkwqRKozZxGi8kRz3YHBFXzJfLe0IMbhcNja9HrfformslrPt2y9Ng18SDIJKAAsTBSXWNKDAFryMDhu6n6mTnf3rcvtxyiycLzX1RKuHruilbJjTS27SPyXy2gRjEHzFmtbufMtEvP4HvePLrjYkt4q1hSMu/ur50fibfc94kBNIcvjUw/EBJqW0NJApOzwrnUvTPBgr3B224SQokdGgj9smgWKxcnbprmtm1izcWSh0Gpq56SozYdBF14GiuQUlH4eVlitP8otgXwgQ/OHBOi3tPelGVaBdC8ZpFvOVOYV7aSNLeNBRIqcpoibo4FhykwaZTfBaBMPTpL9k9vONc8eNgErRR8Dc95x5X/67tHiukGBmO+oXAJV9QY37R+nzF6pp9mEziUY8ipXg9wt9WA3HyfQHXt+e2p/en5TeGRBd6vpuY6vYWjiUF8x9lTuCRqaWJfog=ff",
            "https://example.com/probe-3?pad=xxxxxxxxxxxxxxxxxxxxx",
        ),
        (
            "happ://crypt5/fzvdhAH10QsG3Z7usJrbZAQt12miWy8z9wuNGjbEjGCUMrEXRYEgekAefYaACY3f4BEMPf58ff26eGz9nA/gPAAwxzVHLtLqFmdTtN/0857FaszU+OOMTs/5D0Ovbzzb4MrR3bxjAx943tULKYuNnlWur2v90PyWNxjDp9s7MeelczrcQYbtGS5xqqHl9RwLQEehxmmi+N4IHoLSFRk4ZAvWYFLD6/hGHxT89eFlz63XivEe/B028G1hzhMVW5RVS9S/YEUg1fl+4etJNTPmWJPe/IOM1sCKNBAhxK9SXZ3vkrnriEKOlGh7ScSPeu6q1p4LaX5wTrFvIyjDzi4trzZtdBVsxzF/m0F0CjCT34rdZOrb0DnxKd2yuB05EecilOqjjNip/gqrxn233bIh67pfOzN2XNiCUGxjo/SYHrAmVKoEwn524AT+Di9/ZLd8UlR1GJXwOh3Dp+9LST3KSQQFNHQSX4sSXaE9SmplJZUThjzTRVjv/RY2wnkQ7WZYH8c5mpmihKn8YGup9cZ4zvjp0wyjE28QgpMIEFvekkJ3rWCo3C4/JddSR2lIGJtRJcVPUg6IhkXbp+xyE3DHHZZCscL9PZ+Y7v4wHxlvcsIgAuaFOFJ+DleW/1GEJ4xpSrJ06tDwGW6wDCoZNI4lrgZZMs/cGcjOHaP3E8tzr1V6/UNiRKE8SKC6QY3JGAUO983jGNrrXJOi9IXxL8zI57RWma3qu2tPUY7ZUhmkYRN/tusCZ2h3eayt90rAXgqRPJ8i2hP2Wx04MG0In5BBjDhHQtowR2NZuhDsb8bu8YhiPvpXbqMgHtaavc1hYfmR2kfvTZFEfoU=ff",
            "https://example.com/probe-4?pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        ),
        (
            "happ://crypt5/fzvdiWgjBGFv79mMXuDkN73F14TcFT4OZNtskbi8qnh+9Op+HggWdiUToAGr53Lb1Zm+RIexaruW3aLGEl5QZYFXGWt6iComAoZ/k3gy3/1o1kIQS22NBGxg2A2LVU9g4GlslN9d9Rn/zXBjxIDuntSSwg3PdLsfYB/pn2mtn7+GBlzkYriGaLnze/WdoG7pqYvHWc8Qz+swqot3aOcj1rDZiNNpt6mcpfh8FQZVkaWgkgfjjM/6TgCTtgnKmsSZ080FlFygH2cGxl9UKC/46ypYRYpIOFNre3mv1BV6NQtimBUOpd0uOzNQrzkukHkYb+tpu97H22UaeKvDqISRKpaDhLiDuAaCXiJ5C3hbKaiyt9U6msI4U2akquX8XUCj6j593lG7yvGg7+Sp0YgU6BgxQ57PLoNVEt14vryc6nUsvhuErbSL3G1J4LgjqYTejScCezKRu/QfVJrRcifg51lD0jHkrHdjBsVDwyXZyAosufwl6yK3iM2uAwUwft17JneLqgcsWxa/O6ij/xpeTbnq/F/bMdnDV07pxlyW+kXGRnqA+4XR47BctfJvSZBkd472H3hYLMxiJgCrfi5+8WCncRPQdObGMHbdCp6fKyRjY2A9di12J2KkhhJtjDOwUbd4uhrfgY1733AhhYmBCGWqWCMQtyB7fUcZWr1E0NA3OvUVw4X6SveojOFzu2HC/sgd+3a3uBzkcxQg7c5XKUk6bDoOAFSAMgXayb2t2wrI6DEpa43b6FrePabK9d/1vlHdXZz7e3Ens6AhkXfKELTJ6stiGQCzHyKm+VHw5KmtAhQ1vX4pa/601TFl+inx9Er+H+3AjECuD7x2mHMu3o/AfoU=ff",
            "https://example.com/probe-5?pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        ),
        (
            "happ://crypt5/fzvdkUqE81ApL9vt0vnSHzfb15hXWx6IyezjcP68kQ4Ggu5VZWpj8sP2aDfLQX5VStOvbO1RpHjLbFrjtkvThY16+zvT30BgeyOjLgqGzz9SIWc5dAVld1Fi7c6EZ2PzsmzETlqkG+QwqzhHz0qDWZnGzI2gQlNu3OSKoVIldYQjA907NGDDPrHH4P0=ghD/2Q+9BJqFh+CRxtm6gbA7zlsR3aH5SIxm1v0vDWkI1B02h79o9Kb8xg1H08+cPZ9jDMN/tevYg5ecTd8JsqNDx1+cOqKgHTqUD3MlvvBsvL9IoLdCxhql3OjLnoelru7vGETyYYamspPMp7luDb2tAEQrPReI6FywwwzB7+SB23GBI4WcErSa1qkQWAEmvZ48LOoIpu1nomgC8w4CLH+HLyMvDuyUxVVPinHDigD9RZ9G7OvX4/TFlNNCFX0E+R0HNJLiMvLnzWphPK9egsMAhOBWHjzDwkp2nTP4DSY6DbElFnmMw8AZYyF8hrtH5VD7xqLCTzZ2PH28hn0u53Reefa+zOEcUyddzDvE4zQXS5kPCFL4HfHjV61Bml5AhLs5x1gOrsT763lNJIo3nltvgsiFb8ePt9V3WO0xs4WvsvTi02McWfnLqMmTOoij2J0hWdZkcjay1UdY1aarw6ZmQO+ZGTV32nmErhEqCB5XoJDIvVYITV5L80kCXVWwQtLo8jWyp9RCTP94yzlzxXqGU904Pl9gADA8OclyQJGfXCXT9Q5wZiCoK6h68dMXS9GtQVaeH+WDrVxXaLKCZeyeC2i/PS56UXFTnatyc3kxWTZe8tW2mY6VNU6l46zeCH+h/AaN0lqnInYr4zq6i+NDy7M0SeendhSIiraOfo4=ff",
            "https://example.com/probe-6?pad=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        ),
    ];

    fn test_key() -> &'static RsaPrivateKey {
        static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
        KEY.get_or_init(|| {
            RsaPrivateKey::new(&mut rand::thread_rng(), 1024).expect("тестовый RSA-ключ")
        })
    }

    fn encode_crypt5(url: &str, marker: &str, key: &rsa::RsaPublicKey, salt: Option<&[u8; 8]>) -> String {
        let mut rng = rand::thread_rng();
        let session_key: [u8; 32] = rng.gen();
        let nonce = b"N0nceN0nceN0";
        let mut chacha_key = session_key;
        if let Some(salt) = salt {
            for (i, b) in chacha_key.iter_mut().enumerate() {
                *b ^= salt[i % 8];
            }
        }
        let inner = swap_adjacent(STANDARD.encode(url).as_bytes());
        let ct = ChaCha20Poly1305::new_from_slice(&chacha_key)
            .unwrap()
            .encrypt(Nonce::from_slice(nonce), inner.as_ref())
            .unwrap();
        let enc_url = STANDARD.encode(ct);
        let rsa_plain = swap_adjacent(STANDARD.encode(session_key).as_bytes());
        let enc_skey = STANDARD.encode(
            key.encrypt(&mut rng, Pkcs1v15Encrypt, &rsa_plain).unwrap(),
        );
        let mut body = nonce.to_vec();
        if let Some(salt) = salt {
            body.extend_from_slice(b"xy");
            body.extend_from_slice(salt);
        }
        body.extend_from_slice(enc_url.len().to_string().as_bytes());
        body.push(b'Q');
        body.extend_from_slice(enc_url.as_bytes());
        body.extend_from_slice(enc_skey.as_bytes());
        let mut framed = marker.as_bytes()[..4].to_vec();
        framed.extend_from_slice(&body);
        framed.extend_from_slice(&marker.as_bytes()[4..]);
        let payload = String::from_utf8(swap_block_halves(&framed)).unwrap();
        format!("happ://crypt5/{payload}")
    }

    #[test]
    fn keyring_covers_all_vendor_keys() {
        let kr = keyring();
        assert_eq!(kr.len(), 40, "36 маркеров crypt5 + pkcs1_0..3");
        assert_eq!(kr["pkcs1_0"].size(), 128, "crypt — RSA-1024");
        for ord in 1..=3 {
            assert_eq!(kr[&format!("pkcs1_{}", ord)].size(), 512, "crypt2..4 — RSA-4096");
        }
    }

    #[test]
    fn crypt1_and_crypt2_round_trip_on_embedded_keys() {
        // crypt (RSA-1024, чанки 117 байт) — URL длиннее одного блока,
        // проверяем склейку чанков; crypt2 (RSA-4096) — один блок.
        for (prefix, key_name, url) in [
            ("happ://crypt/", "pkcs1_0", format!("https://example.com/{}", "p".repeat(150))),
            ("happ://crypt2/", "pkcs1_1", String::from("https://example.com/single")),
        ] {
            let priv_key = keyring().get(key_name).unwrap();
            let public = priv_key.to_public_key();
            let mut ct = Vec::new();
            for chunk in url.as_bytes().chunks(public.size() - 11) {
                ct.extend(public.encrypt(&mut rand::thread_rng(), Pkcs1v15Encrypt, chunk).unwrap());
            }
            let link = format!("{}{}", prefix, STANDARD.encode(ct));
            assert_eq!(decrypt_happ_url(&link).unwrap(), url, "{}", key_name);
        }
    }

    #[test]
    fn crypt5_round_trip_salted_and_unsalted() {
        // Тест-маркера нет во встроенном keyring — кодируем/декодируем через
        // приватный decrypt_crypt5_body с тестовым ключом (как upstream).
        let key = test_key();
        let public = key.to_public_key();
        for url in ["https://example.com/a", "https://example.com/odd-length?x=1"] {
            for salt in [Some(b"S4ltS4lt"), None] {
                let link = encode_crypt5(url, "testmark", &public, salt);
                let payload = link.strip_prefix("happ://crypt5/").unwrap();
                let swapped = swap_block_halves(payload.as_bytes());
                let body = &swapped[4..swapped.len() - 4];
                assert_eq!(decrypt_crypt5_body(body, key, salt.is_some()).unwrap(), url);
            }
        }
    }

    #[test]
    fn crypt5_unknown_marker_fails_honestly() {
        let link = encode_crypt5(
            "https://example.com/",
            "othermrk",
            &test_key().to_public_key(),
            None,
        );
        assert!(decrypt_happ_url(&link).is_err(), "неизвестный маркер = честная ошибка");
    }

    #[test]
    fn decrypts_all_vendor_crypt5_samples() {
        for (link, expected) in VENDOR_CRYPT5_SAMPLES {
            assert_eq!(&decrypt_happ_url(link).unwrap(), expected);
        }
    }

    #[test]
    fn normalize_handles_add_crypt_plain_and_schemeless() {
        assert_eq!(
            normalize_subscription_input("  https://sub.example/abc ").unwrap(),
            "https://sub.example/abc"
        );
        assert_eq!(
            normalize_subscription_input("happ://add/https://sub.example/abc?token=1").unwrap(),
            "https://sub.example/abc?token=1"
        );
        assert_eq!(
            normalize_subscription_input("happ://add/https%3A%2F%2Fsub.example%2Fabc%3Ftoken%3D1").unwrap(),
            "https://sub.example/abc?token=1"
        );
        let b64 = STANDARD.encode("https://sub.example/b64");
        assert_eq!(
            normalize_subscription_input(&format!("happ://add/{}", b64)).unwrap(),
            "https://sub.example/b64"
        );
        // Ссылка без схемы (кейс из лога юзера: «relative URL without a base»).
        assert_eq!(
            normalize_subscription_input("sub.example.com/list?token=abc").unwrap(),
            "https://sub.example.com/list?token=abc"
        );
        // Чужой happ-диплинк — честная ошибка, без молчаливого фолбэка.
        assert!(normalize_subscription_input("happ://routing/off").is_err());
        // Зашифрованная вендорская ссылка расшифровывается до https-URL.
        assert_eq!(
            normalize_subscription_input(VENDOR_CRYPT5_SAMPLES[0].0).unwrap(),
            "https://example.com/happ-crypt5-probe-2"
        );
    }

    #[test]
    fn body_key_table_and_aes_gcm_round_trip() {
        // key02 — вендорский тестовый ключ (совпадает с gen1-таблицей Happ).
        let (_, k02) = body_keys::KEYS_GEN1
            .iter()
            .find(|(id, _)| *id == "key02")
            .expect("key02 в таблице");
        assert_eq!(&k02[..], b"key02:+]%4ij#P\"/");
        assert_eq!(body_keys::KEYS_GEN1.len(), 90);

        use aes_gcm::aead::{Aead as _, KeyInit as _};
        use aes_gcm::{Aes128Gcm, Nonce as AesNonce};
        let cipher = Aes128Gcm::new_from_slice(&k02[..]).unwrap();
        let ct_tag = cipher
            .encrypt(AesNonce::from_slice(b"kkkkkkkkkkkk"), b"vless://demo@host:443#n\n".as_ref())
            .unwrap();
        let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);
        let body = STANDARD.encode(ct);
        let tag_b64 = STANDARD.encode(tag);
        assert_eq!(
            decrypt_body("key02", &tag_b64, &body).unwrap(),
            "vless://demo@host:443#n\n"
        );
        assert!(decrypt_body("key99", &tag_b64, &body).is_err(), "неизвестный key честно падает");
    }

    #[test]
    fn url_keys_file_matches_pinned_upstream_hash() {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(URL_KEYS_JSON.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            hex,
            "dd8639af27ccb4f04c0251f7a08756b5dfbcf5a3e4620d864095ec6d6e815282"
        );
    }
}
