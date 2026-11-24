//! DER руками (порт steer/wbx509.c): самоподписанный сертификат клиента
//! MASQUE с ключом P-256 (пустые subject/issuer, срок сутки) и извлечение
//! SubjectPublicKeyInfo из сертификата сервера для сверки с выданным
//! при регистрации. Криптография — `ring` (ECDSA P-256/SHA-256), как во всём
//! workspace; выпуск X.509 в библиотеку не тащим: сертификат — сотня байт
//! постоянной формы.

use ring::signature::{EcdsaKeyPair, KeyPair};
use serde::{Deserialize, Serialize};

/// Размер SPKI P-256: заголовок 26 байт + точка SEC1 65 байт.
pub const SPKI_P256_LEN: usize = 91;
/// Размер несжатой публичной точки P-256 (SEC1): 0x04 || X || Y.
pub const SEC1_P256_LEN: usize = 65;

/// AlgorithmIdentifier id-ecPublicKey + prime256v1 и заголовок SPKI
/// с BIT STRING на 66 байт (как `SPKI_HEAD` в steer/wbx509.c).
const SPKI_HEAD: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// ecdsa-with-SHA256.
const SIG_ALG: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];

fn put_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

fn put_tlv(out: &mut Vec<u8>, tag: u8, val: &[u8]) {
    out.push(tag);
    put_len(out, val.len());
    out.extend_from_slice(val);
}

/// SPKI из несжатой публичной точки P-256 (SEC1, 65 байт).
pub fn p256_spki(pub_sec1: &[u8]) -> Option<[u8; SPKI_P256_LEN]> {
    if pub_sec1.len() != SEC1_P256_LEN || pub_sec1[0] != 0x04 {
        return None;
    }
    let mut out = [0u8; SPKI_P256_LEN];
    out[..SPKI_HEAD.len()].copy_from_slice(&SPKI_HEAD);
    out[SPKI_HEAD.len()..].copy_from_slice(pub_sec1);
    Some(out)
}

/// Новая пара P-256: `(pkcs8_bytes, key_pair)`. Секрет только в pkcs8.
pub fn generate_client_key() -> Result<(Vec<u8>, EcdsaKeyPair), &'static str> {
    let rng = ring::rand::SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| "P-256: ключ не создался")?;
    let key = EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        doc.as_ref(),
        &rng,
    )
    .map_err(|_| "P-256: pkcs8 не разобрался")?;
    Ok((doc.as_ref().to_vec(), key))
}

/// Публичная точка SEC1 (65 байт) из `ring`.
pub fn public_from_ring(key: &EcdsaKeyPair) -> Vec<u8> {
    key.public_key().as_ref().to_vec()
}

/// UTCTime «ГГММДДЧЧММССZ» из unix-времени.
fn utctime(out: &mut Vec<u8>, t: i64) {
    // Григорианская дата из дней: civilian-алгоритм Говарда Хиннанта.
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let s = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        y % 100,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    );
    put_tlv(out, 0x17, s.as_bytes());
}

/// Самоподписанный сертификат клиента MASQUE (порт `wb_mq_cert`).
/// Срок — час назад до +24 ч: часы роутера и сервера расходятся.
pub fn client_cert(
    key: &EcdsaKeyPair,
    rng: &ring::rand::SystemRandom,
    now_unix: i64,
    serial: [u8; 8],
) -> Result<Vec<u8>, &'static str> {
    let mut body = Vec::with_capacity(200);
    body.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]); // [0] version v3
    let mut serial = serial;
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    put_tlv(&mut body, 0x02, &serial);
    body.extend_from_slice(&SIG_ALG);
    put_tlv(&mut body, 0x30, &[]); // issuer — пустое имя
    let mut val = Vec::with_capacity(32);
    utctime(&mut val, now_unix - 3600);
    utctime(&mut val, now_unix + 24 * 3600);
    put_tlv(&mut body, 0x30, &val);
    put_tlv(&mut body, 0x30, &[]); // subject — пустое имя
    let spki = p256_spki(&public_from_ring(key)).ok_or("ключ P-256 неожиданной формы")?;
    // SPKI уже несёт свой SEQUENCE-заголовок (0x30 0x59) — без обёртки.
    body.extend_from_slice(&spki);
    // tbsCertificate
    let mut tbs = Vec::with_capacity(body.len() + 4);
    put_tlv(&mut tbs, 0x30, &body);
    let sig = key
        .sign(rng, &tbs)
        .map_err(|_| "ECDSA-подпись сертификата не создалась")?;
    let mut bit = Vec::with_capacity(sig.as_ref().len() + 1);
    bit.push(0x00); // BIT STRING: неиспользуемых бит — ноль
    bit.extend_from_slice(sig.as_ref());
    let mut all = tbs;
    all.extend_from_slice(&SIG_ALG);
    put_tlv(&mut all, 0x03, &bit);
    let mut out = Vec::with_capacity(all.len() + 4);
    put_tlv(&mut out, 0x30, &all);
    Ok(out)
}

/// Элемент DER: `(тег, значение, следующий)`.
fn der_item(p: &[u8]) -> Option<(u8, &[u8], usize)> {
    if p.len() < 2 {
        return None;
    }
    let tag = p[0];
    let mut l = p[1] as usize;
    let mut h = 2usize;
    if l & 0x80 != 0 {
        let k = l & 0x7f;
        if k == 0 || k > 3 || p.len() < 2 + k {
            return None;
        }
        l = 0;
        for b in &p[2..2 + k] {
            l = (l << 8) | usize::from(*b);
        }
        h = 2 + k;
    }
    if p.len() < h + l {
        return None;
    }
    Some((tag, &p[h..h + l], h + l))
}

/// SubjectPublicKeyInfo листового сертификата (порт `wb_cert_spki`).
/// Поиском байтов не делаем: выданный ключ может лежать в расширении.
pub fn cert_spki(cert: &[u8]) -> Option<&[u8]> {
    let (tag, seq, _) = der_item(cert)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs, _) = der_item(seq)?;
    if tag != 0x30 {
        return None;
    }
    let p = tbs;
    let (_, _, n) = der_item(p)?;
    let mut next = n;
    if p[0] == 0xa0 {
        // version [0] EXPLICIT
        let (_, _, n) = der_item(&p[next..])?;
        next += n;
    }
    // signature, issuer, validity, subject — до SPKI
    // (serialNumber уже пропущен при чтении за версией).
    for _ in 0..4 {
        let (_, _, n) = der_item(&p[next..])?;
        next += n;
    }
    let (tag, _, n) = der_item(&p[next..])?;
    if tag != 0x30 {
        return None;
    }
    Some(&p[next..next + n])
}

/// PEM → base64-тело одной строкой (переводы строк бывают и буквальными
/// `\n` после JSON-разбора — порт `pem_body`).
pub fn pem_body(pem: &str) -> Option<String> {
    let begin = pem.find("-----BEGIN")?;
    // Пропускаем «-----BEGIN» (10 байт): первое же «-----» после него —
    // конец маркера, а не он сам.
    let mut b = begin + 10 + pem[begin + 10..].find("-----")?;
    let e = b + pem[b..].find("-----END")?;
    let bytes = pem.as_bytes();
    let mut out = String::with_capacity(e - b);
    while b < e {
        let ch = bytes[b];
        if ch == b'\\' && b + 1 < e {
            b += 1; // \n, \r
        } else if ch.is_ascii_alphanumeric() || ch == b'+' || ch == b'/' || ch == b'=' {
            out.push(char::from(ch));
        }
        b += 1;
    }
    (!out.is_empty()).then_some(out)
}

/// Профиль MASQUE: ключи и адреса туннеля (сохраняется с правами 0600).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MasqueProfile {
    pub device_id: String,
    pub access_token: String,
    /// Приватный ключ P-256, base64 PKCS#8 (секрет; в логи не печатать).
    pub client_key_b64: String,
    /// SPKI сервера, base64 DER — сверяется при рукопожатии.
    pub server_spki_b64: String,
    pub ipv4: String,
    #[serde(default)]
    pub ipv6: String,
    /// Хост и порт точки MASQUE (API отдаёт порт 0 — порт выбираем сами).
    pub endpoint_host: String,
    pub endpoint_port: u16,
    /// Префикс API, которым включали MASQUE (для повторных PATCH/GET).
    pub reg_prefix: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ring::signature::UnparsedPublicKey;

    fn key() -> EcdsaKeyPair {
        generate_client_key().unwrap().1
    }

    #[test]
    fn spki_shape() {
        let spki = p256_spki(&public_from_ring(&key())).unwrap();
        assert_eq!(spki.len(), SPKI_P256_LEN);
        assert_eq!(&spki[..26], &SPKI_HEAD[..]);
        assert_eq!(spki[26], 0x04); // несжатая точка
                                    // Точка не того размера/формы не принимается.
        assert!(p256_spki(&[0x02; SEC1_P256_LEN]).is_none());
        assert!(p256_spki(&[0x04; 8]).is_none());
    }

    #[test]
    fn pkcs8_shape() {
        let (d, k) = generate_client_key().unwrap();
        assert_eq!(d[0], 0x30);
        // Длина 135 > 127 — длинная форма: 0x81 0x87.
        assert_eq!(&d[1..3], &[0x81, 0x87]);
        // Хвост PKCS#8 — та же несжатая точка, что и в SPKI.
        assert!(d.ends_with(&public_from_ring(&k)));
    }

    #[test]
    fn cert_is_self_describing_der_and_signed() {
        let k = key();
        let rng = ring::rand::SystemRandom::new();
        let c = client_cert(&k, &rng, 1_700_000_000, [9u8; 8]).unwrap();
        assert_eq!(c[0], 0x30);
        // Вырезанный SPKI сертификата совпадает со SPKI ключа.
        let spki = cert_spki(&c).unwrap();
        assert_eq!(spki.len(), SPKI_P256_LEN);
        assert_eq!(spki, &p256_spki(&public_from_ring(&k)).unwrap());
        // Подпись: Certificate = tbsCertificate || sigAlg || sigValue.
        // Подписан ПОЛНЫЙ TLV tbsCertificate (с заголовком), а не только значение.
        let (tag, seq, _) = der_item(&c).unwrap();
        assert_eq!(tag, 0x30);
        let (_, _, tbs_n) = der_item(seq).unwrap(); // tbsCertificate TLV
        let (_, _, sig_alg_n) = der_item(&seq[tbs_n..]).unwrap(); // signatureAlgorithm
        let (_, rest, _) = der_item(&seq[tbs_n + sig_alg_n..]).unwrap(); // BIT STRING
        UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_ASN1,
            &public_from_ring(&k),
        )
        .verify(&seq[..tbs_n], &rest[1..]) // первый байт BIT STRING — неиспользуемые биты
        .unwrap();
    }

    #[test]
    fn utctime_boundary() {
        // Сверено с datetime.utcfromtimestamp.
        let mut v = Vec::new();
        utctime(&mut v, 0);
        assert_eq!(&v[v.len() - 13..], b"700101000000Z");
        let mut v = Vec::new();
        utctime(&mut v, 4_107_542_000);
        assert_eq!(&v[v.len() - 13..], b"000228235320Z");
        let mut v = Vec::new();
        utctime(&mut v, 951_782_400);
        assert_eq!(&v[v.len() - 13..], b"000229000000Z");
    }

    #[test]
    fn pem_body_strips_literal_and_real_newlines() {
        let pem = "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----";
        assert_eq!(pem_body(pem).as_deref(), Some("MIIB"));
        let lit = r#"-----BEGIN PUBLIC KEY-----\nMIIB\n-----END-----"#;
        assert_eq!(pem_body(lit).as_deref(), Some("MIIB"));
        assert_eq!(pem_body("no headers"), None);
        assert_eq!(pem_body("-----BEGIN X-----  -----END X-----"), None);
    }

    #[test]
    fn profile_json_roundtrip() {
        let p = MasqueProfile {
            device_id: "dev".into(),
            access_token: "tok".into(),
            client_key_b64: STANDARD.encode(generate_client_key().unwrap().0),
            server_spki_b64: STANDARD.encode([1u8; SPKI_P256_LEN]),
            ipv4: "172.16.0.2".into(),
            ipv6: "2606:4700::2".into(),
            endpoint_host: "162.159.198.1".into(),
            endpoint_port: 443,
            reg_prefix: "/v0a4471/reg".into(),
        };
        let s = serde_json::to_string(&p).unwrap();
        let back: MasqueProfile = serde_json::from_str(&s).unwrap();
        assert_eq!(back, p);
        // ipv6 опционален.
        let no6 = serde_json::json!({
            "device_id": "d", "access_token": "t", "client_key_b64": "k",
            "server_spki_b64": "s", "ipv4": "172.16.0.2",
            "endpoint_host": "h", "endpoint_port": 443, "reg_prefix": "/p",
        });
        let p2: MasqueProfile = serde_json::from_value(no6).unwrap();
        assert_eq!(p2.ipv6, "");
    }
}
