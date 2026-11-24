//! Проверка сервера TLS по SPKI-пину (порт steer/wbmq.c: `cfg.insecure=1`
//! ручная сверка ключа сервера с выданным при включении MASQUE).
//! Цепочку и имя не проверяем — их у официального клиента тоже нет;
//! подписи TLS-рукопожатия всё равно проверяем через rustls/webpki.

use hiawan_masque::cert;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};

/// Верификатор: доверяем ровно тому SPKI, что выдал API при enroll.
#[derive(Debug)]
pub struct SpkiPinVerifier {
    pin: Vec<u8>,
    schemes: WebPkiSupportedAlgorithms,
}

impl SpkiPinVerifier {
    pub fn new(pin: Vec<u8>) -> Self {
        SpkiPinVerifier {
            pin,
            schemes: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }

    /// Сверка SPKI из сертификата с пином (чистая логика для тестов).
    pub fn matches(&self, cert_der: &[u8]) -> bool {
        cert::cert_spki(cert_der)
            .map(|spki| spki == self.pin.as_slice())
            .unwrap_or(false)
    }
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if self.matches(end_entity.as_ref()) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.schemes)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.schemes)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use rustls::internal::msgs::codec::{Codec, Reader};
    use rustls::SignatureScheme;

    fn cert_and_key() -> (Vec<u8>, ring::signature::EcdsaKeyPair) {
        let (_, k) = cert::generate_client_key().unwrap();
        (
            cert::client_cert(&k, &SystemRandom::new(), 1_700_000_000, [1u8; 8]).unwrap(),
            k,
        )
    }

    #[test]
    fn pin_matches_only_own_cert() {
        let (c, _) = cert_and_key();
        let spki = cert::cert_spki(&c).unwrap().to_vec();
        let v = SpkiPinVerifier::new(spki);
        assert!(v.matches(&c));
        let (other, _) = cert_and_key();
        assert!(!v.matches(&other));
        assert!(!v.matches(b"garbage"));
    }

    #[test]
    fn verifier_accepts_and_rejects_cert() {
        let (c, _) = cert_and_key();
        let spki = cert::cert_spki(&c).unwrap().to_vec();
        let v = SpkiPinVerifier::new(spki);
        let name = ServerName::try_from("consumer-masque.cloudflareclient.com")
            .unwrap()
            .to_owned();
        let good = v.verify_server_cert(
            &CertificateDer::from(c.clone()),
            &[],
            &name,
            &[],
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_700_000_000)),
        );
        assert!(good.is_ok());
        let (other, _) = cert_and_key();
        let bad = v.verify_server_cert(
            &CertificateDer::from(other),
            &[],
            &name,
            &[],
            UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_700_000_000)),
        );
        assert!(bad.is_err());
    }

    #[test]
    fn signature_schemes_are_advertised() {
        let v = SpkiPinVerifier::new(vec![0u8; cert::SPKI_P256_LEN]);
        let schemes = v.supported_verify_schemes();
        assert!(schemes.contains(&SignatureScheme::ECDSA_NISTP256_SHA256));
        assert!(!schemes.is_empty());
        // Подпись с негодными данными обязана отвергаться (обе ветки TLS).
        let (c, _) = cert_and_key();
        let cert = CertificateDer::from(c);
        // DigitallySignedStruct = scheme (u16) + PayloadU16 (u16 длина + байты).
        // Конструктор приватен — читаем валидный объект через публичный Codec.
        let raw = [0x04, 0x03, 0x00, 0x08, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut r = Reader::init(&raw);
        let dss = DigitallySignedStruct::read(&mut r).unwrap();
        assert!(v.verify_tls12_signature(b"msg", &cert, &dss).is_err());
        assert!(v.verify_tls13_signature(b"msg", &cert, &dss).is_err());
        assert!(!v.requires_raw_public_keys());
    }
}
