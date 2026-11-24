//! Сетевая часть MASQUE: QUIC v1 (quinn/rustls) + HTTP/3 Extended CONNECT
//! датаграммы CONNECT-IP (RFC 9484). Порт `steer/wbmq.c`:
//! рукопожатие со SPKI-пином, control/QPACK-потоки, CONNECT на первом
//! двустороннем потоке, переподключение с паузой 1с → вдвое до 30с.

use super::tun::Tun;
use super::verify::SpkiPinVerifier;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use hiawan_masque::cert;
use hiawan_masque::config::{MasqueConfig, MASQUE_PROTOCOL};
use hiawan_masque::frame::{
    connect_datagram, control_stream_settings, headers_frame, parse_datagram, take_frame, H3_DATA,
    QPACK_DECODER_PREFIX, QPACK_ENCODER_PREFIX,
};
use hiawan_masque::probe_pkt::{probe_datagram, probe_reply_is_ours};
use hiawan_masque::qpack::{connect_headers, response_status};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, TransportConfig, VarInt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Сессия CONNECT-IP: соединение и живой поток запроса (FIN не шлём).
pub struct Session {
    pub conn: Connection,
    /// Поток CONNECT обязан жить до конца сессии (FIN не шлём).
    #[allow(dead_code)]
    pub request: SendStream,
    #[allow(dead_code)]
    pub response: RecvStream,
    pub qsid: u64,
    // Control/QPACK-потоки держим открытыми до конца соединения.
    pub _control: SendStream,
    pub _encoder: SendStream,
    pub _decoder: SendStream,
}

/// Пауза перед переподключением: 1с, вдвое до 30с (steer/wbmq.c).
pub fn backoff_ms(attempt: u32) -> u64 {
    let shift = attempt.min(5);
    1000u64 << shift
}

/// Целевой адрес QUIC из конфигурации (IPv6-литерал в скобках снимаем).
pub fn endpoint_addr(cfg: &MasqueConfig) -> Result<SocketAddr, String> {
    let host = cfg.host.trim_matches(['[', ']']);
    format!("{}:{}", host, cfg.port)
        .parse()
        .map_err(|e| format!("адрес точки {}:{}: {e}", cfg.host, cfg.port))
}

/// rustls + quinn конфигурация клиента: клиентский сертификат P-256,
/// SPKI-пин сервера, ALPN h3, idle/keepalive, датаграммы 64 КиБ.
pub fn build_client_config(cfg: &MasqueConfig) -> Result<ClientConfig, String> {
    let pkcs8 = STANDARD
        .decode(&cfg.client_key_b64)
        .map_err(|e| format!("client_key_b64: {e}"))?;
    let spki = STANDARD
        .decode(&cfg.server_spki_b64)
        .map_err(|e| format!("server_spki_b64: {e}"))?;
    let rng = ring::rand::SystemRandom::new();
    let key = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &pkcs8,
        &rng,
    )
    .map_err(|_| "приватный ключ P-256 не разобрался")?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let mut serial = [0u8; 8];
    ring::rand::SecureRandom::fill(&rng, &mut serial[..])
        .map_err(|_| "серийный номер не создался")?;
    let cert = cert::client_cert(&key, &rng, now, serial)?;
    let mut tls = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SpkiPinVerifier::new(spki)))
        .with_client_auth_cert(
            vec![CertificateDer::from(cert)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
        )
        .map_err(|e| format!("TLS-конфиг клиента: {e}"))?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(VarInt::from_u32(cfg.idle_ms as u32).into()));
    transport.keep_alive_interval(Some(Duration::from_millis(cfg.keepalive_ms)));
    transport.datagram_receive_buffer_size(Some(65535));
    let mut client = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).map_err(|e| format!("QUIC TLS: {e}"))?,
    ));
    client.transport_config(Arc::new(transport));
    Ok(client)
}

/// UDP-сокет с SO_MARK (мимо туннеля) + quinn Endpoint.
pub fn make_endpoint(cfg: &MasqueConfig, client: ClientConfig) -> Result<Endpoint, String> {
    let addr = endpoint_addr(cfg)?;
    let bind: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let socket = UdpSocket::bind(bind).map_err(|e| format!("bind UDP: {e}"))?;
    if cfg.fwmark != 0 {
        // SAFETY: валидный fd, SO_MARK принимает u32.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &cfg.fwmark as *const u32 as *const libc::c_void,
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(format!("SO_MARK: {}", io::Error::last_os_error()));
        }
    }
    let runtime = quinn::default_runtime().ok_or("нет tokio runtime")?;
    Endpoint::new(quinn::EndpointConfig::default(), None, socket, runtime)
        .map_err(|e| format!("QUIC endpoint: {e}"))
        .map(move |mut ep| {
            ep.set_default_client_config(client);
            ep
        })
}

/// Рукопожатие + control/QPACK-потоки + Extended CONNECT.
pub async fn open_session(cfg: &MasqueConfig, ep: &Endpoint) -> Result<Session, String> {
    let addr = endpoint_addr(cfg)?;
    let conn = ep
        .connect(addr, &cfg.sni)
        .map_err(|e| format!("connect: {e}"))?
        .await
        .map_err(|e| format!("QUIC-рукопожатие: {e}"))?;
    let mut control = conn
        .open_uni()
        .await
        .map_err(|e| format!("control-поток: {e}"))?;
    control
        .write_all(&control_stream_settings())
        .await
        .map_err(|e| format!("SETTINGS: {e}"))?;
    let mut encoder = conn
        .open_uni()
        .await
        .map_err(|e| format!("QPACK encoder: {e}"))?;
    encoder
        .write_all(&[QPACK_ENCODER_PREFIX])
        .await
        .map_err(|e| format!("QPACK encoder: {e}"))?;
    let mut decoder = conn
        .open_uni()
        .await
        .map_err(|e| format!("QPACK decoder: {e}"))?;
    decoder
        .write_all(&[QPACK_DECODER_PREFIX])
        .await
        .map_err(|e| format!("QPACK decoder: {e}"))?;
    let (request, mut response) = conn
        .open_bi()
        .await
        .map_err(|e| format!("поток CONNECT: {e}"))?;
    let qsid = request.id().index();
    let block = connect_headers(&cfg.authority, MASQUE_PROTOCOL);
    let mut req = request;
    req.write_all(&headers_frame(&block))
        .await
        .map_err(|e| format!("CONNECT: {e}"))?;
    let status = read_connect_status(&mut response).await?;
    if !(200..300).contains(&status) {
        return Err(format!("CONNECT: ответ {status}"));
    }
    Ok(Session {
        conn,
        request: req,
        response,
        qsid,
        _control: control,
        _encoder: encoder,
        _decoder: decoder,
    })
}

/// Читаем кадры ответа до HEADERS: GREASE пропускаем, DATA до заголовков —
/// нарушение (H3_FRAME_UNEXPECTED, 0x0105).
pub async fn read_connect_status(recv: &mut RecvStream) -> Result<u16, String> {
    let mut buf = Vec::with_capacity(512);
    loop {
        if let Some((ft, _, payload, used)) = take_frame(&buf) {
            match ft {
                ft if ft == hiawan_masque::frame::H3_HEADERS => {
                    return response_status(payload)
                        .ok_or("CONNECT: код ответа не разобран".into());
                }
                H3_DATA => return Err("DATA раньше заголовков ответа".into()),
                _ => {
                    buf.drain(..used);
                    continue;
                }
            }
        }
        let mut chunk = [0u8; 1024];
        let n = recv
            .read(&mut chunk)
            .await
            .map_err(|e| format!("CONNECT: чтение ответа: {e}"))?
            .ok_or("поток CONNECT закрыт без ответа")?;
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > 16 * 1024 {
            return Err("CONNECT: ответ слишком большой".into());
        }
    }
}

/// Проба точки без TUN: ICMP-эхо 1.1.1.1 в датаграмме, ждём ответ.
pub async fn probe(cfg: &MasqueConfig, timeout_sec: u64) -> Result<u64, String> {
    let client = build_client_config(cfg)?;
    let ep = make_endpoint(cfg, client)?;
    let session = open_session(cfg, &ep).await?;
    let src = MasqueConfig::addr_without_prefix(&cfg.ipv4);
    let id = (std::process::id() as u16) ^ 0x5a5a;
    let dg = probe_datagram(session.qsid, src, id).ok_or("адрес туннеля IPv4 не разобран")?;
    let started = Instant::now();
    session
        .conn
        .send_datagram(Bytes::from(dg))
        .map_err(|e| format!("отправка пробы: {e}"))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_sec);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err("CONNECT принят, но эхо через туннель не вернулось".into());
        }
        let d = tokio::time::timeout(left, session.conn.read_datagram())
            .await
            .map_err(|_| "CONNECT принят, но эхо через туннель не вернулось".to_string())?
            .map_err(|e| format!("чтение датаграммы: {e}"))?;
        if let Some((_, _, pkt)) = parse_datagram(&d, session.qsid) {
            if probe_reply_is_ours(pkt, id) {
                return Ok(started.elapsed().as_millis() as u64);
            }
        }
    }
}

/// Пакетный мост TUN ↔ QUIC-датаграммы до обрыва/остановки.
pub async fn pump_session(
    session: &Session,
    tun: Option<&Tun>,
    stop: &AtomicBool,
) -> Result<(), String> {
    let mut buf = [0u8; 1600];
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        while let Some(tun) = tun {
            let Some(n) = tun.read_packet(&mut buf) else {
                break;
            };
            let dg = connect_datagram(session.qsid, &buf[..n]);
            session
                .conn
                .send_datagram(Bytes::from(dg))
                .map_err(|e| format!("датаграмма в туннель: {e}"))?;
        }
        match tokio::time::timeout(Duration::from_millis(20), session.conn.read_datagram()).await {
            Ok(Ok(d)) => {
                if let (Some(tun), Some((_, _, pkt))) = (tun, parse_datagram(&d, session.qsid)) {
                    tun.write_packet(pkt);
                }
            }
            Ok(Err(e)) => return Err(format!("соединение закрыто: {e}")),
            Err(_) => {} // тайм-аут опроса TUN
        }
    }
}

/// Туннель с переподключением: 1с → 2с → … → 30с (steer/wbmq.c).
pub async fn run_tunnel(cfg: &MasqueConfig, stop: &AtomicBool) -> Result<(), String> {
    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }
    let client = build_client_config(cfg)?;
    let ep = make_endpoint(cfg, client)?;
    let tun = Tun::open(&cfg.dev)?;
    let mut attempt = 0u32;
    let mut last_error: String;
    while !stop.load(Ordering::Relaxed) {
        match open_session(cfg, &ep).await {
            Ok(session) => {
                attempt = 0;
                match pump_session(&session, Some(&tun), stop).await {
                    Ok(()) => return Ok(()),
                    Err(e) => last_error = e,
                }
            }
            Err(e) => last_error = e,
        }
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        let pause = backoff_ms(attempt);
        eprintln!("hiawan-masque: {last_error}; повтор через {pause} мс");
        tokio::time::sleep(Duration::from_millis(pause)).await;
        attempt = attempt.saturating_add(1);
    }
    Ok(())
}

/// rustls/quinn конфигурация локального тестового сервера (self-signed P-256).
/// Вынесена наружу, чтобы интеграционный тест не зависел от Cloudflare.
pub fn test_server_config(
    cert_der: Vec<u8>,
    pkcs8: Vec<u8>,
) -> Result<quinn::ServerConfig, String> {
    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
        )
        .map_err(|e| format!("TLS-сервер: {e}"))?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(VarInt::from_u32(5000).into()));
    transport.datagram_receive_buffer_size(Some(65535));
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls).map_err(|e| format!("QUIC TLS сервера: {e}"))?,
    ));
    server.transport_config(Arc::new(transport));
    Ok(server)
}
