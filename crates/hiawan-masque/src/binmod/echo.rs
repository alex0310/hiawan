//! Локальный QUIC-сервер для `self-test`: проверка всего стека без Cloudflare.

use base64::Engine;
use bytes::Bytes;
use hiawan_masque::cert;
use hiawan_masque::config::MasqueConfig;
use hiawan_masque::frame::{
    connect_datagram, headers_frame, parse_datagram, take_frame, H3_HEADERS,
};
use quinn::{Endpoint, ServerConfig};
use std::net::{SocketAddr, UdpSocket};

/// Клиентский/серверный материал на одном самоподписанном P-256 ключе.
pub fn material(port: u16) -> (MasqueConfig, Vec<u8>, Vec<u8>) {
    let (pkcs8, key) = cert::generate_client_key().unwrap();
    let rng = ring::rand::SystemRandom::new();
    let der = cert::client_cert(&key, &rng, 1_700_000_000, [7u8; 8]).unwrap();
    let spki = cert::cert_spki(&der).unwrap().to_vec();
    let cfg = MasqueConfig {
        host: "127.0.0.1".into(),
        port,
        client_key_b64: base64::engine::general_purpose::STANDARD.encode(&pkcs8),
        server_spki_b64: base64::engine::general_purpose::STANDARD.encode(&spki),
        ipv4: "172.16.0.2/32".into(),
        idle_ms: 3000,
        keepalive_ms: 1000,
        handshake_ms: 2000,
        ..MasqueConfig::default()
    };
    (cfg, der, pkcs8)
}

/// Одно соединение: ждём HEADERS на первом bidi, отвечаем `:status 200`
/// (статический idx 25), затем шлём ICMP echo reply на каждую датаграмму.
pub async fn handle_conn(conn: quinn::Connection) {
    let Ok((mut send, mut recv)) = conn.accept_bi().await else {
        return;
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let Ok(Some(n)) = recv.read(&mut chunk).await else {
            return;
        };
        buf.extend_from_slice(&chunk[..n]);
        if let Some((ft, _, _, _)) = take_frame(&buf) {
            if ft == H3_HEADERS {
                break;
            }
        }
    }
    if send
        .write_all(&headers_frame(&[0x00, 0x00, 0xd9]))
        .await
        .is_err()
    {
        return;
    }
    loop {
        let Ok(d) = conn.read_datagram().await else {
            return;
        };
        if let Some((_, _, pkt)) = parse_datagram(&d, 0) {
            let mut back = pkt.to_vec();
            let hl = usize::from(back[0] & 0x0f) * 4;
            if back.len() > hl {
                back[hl] = 0; // echo request → echo reply
                if conn
                    .send_datagram(Bytes::from(connect_datagram(0, &back)))
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}

/// Сервер на заданном addr: по задаче на каждое соединение.
pub async fn serve(
    server: ServerConfig,
    addr: SocketAddr,
    ready: tokio::sync::oneshot::Sender<()>,
) {
    let socket = UdpSocket::bind(addr).unwrap();
    let runtime = quinn::default_runtime().unwrap();
    let ep = Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server),
        socket,
        runtime,
    )
    .unwrap();
    let _ = ready.send(());
    while let Some(incoming) = ep.accept().await {
        if let Ok(conn) = incoming.await {
            tokio::spawn(handle_conn(conn));
        }
    }
}
