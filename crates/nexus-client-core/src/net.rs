//! Подключение клиента к серверу: TLS 1.3 с закреплённым отпечатком SPKI ключа сервера
//! (без публичного УЦ и без домена), WebSocket, protobuf. Запрос → ответ по `request_id`.

use std::net::SocketAddr;
use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use nexus_proto::{ClientMsg, MAX_FRAME_BYTES, ServerMsg, client_msg, server_msg};
use prost::Message as _;
use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

/// Адрес сервера и закреплённые отпечатки SPKI (основной и резервный ключ).
#[derive(Clone, Debug)]
pub struct ServerPin {
    pub addr: SocketAddr,
    pub pins: Vec<[u8; 32]>,
}

#[derive(Debug, thiserror::Error)]
pub enum NetError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls: {0}")]
    Tls(String),
    #[error("websocket: {0}")]
    Ws(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("connection closed")]
    Closed,
}

#[derive(Debug)]
struct PinnedVerifier {
    pins: Vec<[u8; 32]>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let (_, cert) = x509_parser::parse_x509_certificate(end_entity).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let got: [u8; 32] = Sha256::digest(cert.public_key().raw).into();
        // Имя и срок не проверяются: доверие задаёт только закреплённый ключ (самоподписанный сертификат).
        if self.pins.iter().any(|p| bool::from(p.ct_eq(&got))) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub struct Connection {
    ws: WebSocketStream<TlsStream<TcpStream>>,
    next_id: u64,
    /// События сервера (request_id = 0), пришедшие во время ожидания ответа на запрос.
    events: std::collections::VecDeque<ServerMsg>,
}

pub async fn connect(server: &ServerPin) -> Result<Connection, NetError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| NetError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedVerifier {
            pins: server.pins.clone(),
            provider,
        }))
        .with_no_client_auth();
    let tcp = TcpStream::connect(server.addr).await?;
    tcp.set_nodelay(true)?;
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("nexus-server").unwrap(), tcp)
        .await
        .map_err(|e| NetError::Tls(e.to_string()))?;
    let ws_cfg = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME_BYTES))
        .max_frame_size(Some(MAX_FRAME_BYTES));
    let url = format!("ws://{}/signal", server.addr);
    let (ws, _) = tokio_tungstenite::client_async_with_config(url, tls, Some(ws_cfg))
        .await
        .map_err(|e| NetError::Ws(e.to_string()))?;
    Ok(Connection {
        ws,
        next_id: 1,
        events: Default::default(),
    })
}

impl Connection {
    /// Согласованная группа обмена ключами TLS (ожидается гибридная постквантовая X25519MLKEM768).
    pub fn key_exchange_group(&self) -> Option<String> {
        self.ws
            .get_ref()
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| format!("{:?}", g.name()))
    }

    /// Отправить запрос и дождаться ответа с тем же `request_id`.
    pub async fn request(&mut self, body: client_msg::Body) -> Result<server_msg::Body, NetError> {
        let id = self.next_id;
        self.next_id += 1;
        self.send_raw(ClientMsg::new(id, body).encode_to_vec())
            .await?;
        loop {
            let m = self.recv().await?;
            // request_id = 0: либо ошибка без запроса (например, превышен лимит), либо событие.
            if m.request_id == 0 && !matches!(m.body, Some(server_msg::Body::Error(_))) {
                self.events.push_back(m);
                continue;
            }
            if m.request_id == id || m.request_id == 0 {
                return m
                    .body
                    .ok_or_else(|| NetError::Protocol("empty reply".into()));
            }
        }
    }

    /// Следующее событие сервера (сначала накопленные во время запросов).
    pub async fn next_event(&mut self) -> Result<nexus_proto::event::Kind, NetError> {
        loop {
            let m = match self.events.pop_front() {
                Some(m) => m,
                None => self.recv().await?,
            };
            if let Some(server_msg::Body::Event(nexus_proto::Event { kind: Some(k) })) = m.body {
                return Ok(k);
            }
        }
    }

    pub async fn send_raw(&mut self, bytes: Vec<u8>) -> Result<(), NetError> {
        self.ws
            .send(Message::Binary(bytes.into()))
            .await
            .map_err(|e| NetError::Ws(e.to_string()))
    }

    pub async fn recv(&mut self) -> Result<ServerMsg, NetError> {
        loop {
            match self.ws.next().await {
                None => return Err(NetError::Closed),
                Some(Err(e)) => return Err(NetError::Ws(e.to_string())),
                Some(Ok(Message::Binary(b))) => {
                    return ServerMsg::decode(b.as_ref())
                        .map_err(|e| NetError::Protocol(e.to_string()));
                }
                Some(Ok(Message::Close(_))) => return Err(NetError::Closed),
                Some(Ok(_)) => continue,
            }
        }
    }
}
