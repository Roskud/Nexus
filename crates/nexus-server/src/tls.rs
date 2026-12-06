//! TLS 1.3 без публичного УЦ: самоподписанный ключ сервера + закреплённый отпечаток SPKI в клиенте
//! (00-architecture §2.3). Домен не нужен.

use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use tokio_rustls::TlsAcceptor;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("cannot read {0}: {1}")]
    Read(String, std::io::Error),
    #[error("bad PEM: {0}")]
    Pem(String),
    #[error("tls: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("certificate: {0}")]
    Cert(String),
}

/// Сгенерированная пара для `nexus-admin init`.
pub struct Generated {
    pub cert_pem: String,
    pub key_pem: String,
    /// SHA-256 от SubjectPublicKeyInfo — то, что закрепляется в клиенте.
    pub spki_sha256: [u8; 32],
}

pub fn generate_self_signed() -> Result<Generated, TlsError> {
    let ck = rcgen::generate_simple_self_signed(vec!["nexus-server".to_string()])
        .map_err(|e| TlsError::Cert(e.to_string()))?;
    let spki_sha256 = spki_pin(ck.cert.der())?;
    Ok(Generated {
        cert_pem: ck.cert.pem(),
        key_pem: ck.signing_key.serialize_pem(),
        spki_sha256,
    })
}

/// Отпечаток SPKI сертификата (DER).
pub fn spki_pin(cert_der: &[u8]) -> Result<[u8; 32], TlsError> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(cert_der).map_err(|e| TlsError::Cert(e.to_string()))?;
    Ok(Sha256::digest(cert.public_key().raw).into())
}

/// Отпечаток SPKI первого сертификата из PEM.
pub fn pin_from_pem(cert_pem: &[u8]) -> Result<[u8; 32], TlsError> {
    let der = CertificateDer::pem_slice_iter(cert_pem)
        .next()
        .ok_or_else(|| TlsError::Pem("no certificate".into()))?
        .map_err(|e| TlsError::Pem(e.to_string()))?;
    spki_pin(&der)
}

pub fn acceptor_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(TlsAcceptor, [u8; 32]), TlsError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| TlsError::Pem(e.to_string()))?;
    let first = certs
        .first()
        .ok_or_else(|| TlsError::Pem("no certificate".into()))?;
    let pin = spki_pin(first)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| TlsError::Pem(e.to_string()))?;
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
    Ok((TlsAcceptor::from(Arc::new(cfg)), pin))
}

pub fn load_acceptor(cert: &Path, key: &Path) -> Result<(TlsAcceptor, [u8; 32]), TlsError> {
    let c = std::fs::read(cert).map_err(|e| TlsError::Read(cert.display().to_string(), e))?;
    let k = std::fs::read(key).map_err(|e| TlsError::Read(key.display().to_string(), e))?;
    acceptor_from_pem(&c, &k)
}
