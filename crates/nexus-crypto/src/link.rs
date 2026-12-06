//! Подключение нового устройства к аккаунту (03-e2ee-identity.md §4, способ 1):
//!
//! 1. Новое устройство (вошло паролем, E2EE-доступа ещё нет) создаёт одноразовую пару HPKE и
//!    отправляет через сервер запрос: ключ устройства, MLS-ключ, HPKE-ключ, имя.
//! 2. Оба устройства показывают код из 6 слов (`device::link_code`), пользователь сравнивает.
//! 3. Старое устройство выпускает сертификат нового (подпись ключом аккаунта) и шифрует
//!    ключ аккаунта (AIK) и ключ архива (AAK) под HPKE-ключ нового устройства (RFC 9180,
//!    X25519 + HKDF-SHA256 + ChaCha20-Poly1305). Сервер пересылает, но прочитать не может.
//! 4. Новое устройство расшифровывает и проверяет, что сертификат подписан именно полученным
//!    ключом аккаунта и выдан именно ему.
//!
//! Способ 2 — ввод фразы на новом устройстве — это `identity::RecoveryPhrase::parse`.

use ed25519_dalek::SigningKey;
use hpke_rs::{Hpke, HpkeKeyPair, HpkePublicKey, Mode};
use hpke_rs_crypto::types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
use hpke_rs_rust_crypto::HpkeRustCrypto;
use zeroize::Zeroizing;

use crate::device::{DeviceCert, link_code};
use crate::identity::ArchiveKey;

const INFO: &[u8] = b"nexus-link-v1";

fn hpke() -> Hpke<HpkeRustCrypto> {
    Hpke::new(
        Mode::Base,
        KemAlgorithm::DhKem25519,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::ChaCha20Poly1305,
    )
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LinkError {
    #[error("не удалось расшифровать ключи — запрос предназначен другому устройству или повреждён")]
    Decrypt,
    #[error("сертификат не подходит к этому устройству или подписан не тем ключом аккаунта")]
    Certificate,
    #[error("ошибка HPKE")]
    Hpke,
}

/// Запрос нового устройства (передаётся через сервер открыто — секретов в нём нет).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkRequest {
    pub device_key: [u8; 32],
    pub mls_signature_key: Vec<u8>,
    pub hpke_public: Vec<u8>,
    pub device_name: String,
}

fn put(b: &mut Vec<u8>, f: &[u8]) {
    b.extend_from_slice(&(f.len() as u32).to_be_bytes());
    b.extend_from_slice(f);
}

fn take<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    if b.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes(b[..4].try_into().ok()?) as usize;
    if n > 8192 || b.len() < 4 + n {
        return None;
    }
    let f = &b[4..4 + n];
    *b = &b[4 + n..];
    Some(f)
}

impl LinkRequest {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![1u8];
        put(&mut b, &self.device_key);
        put(&mut b, &self.mls_signature_key);
        put(&mut b, &self.hpke_public);
        put(&mut b, self.device_name.as_bytes());
        b
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (v, mut b) = bytes.split_first()?;
        if *v != 1 {
            return None;
        }
        let r = Self {
            device_key: take(&mut b)?.try_into().ok()?,
            mls_signature_key: take(&mut b)?.to_vec(),
            hpke_public: take(&mut b)?.to_vec(),
            device_name: String::from_utf8(take(&mut b)?.to_vec()).ok()?,
        };
        b.is_empty().then_some(r)
    }

    /// Код для сверки (старое устройство показывает его рядом с запросом).
    pub fn code(&self) -> [String; 6] {
        link_code(&self.device_key, &self.mls_signature_key, &self.hpke_public)
    }
}

/// Ответ старого устройства.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkApproval {
    pub cert: DeviceCert,
    /// Инкапсулированный ключ HPKE.
    pub enc: Vec<u8>,
    /// AIK (32) || AAK (32), зашифровано; AAD привязывает к сертификату.
    pub ciphertext: Vec<u8>,
}

impl LinkApproval {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![1u8];
        put(&mut b, &self.cert.to_bytes());
        put(&mut b, &self.enc);
        put(&mut b, &self.ciphertext);
        b
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (v, mut b) = bytes.split_first()?;
        if *v != 1 {
            return None;
        }
        let r = Self {
            cert: DeviceCert::from_bytes(take(&mut b)?).ok()?,
            enc: take(&mut b)?.to_vec(),
            ciphertext: take(&mut b)?.to_vec(),
        };
        b.is_empty().then_some(r)
    }
}

fn aad(cert: &DeviceCert) -> Vec<u8> {
    let mut a = b"nexus-link-aad-v1".to_vec();
    a.extend_from_slice(&cert.device_key);
    a.extend_from_slice(&cert.signature);
    a
}

/// Новое устройство, ожидающее подтверждения.
pub struct PendingDevice {
    device: SigningKey,
    hpke: HpkeKeyPair,
    pub mls_signature_key: Vec<u8>,
    pub device_name: String,
}

/// Результат: устройство получило ключи аккаунта и свой сертификат.
pub struct LinkedDevice {
    pub device: SigningKey,
    pub account: SigningKey,
    pub archive: ArchiveKey,
    pub cert: DeviceCert,
}

impl PendingDevice {
    pub fn new(
        device: SigningKey,
        mls_signature_key: Vec<u8>,
        device_name: &str,
    ) -> Result<Self, LinkError> {
        let hpke = hpke().generate_key_pair().map_err(|_| LinkError::Hpke)?;
        Ok(Self {
            device,
            hpke,
            mls_signature_key,
            device_name: device_name.into(),
        })
    }

    pub fn request(&self) -> LinkRequest {
        LinkRequest {
            device_key: self.device.verifying_key().to_bytes(),
            mls_signature_key: self.mls_signature_key.clone(),
            hpke_public: self.hpke.public_key().as_slice().to_vec(),
            device_name: self.device_name.clone(),
        }
    }

    pub fn code(&self) -> [String; 6] {
        self.request().code()
    }

    /// Неудачная попытка (подменённый или чужой пакет) не уничтожает ожидающее устройство.
    pub fn accept(&self, approval: &LinkApproval) -> Result<LinkedDevice, LinkError> {
        let plain = Zeroizing::new(
            hpke()
                .open(
                    &approval.enc,
                    self.hpke.private_key(),
                    INFO,
                    &aad(&approval.cert),
                    &approval.ciphertext,
                    None,
                    None,
                    None,
                )
                .map_err(|_| LinkError::Decrypt)?,
        );
        if plain.len() != 64 {
            return Err(LinkError::Decrypt);
        }
        let account = SigningKey::from_bytes(plain[..32].try_into().unwrap());
        let archive = ArchiveKey(plain[32..].try_into().unwrap());
        let cert = approval.cert.clone();
        // Сертификат подписан полученным ключом аккаунта и выдан именно этому устройству.
        cert.verify(&account.verifying_key().to_bytes())
            .map_err(|_| LinkError::Certificate)?;
        if cert.device_key != self.device.verifying_key().to_bytes()
            || cert.mls_signature_key != self.mls_signature_key
        {
            return Err(LinkError::Certificate);
        }
        Ok(LinkedDevice {
            device: self.device.clone(),
            account,
            archive,
            cert,
        })
    }
}

/// Старое устройство одобряет запрос (после того как пользователь сверил код).
pub fn approve(
    account: &SigningKey,
    archive: &ArchiveKey,
    req: &LinkRequest,
    issued_at: i64,
) -> Result<LinkApproval, LinkError> {
    let cert = DeviceCert::issue(
        account,
        req.device_key,
        req.mls_signature_key.clone(),
        &req.device_name,
        issued_at,
    );
    let mut plain = Zeroizing::new(Vec::with_capacity(64));
    plain.extend_from_slice(&account.to_bytes());
    plain.extend_from_slice(&archive.0);
    let pk = HpkePublicKey::new(req.hpke_public.clone());
    let (enc, ciphertext) = hpke()
        .seal(&pk, INFO, &aad(&cert), &plain, None, None, None)
        .map_err(|_| LinkError::Hpke)?;
    Ok(LinkApproval {
        cert,
        enc,
        ciphertext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{open_archive, seal_archive};
    use crate::identity::RecoveryPhrase;

    fn key(b: u8) -> SigningKey {
        SigningKey::from_bytes(&[b; 32])
    }

    #[test]
    fn old_device_links_new_device() {
        let keys = RecoveryPhrase::generate().derive();
        let new = PendingDevice::new(key(3), vec![5; 32], "Ноутбук").unwrap();
        let req = new.request();
        // Коды на двух экранах совпадают.
        assert_eq!(req.code(), new.code());
        assert_eq!(LinkRequest::from_bytes(&req.to_bytes()).unwrap(), req);
        let approval = approve(&keys.account, &keys.archive, &req, 1_800_000_000).unwrap();
        let approval = LinkApproval::from_bytes(&approval.to_bytes()).unwrap();
        let linked = new.accept(&approval).unwrap();
        assert_eq!(linked.account.verifying_key(), keys.account.verifying_key());
        linked.cert.verify(&keys.account_public()).unwrap();
        // Новое устройство читает архив, записанный старым.
        let blob = seal_archive(&keys.archive, b"dm:a:b", b"1", b"history");
        assert_eq!(
            open_archive(&linked.archive, b"dm:a:b", b"1", &blob)
                .unwrap()
                .as_slice(),
            b"history"
        );
    }

    #[test]
    fn server_cannot_swap_keys() {
        let keys = RecoveryPhrase::generate().derive();
        let new = PendingDevice::new(key(3), vec![5; 32], "ПК").unwrap();
        let honest = new.request();
        // Сервер подменил HPKE-ключ на свой — код на экранах разойдётся.
        let attacker = PendingDevice::new(key(9), vec![5; 32], "ПК").unwrap();
        let mut forged = honest.clone();
        forged.hpke_public = attacker.request().hpke_public;
        assert_ne!(
            forged.code(),
            honest.code(),
            "user would see different codes"
        );
        // Если пользователь всё же одобрил подменённый запрос — настоящее устройство пакет не откроет.
        let approval = approve(&keys.account, &keys.archive, &forged, 0).unwrap();
        assert_eq!(new.accept(&approval).err(), Some(LinkError::Decrypt));
    }

    #[test]
    fn tampered_approval_is_rejected() {
        let keys = RecoveryPhrase::generate().derive();
        let new = PendingDevice::new(key(4), vec![1; 32], "ПК").unwrap();
        let approval = approve(&keys.account, &keys.archive, &new.request(), 0).unwrap();
        // Подмена поля сертификата (имя) — подпись ключом аккаунта не сходится.
        let mut bad = approval.clone();
        bad.cert.device_name = "Злоумышленник".into();
        assert_eq!(new.accept(&bad).err(), Some(LinkError::Certificate));
        // Подмена подписи ломает AAD — пакет не расшифровывается.
        let mut bad = approval.clone();
        bad.cert.signature[0] ^= 1;
        assert_eq!(new.accept(&bad).err(), Some(LinkError::Decrypt));
        // Пакет, выданный для другого устройства, не подходит.
        let other = PendingDevice::new(key(6), vec![1; 32], "ПК").unwrap();
        let foreign = approve(&keys.account, &keys.archive, &other.request(), 0).unwrap();
        assert!(new.accept(&foreign).is_err());
        // После неудачных попыток настоящий пакет по-прежнему принимается.
        assert!(new.accept(&approval).is_ok());
    }
}
