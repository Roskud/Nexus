//! Устройства аккаунта (03-e2ee-identity.md §3–4):
//! * сертификат устройства — подпись ключом аккаунта (AIK) над ключом устройства и MLS-ключом.
//!   Собеседники доверяют только устройствам с действительным сертификатом, поэтому сервер не может
//!   незаметно добавить «своё» устройство в переписку;
//! * код подключения из 6 слов — сверка ключей нового устройства со старым;
//! * подписи, которые проверяет сервер: вход по сессии и сброс пароля по фразе.

use bip39::Language;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

pub const CERT_CONTEXT: &[u8] = b"nexus-device-cert-v1";
/// Совпадает с `nexus_server::auth::AUTH_CONTEXT`.
pub const AUTH_CONTEXT: &[u8] = b"nexus-auth-v1";
/// Совпадает с `nexus_server::auth::RESET_CONTEXT`.
pub const RESET_CONTEXT: &[u8] = b"nexus-password-reset-v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CertError {
    #[error("некорректный ключ")]
    BadKey,
    #[error("подпись сертификата устройства недействительна")]
    BadSignature,
    #[error("сертификат выдан другим аккаунтом")]
    WrongAccount,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCert {
    pub account_key: [u8; 32],
    pub device_key: [u8; 32],
    /// Публичный ключ подписи MLS этого устройства.
    pub mls_signature_key: Vec<u8>,
    pub device_name: String,
    pub issued_at: i64,
    pub signature: [u8; 64],
}

fn put(buf: &mut Vec<u8>, field: &[u8]) {
    buf.extend_from_slice(&(field.len() as u32).to_be_bytes());
    buf.extend_from_slice(field);
}

impl DeviceCert {
    /// Каноническое представление для подписи (поля с длиной — без неоднозначности склейки).
    fn tbs(
        account_key: &[u8; 32],
        device_key: &[u8; 32],
        mls: &[u8],
        name: &str,
        issued_at: i64,
    ) -> Vec<u8> {
        let mut b = CERT_CONTEXT.to_vec();
        put(&mut b, account_key);
        put(&mut b, device_key);
        put(&mut b, mls);
        put(&mut b, name.as_bytes());
        b.extend_from_slice(&issued_at.to_be_bytes());
        b
    }

    /// Выпуск сертификата ключом аккаунта (на устройстве, где есть AIK, или после ввода фразы).
    pub fn issue(
        account: &SigningKey,
        device_key: [u8; 32],
        mls_signature_key: Vec<u8>,
        device_name: &str,
        issued_at: i64,
    ) -> Self {
        let account_key = account.verifying_key().to_bytes();
        let sig = account.sign(&Self::tbs(
            &account_key,
            &device_key,
            &mls_signature_key,
            device_name,
            issued_at,
        ));
        Self {
            account_key,
            device_key,
            mls_signature_key,
            device_name: device_name.into(),
            issued_at,
            signature: sig.to_bytes(),
        }
    }

    /// Двоичное представление (хранение на сервере, передача собеседникам).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = vec![1u8];
        put(&mut b, &self.account_key);
        put(&mut b, &self.device_key);
        put(&mut b, &self.mls_signature_key);
        put(&mut b, self.device_name.as_bytes());
        b.extend_from_slice(&self.issued_at.to_be_bytes());
        b.extend_from_slice(&self.signature);
        b
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, CertError> {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8], CertError> {
            if b.len() < n {
                return Err(CertError::BadKey);
            }
            let (h, t) = b.split_at(n);
            *b = t;
            Ok(h)
        }
        fn field<'a>(b: &mut &'a [u8]) -> Result<&'a [u8], CertError> {
            let n = u32::from_be_bytes(take(b, 4)?.try_into().unwrap()) as usize;
            if n > 4096 {
                return Err(CertError::BadKey);
            }
            take(b, n)
        }
        let mut b = b;
        if take(&mut b, 1)? != [1u8] {
            return Err(CertError::BadKey);
        }
        let account_key: [u8; 32] = field(&mut b)?.try_into().map_err(|_| CertError::BadKey)?;
        let device_key: [u8; 32] = field(&mut b)?.try_into().map_err(|_| CertError::BadKey)?;
        let mls_signature_key = field(&mut b)?.to_vec();
        let device_name =
            String::from_utf8(field(&mut b)?.to_vec()).map_err(|_| CertError::BadKey)?;
        let issued_at = i64::from_be_bytes(take(&mut b, 8)?.try_into().unwrap());
        let signature: [u8; 64] = take(&mut b, 64)?.try_into().unwrap();
        if !b.is_empty() {
            return Err(CertError::BadKey);
        }
        Ok(Self {
            account_key,
            device_key,
            mls_signature_key,
            device_name,
            issued_at,
            signature,
        })
    }

    /// Проверка: подписан ключом ожидаемого аккаунта.
    pub fn verify(&self, expected_account: &[u8; 32]) -> Result<(), CertError> {
        if &self.account_key != expected_account {
            return Err(CertError::WrongAccount);
        }
        let vk = VerifyingKey::from_bytes(&self.account_key).map_err(|_| CertError::BadKey)?;
        let tbs = Self::tbs(
            &self.account_key,
            &self.device_key,
            &self.mls_signature_key,
            &self.device_name,
            self.issued_at,
        );
        vk.verify_strict(&tbs, &Signature::from_bytes(&self.signature))
            .map_err(|_| CertError::BadSignature)
    }
}

/// Код подключения нового устройства: 6 слов из SHA-256 ключей устройства (66 бит).
/// Новое устройство показывает код, старое — тоже; пользователь сравнивает. В код входит и
/// одноразовый HPKE-ключ, под который старое устройство зашифрует ключи аккаунта, — поэтому
/// сервер не может незаметно подменить ни ключ устройства, ни ключ шифрования.
pub fn link_code(
    device_key: &[u8; 32],
    mls_signature_key: &[u8],
    hpke_public: &[u8],
) -> [String; 6] {
    let mut h = Sha256::new();
    h.update(b"nexus-link-code-v1");
    for part in [&device_key[..], mls_signature_key, hpke_public] {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    let d = h.finalize();
    let list = Language::English.word_list();
    let bits = u128::from_be_bytes(d[..16].try_into().unwrap());
    std::array::from_fn(|i| list[((bits >> (128 - 11 * (i + 1))) & 0x7FF) as usize].to_string())
}

/// Подпись ключом устройства для входа по сессии: `AUTH_CONTEXT || nonce`.
pub fn sign_auth(device: &SigningKey, nonce: &[u8]) -> [u8; 64] {
    let mut m = AUTH_CONTEXT.to_vec();
    m.extend_from_slice(nonce);
    device.sign(&m).to_bytes()
}

/// Сообщение сброса пароля (совпадает с `nexus_server::auth::reset_message`).
pub fn reset_message(username: &str, ts: i64, new_password: &str) -> Vec<u8> {
    let mut m = RESET_CONTEXT.to_vec();
    m.extend_from_slice(username.to_lowercase().as_bytes());
    m.push(0);
    m.extend_from_slice(&ts.to_be_bytes());
    m.extend_from_slice(&Sha256::digest(new_password.as_bytes()));
    m
}

/// Подпись сброса пароля ключом восстановления (ARK), выведенным из фразы.
pub fn sign_reset(recovery: &SigningKey, username: &str, ts: i64, new_password: &str) -> [u8; 64] {
    recovery
        .sign(&reset_message(username, ts, new_password))
        .to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::RecoveryPhrase;

    fn key(b: u8) -> SigningKey {
        SigningKey::from_bytes(&[b; 32])
    }

    #[test]
    fn certificate_issue_and_verify() {
        let keys = RecoveryPhrase::generate().derive();
        let dev = key(1).verifying_key().to_bytes();
        let cert = DeviceCert::issue(&keys.account, dev, vec![9; 32], "Ноутбук", 1_800_000_000);
        cert.verify(&keys.account_public()).unwrap();
        // Сериализация без потерь; мусор не разбирается.
        assert_eq!(DeviceCert::from_bytes(&cert.to_bytes()).unwrap(), cert);
        assert!(DeviceCert::from_bytes(&cert.to_bytes()[..50]).is_err());
        assert!(DeviceCert::from_bytes(&[]).is_err());
        // Другой аккаунт.
        let other = RecoveryPhrase::generate().derive();
        assert_eq!(
            cert.verify(&other.account_public()),
            Err(CertError::WrongAccount)
        );
        // Подделка любого поля ломает подпись.
        for tamper in 0..4 {
            let mut c = cert.clone();
            match tamper {
                0 => c.device_key[0] ^= 1,
                1 => c.mls_signature_key.push(0),
                2 => c.device_name.push('!'),
                _ => c.issued_at += 1,
            }
            assert_eq!(
                c.verify(&keys.account_public()),
                Err(CertError::BadSignature)
            );
        }
        // Сервер (без AIK) не может выпустить сертификат от имени аккаунта.
        let forged = DeviceCert::issue(&key(7), dev, vec![], "сервер", 0);
        let mut forged = forged;
        forged.account_key = keys.account_public();
        assert_eq!(
            forged.verify(&keys.account_public()),
            Err(CertError::BadSignature)
        );
    }

    #[test]
    fn link_code_is_deterministic_and_key_bound() {
        let d = key(2).verifying_key().to_bytes();
        let a = link_code(&d, b"mls", b"hpke");
        assert_eq!(a, link_code(&d, b"mls", b"hpke"));
        assert_ne!(a, link_code(&d, b"mls2", b"hpke"));
        assert_ne!(a, link_code(&d, b"mls", b"hpke2"));
        assert!(
            a.iter()
                .all(|w| Language::English.word_list().contains(&w.as_str()))
        );
    }
}
