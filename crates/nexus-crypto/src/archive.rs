//! Шифрование хранимых данных (03-e2ee-identity.md §4, §7.1):
//! * архив истории ЛС — запись шифруется ключом архива (AAK, из фразы), XChaCha20-Poly1305 со
//!   случайным nonce; AAD связывает запись с беседой и сообщением (нельзя подменить местами);
//! * вложения — случайный ключ на файл, конструкция STREAM (RustCrypto `EncryptorBE32`) частями
//!   по 64 КиБ: защищает от обрезки, перестановки и подмены частей. Ключ вложения передаётся
//!   внутри E2EE-сообщения, сервер его не знает.

use chacha20poly1305::aead::stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::identity::ArchiveKey;

const VERSION: u8 = 1;
pub const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SealError {
    #[error("повреждённые или чужие данные")]
    Corrupt,
    #[error("неизвестная версия формата")]
    Version,
}

fn subkey(aak: &ArchiveKey, label: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, &aak.0);
    let mut k = Zeroizing::new([0u8; 32]);
    hk.expand(label, k.as_mut()).expect("hkdf");
    k
}

fn aad(conversation: &[u8], message_id: &[u8]) -> Vec<u8> {
    let mut a = vec![VERSION];
    a.extend_from_slice(&(conversation.len() as u32).to_be_bytes());
    a.extend_from_slice(conversation);
    a.extend_from_slice(message_id);
    a
}

/// Запись архива: `версия(1) || nonce(24) || шифртекст+тег`.
pub fn seal_archive(
    aak: &ArchiveKey,
    conversation: &[u8],
    message_id: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let key = subkey(aak, b"nexus/v1/archive-entry");
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let mut nonce = [0u8; 24];
    rand::rng().fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad(conversation, message_id),
            },
        )
        .expect("encrypt");
    let mut out = Vec::with_capacity(1 + 24 + ct.len());
    out.push(VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

pub fn open_archive(
    aak: &ArchiveKey,
    conversation: &[u8],
    message_id: &[u8],
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    if blob.len() < 1 + 24 + TAG {
        return Err(SealError::Corrupt);
    }
    if blob[0] != VERSION {
        return Err(SealError::Version);
    }
    let key = subkey(aak, b"nexus/v1/archive-entry");
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    cipher
        .decrypt(
            XNonce::from_slice(&blob[1..25]),
            Payload {
                msg: &blob[25..],
                aad: &aad(conversation, message_id),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| SealError::Corrupt)
}

/// Ключ одного вложения (случайный).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AttachmentKey(pub [u8; 32]);

impl AttachmentKey {
    pub fn generate() -> Self {
        let mut k = [0u8; 32];
        rand::rng().fill_bytes(&mut k);
        Self(k)
    }
}

/// Шифрование файла: `версия(1) || префикс nonce(19) || части по 64 КиБ (+16 байт тега каждая)`.
pub fn encrypt_attachment(key: &AttachmentKey, data: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new((&key.0).into());
    let mut prefix = [0u8; 19];
    rand::rng().fill_bytes(&mut prefix);
    let mut enc = EncryptorBE32::from_aead(cipher, (&prefix).into());
    let mut out = Vec::with_capacity(20 + data.len() + (data.len() / CHUNK + 1) * TAG);
    out.push(VERSION);
    out.extend_from_slice(&prefix);
    let mut chunks = data.chunks(CHUNK).peekable();
    if chunks.peek().is_none() {
        out.extend(enc.encrypt_last(&[][..]).expect("encrypt"));
        return out;
    }
    while let Some(c) = chunks.next() {
        if chunks.peek().is_some() {
            out.extend(enc.encrypt_next(c).expect("encrypt"));
        } else {
            out.extend(enc.encrypt_last(c).expect("encrypt"));
            break;
        }
    }
    out
}

pub fn decrypt_attachment(key: &AttachmentKey, blob: &[u8]) -> Result<Vec<u8>, SealError> {
    if blob.len() < 20 + TAG {
        return Err(SealError::Corrupt);
    }
    if blob[0] != VERSION {
        return Err(SealError::Version);
    }
    let cipher = XChaCha20Poly1305::new((&key.0).into());
    let prefix: [u8; 19] = blob[1..20].try_into().unwrap();
    let mut dec = DecryptorBE32::from_aead(cipher, (&prefix).into());
    let body = &blob[20..];
    let mut out = Vec::with_capacity(body.len());
    let mut chunks = body.chunks(CHUNK + TAG).peekable();
    while let Some(c) = chunks.next() {
        if chunks.peek().is_some() {
            out.extend(dec.decrypt_next(c).map_err(|_| SealError::Corrupt)?);
        } else {
            out.extend(dec.decrypt_last(c).map_err(|_| SealError::Corrupt)?);
            return Ok(out);
        }
    }
    Err(SealError::Corrupt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::RecoveryPhrase;

    #[test]
    fn archive_roundtrip_and_binding() {
        let k = RecoveryPhrase::generate().derive().archive;
        let blob = seal_archive(&k, b"dm:alice:bob", b"msg-1", "привет".as_bytes());
        assert_eq!(
            open_archive(&k, b"dm:alice:bob", b"msg-1", &blob)
                .unwrap()
                .as_slice(),
            "привет".as_bytes()
        );
        // Запись нельзя «переложить» в другую беседу или под другой id.
        assert_eq!(
            open_archive(&k, b"dm:alice:eve", b"msg-1", &blob).err(),
            Some(SealError::Corrupt)
        );
        assert_eq!(
            open_archive(&k, b"dm:alice:bob", b"msg-2", &blob).err(),
            Some(SealError::Corrupt)
        );
        // Чужой ключ (другая фраза) не подходит.
        let other = RecoveryPhrase::generate().derive().archive;
        assert_eq!(
            open_archive(&other, b"dm:alice:bob", b"msg-1", &blob).err(),
            Some(SealError::Corrupt)
        );
        // Тот же ключ, восстановленный из той же фразы, — подходит (новое устройство).
        let p = RecoveryPhrase::generate();
        let b2 = seal_archive(&p.derive().archive, b"c", b"m", b"x");
        let restored = RecoveryPhrase::parse(&p.words().join(" "))
            .unwrap()
            .derive()
            .archive;
        assert_eq!(
            open_archive(&restored, b"c", b"m", &b2).unwrap().as_slice(),
            b"x"
        );
        // Случайный nonce: одинаковый текст даёт разный шифртекст.
        assert_ne!(
            seal_archive(&k, b"c", b"m", b"x"),
            seal_archive(&k, b"c", b"m", b"x")
        );
    }

    #[test]
    fn attachment_roundtrip_and_tamper() {
        let key = AttachmentKey::generate();
        for len in [0usize, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 777] {
            let data: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
            let blob = encrypt_attachment(&key, &data);
            assert_eq!(decrypt_attachment(&key, &blob).unwrap(), data, "len {len}");
        }
        let data = vec![7u8; 3 * CHUNK];
        let blob = encrypt_attachment(&key, &data);
        // Обрезка последней части — обнаруживается.
        let truncated = &blob[..blob.len() - (CHUNK + TAG)];
        assert_eq!(
            decrypt_attachment(&key, truncated).err(),
            Some(SealError::Corrupt)
        );
        // Перестановка частей — обнаруживается.
        let mut swapped = blob.clone();
        let (a, b) = (20, 20 + CHUNK + TAG);
        let first: Vec<u8> = swapped[a..b].to_vec();
        let second: Vec<u8> = swapped[b..b + CHUNK + TAG].to_vec();
        swapped[a..b].copy_from_slice(&second);
        swapped[b..b + CHUNK + TAG].copy_from_slice(&first);
        assert_eq!(
            decrypt_attachment(&key, &swapped).err(),
            Some(SealError::Corrupt)
        );
        // Изменение байта и чужой ключ.
        let mut flipped = blob.clone();
        flipped[100] ^= 1;
        assert!(decrypt_attachment(&key, &flipped).is_err());
        assert!(decrypt_attachment(&AttachmentKey::generate(), &blob).is_err());
    }
}
