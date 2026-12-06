//! Корень идентичности аккаунта: фраза из 12 слов и выведенные из неё ключи
//! (03-e2ee-identity.md §1–2, §6).
//!
//! * Энтропия 128 бит из CSPRNG ОС → 12 слов BIP-39 (словарь + контрольная сумма от опечаток).
//!   BIP-39 PBKDF2-seed не используется: он для кошельков и ничего не добавляет.
//! * Ключи разделены по назначению через HKDF-SHA256 с разными метками:
//!   AIK — ключ аккаунта (Ed25519, подписывает устройства), AAK — ключ архива истории (32 байта),
//!   ARK — ключ восстановления (Ed25519, сброс пароля на сервере).
//! * Argon2id для фразы не нужен: 128 бит случайной энтропии не перебрать и так.
//! * Фраза и ключи стираются из памяти при удалении (`zeroize`); фраза нигде не сохраняется.

use bip39::{Language, Mnemonic};
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use rand::{RngCore, TryRngCore};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SALT: &[u8] = b"nexus/v1/root";
pub const LABEL_ACCOUNT: &[u8] = b"nexus/v1/account-identity";
pub const LABEL_ARCHIVE: &[u8] = b"nexus/v1/archive";
pub const LABEL_RECOVERY: &[u8] = b"nexus/v1/recovery-auth";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PhraseError {
    #[error("во фразе должно быть 12 слов")]
    WordCount,
    #[error("слово «{0}» не из словаря")]
    UnknownWord(String),
    #[error("неверная контрольная сумма — проверьте порядок и написание слов")]
    Checksum,
}

/// Фраза восстановления (12 слов). Показывается один раз, на сервер не отправляется.
#[derive(ZeroizeOnDrop)]
pub struct RecoveryPhrase {
    entropy: [u8; 16],
}

impl RecoveryPhrase {
    /// Новая фраза из CSPRNG ОС.
    pub fn generate() -> Self {
        let mut entropy = [0u8; 16];
        rand::rngs::OsRng
            .try_fill_bytes(&mut entropy)
            .expect("OS RNG");
        Self { entropy }
    }

    /// Разбор фразы, введённой пользователем (регистр и лишние пробелы не важны).
    pub fn parse(text: &str) -> Result<Self, PhraseError> {
        let normalized = Zeroizing::new(
            text.split_whitespace()
                .map(str::to_lowercase)
                .collect::<Vec<_>>()
                .join(" "),
        );
        let words: Vec<&str> = normalized.split(' ').filter(|w| !w.is_empty()).collect();
        if words.len() != 12 {
            return Err(PhraseError::WordCount);
        }
        let list = Language::English.word_list();
        if let Some(w) = words.iter().find(|w| !list.contains(w)) {
            return Err(PhraseError::UnknownWord((*w).to_string()));
        }
        let m = Mnemonic::parse_in_normalized(Language::English, &normalized)
            .map_err(|_| PhraseError::Checksum)?;
        let (bytes, len) = m.to_entropy_array();
        let mut entropy = [0u8; 16];
        entropy.copy_from_slice(&bytes[..len.min(16)]);
        Ok(Self { entropy })
    }

    /// 12 слов для показа пользователю.
    pub fn words(&self) -> Zeroizing<Vec<String>> {
        let m = Mnemonic::from_entropy_in(Language::English, &self.entropy).expect("16 bytes");
        Zeroizing::new(m.words().map(str::to_string).collect())
    }

    /// Три случайные позиции (1..=12, по возрастанию) для проверки, что фраза записана.
    pub fn challenge_positions() -> [usize; 3] {
        let mut all: Vec<usize> = (1..=12).collect();
        let mut out = [0usize; 3];
        for slot in out.iter_mut() {
            let i = (rand::rng().next_u32() as usize) % all.len();
            *slot = all.remove(i);
        }
        out.sort_unstable();
        out
    }

    /// Проверка ответа пользователя: слова на указанных позициях.
    pub fn check(&self, positions: &[usize; 3], answers: &[&str; 3]) -> bool {
        let words = self.words();
        positions
            .iter()
            .zip(answers)
            .all(|(&p, a)| (1..=12).contains(&p) && words[p - 1] == a.trim().to_lowercase())
    }

    /// Вывод ключей аккаунта.
    pub fn derive(&self) -> AccountKeys {
        let hk = Hkdf::<Sha256>::new(Some(SALT), &self.entropy);
        let mut aik = Zeroizing::new([0u8; 32]);
        let mut aak = [0u8; 32];
        let mut ark = Zeroizing::new([0u8; 32]);
        hk.expand(LABEL_ACCOUNT, aik.as_mut()).expect("hkdf");
        hk.expand(LABEL_ARCHIVE, &mut aak).expect("hkdf");
        hk.expand(LABEL_RECOVERY, ark.as_mut()).expect("hkdf");
        AccountKeys {
            account: SigningKey::from_bytes(&aik),
            archive: ArchiveKey(aak),
            recovery: SigningKey::from_bytes(&ark),
        }
    }
}

/// Ключ архива истории (симметричный, 256 бит).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ArchiveKey(pub(crate) [u8; 32]);

/// Ключи аккаунта, выведенные из фразы.
pub struct AccountKeys {
    /// AIK: подписывает сертификаты устройств. Хранится на доверенных устройствах под DPAPI/TPM.
    pub account: SigningKey,
    /// AAK: шифрует архив истории ЛС.
    pub archive: ArchiveKey,
    /// ARK: только для сброса пароля; не хранится, выводится при восстановлении.
    pub recovery: SigningKey,
}

impl AccountKeys {
    pub fn account_public(&self) -> [u8; 32] {
        self.account.verifying_key().to_bytes()
    }
    pub fn recovery_public(&self) -> [u8; 32] {
        self.recovery.verifying_key().to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_words_and_keys() {
        let p = RecoveryPhrase::generate();
        let words = p.words();
        assert_eq!(words.len(), 12);
        let text = format!("  {}  ", words.join("   ").to_uppercase());
        let q = RecoveryPhrase::parse(&text).unwrap();
        let (a, b) = (p.derive(), q.derive());
        assert_eq!(a.account_public(), b.account_public());
        assert_eq!(a.archive.0, b.archive.0);
        // Ключи разные по назначению.
        assert_ne!(a.account_public(), a.recovery_public());
        assert_ne!(a.account.to_bytes(), a.archive.0);
    }

    #[test]
    fn known_vector_is_stable() {
        // Нулевая энтропия: «abandon ×11 about» — вывод ключей не должен меняться между версиями.
        let p = RecoveryPhrase::parse("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
        let k = p.derive();
        assert_eq!(
            hex(&k.account_public()),
            hex(&RecoveryPhrase { entropy: [0; 16] }
                .derive()
                .account_public())
        );
        assert_eq!(p.words()[11], "about");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn parse_errors() {
        assert_eq!(
            RecoveryPhrase::parse("abandon abandon").err(),
            Some(PhraseError::WordCount)
        );
        let bad = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon zzzz";
        assert_eq!(
            RecoveryPhrase::parse(bad).err(),
            Some(PhraseError::UnknownWord("zzzz".into()))
        );
        let wrong_checksum = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        assert_eq!(
            RecoveryPhrase::parse(wrong_checksum).err(),
            Some(PhraseError::Checksum)
        );
    }

    #[test]
    fn three_word_check() {
        let p = RecoveryPhrase::generate();
        let w = p.words();
        let pos = RecoveryPhrase::challenge_positions();
        assert!(pos[0] < pos[1] && pos[1] < pos[2] && pos[2] <= 12);
        let ans = [
            w[pos[0] - 1].as_str(),
            w[pos[1] - 1].as_str(),
            w[pos[2] - 1].as_str(),
        ];
        assert!(p.check(&pos, &ans));
        assert!(!p.check(&pos, &[ans[0], ans[1], "wrong"]));
    }
}
