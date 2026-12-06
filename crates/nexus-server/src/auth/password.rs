//! Пароли: политика и Argon2id с ограничением одновременных хешей (RAM и CPU 1 vCPU).

use std::sync::Arc;

use argon2::password_hash::{
    PasswordHash, PasswordHasher, PasswordVerifier, SaltString, rand_core::OsRng,
};
use argon2::{Algorithm, Argon2, Params, Version};
use tokio::sync::Semaphore;

use crate::config::Auth;

/// Самые частые пароли (выдержка) — отклоняются при регистрации и смене пароля.
const COMMON: &[&str] = &[
    "12345678",
    "123456789",
    "1234567890",
    "password",
    "password1",
    "qwertyui",
    "qwerty123",
    "11111111",
    "00000000",
    "87654321",
    "iloveyou",
    "1q2w3e4r",
    "1qaz2wsx",
    "qwertyuiop",
    "abcd1234",
    "abc12345",
    "zaq12wsx",
    "passw0rd",
    "sunshine",
    "princess",
    "football",
    "baseball",
    "dragon123",
    "superman",
    "letmein1",
    "welcome1",
    "admin123",
    "123123123",
    "12341234",
    "11223344",
    "asdfghjk",
    "zxcvbnm1",
    "q1w2e3r4",
    "123qweasd",
    "qazwsxedc",
    "nexus123",
];

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PasswordPolicyError {
    #[error("пароль короче 8 символов")]
    TooShort,
    #[error("пароль длиннее 128 символов")]
    TooLong,
    #[error("слишком распространённый пароль")]
    Common,
}

pub fn check_policy(password: &str, username: &str) -> Result<(), PasswordPolicyError> {
    let n = password.chars().count();
    if n < 8 {
        return Err(PasswordPolicyError::TooShort);
    }
    if n > 128 {
        return Err(PasswordPolicyError::TooLong);
    }
    let lower = password.to_lowercase();
    if COMMON.contains(&lower.as_str()) || lower == username.to_lowercase() {
        return Err(PasswordPolicyError::Common);
    }
    Ok(())
}

#[derive(Clone)]
pub struct PasswordHasherPool {
    argon: Arc<Argon2<'static>>,
    permits: Arc<Semaphore>,
}

impl PasswordHasherPool {
    pub fn new(cfg: &Auth) -> Self {
        let params =
            Params::new(cfg.argon2_m_kib, cfg.argon2_t, cfg.argon2_p, None).expect("argon2 params");
        Self {
            argon: Arc::new(Argon2::new(Algorithm::Argon2id, Version::V0x13, params)),
            permits: Arc::new(Semaphore::new(cfg.argon2_concurrency)),
        }
    }

    pub async fn hash(&self, password: String) -> String {
        let _permit = self.permits.acquire().await.expect("semaphore");
        let argon = self.argon.clone();
        tokio::task::spawn_blocking(move || {
            let salt = SaltString::generate(&mut OsRng);
            argon
                .hash_password(password.as_bytes(), &salt)
                .expect("argon2 hash")
                .to_string()
        })
        .await
        .expect("hash task")
    }

    /// Проверка за постоянное время (внутри argon2). Неверный формат хеша → false.
    pub async fn verify(&self, password: String, hash: String) -> bool {
        let _permit = self.permits.acquire().await.expect("semaphore");
        let argon = self.argon.clone();
        tokio::task::spawn_blocking(move || match PasswordHash::new(&hash) {
            Ok(h) => argon.verify_password(password.as_bytes(), &h).is_ok(),
            Err(_) => false,
        })
        .await
        .unwrap_or(false)
    }

    /// Фиктивная проверка для несуществующего аккаунта: одинаковое время ответа.
    pub async fn burn(&self) {
        let _ = self.hash("timing-equalizer".into()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy() {
        assert_eq!(
            check_policy("short", "bob"),
            Err(PasswordPolicyError::TooShort)
        );
        assert_eq!(
            check_policy("password1", "bob"),
            Err(PasswordPolicyError::Common)
        );
        assert_eq!(
            check_policy("bobbybob", "BobbyBob"),
            Err(PasswordPolicyError::Common)
        );
        assert!(check_policy("correct horse battery", "bob").is_ok());
        assert!(check_policy("пароль-на-русском", "bob").is_ok());
    }

    #[tokio::test]
    async fn hash_and_verify() {
        let p = PasswordHasherPool::new(&Auth::default());
        let h = p.hash("correct horse".into()).await;
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(p.verify("correct horse".into(), h.clone()).await);
        assert!(!p.verify("wrong".into(), h).await);
    }
}
