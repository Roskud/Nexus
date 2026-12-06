//! Аккаунты, регистрация через Telegram, вход, сессии, Device Lock.
//! Схема — docs/architecture/03-e2ee-identity.md и 08-decisions.md §2–3.

pub mod linking;
pub mod password;
pub mod ratelimit;

use std::net::IpAddr;
use std::sync::Arc;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::Config;
use crate::db::{Db, DbError};
use password::{PasswordHasherPool, PasswordPolicyError, check_policy};
use ratelimit::{RateLimiter, subnet};

pub trait Clock: Send + Sync {
    /// Unix-время, секунды.
    fn now(&self) -> i64;
}

pub struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }
}

/// Отправка служебных сообщений пользователю (Telegram-бот). Не блокирует: реализация ставит в очередь.
pub trait Notifier: Send + Sync {
    fn telegram(&self, chat_id: i64, text: String);
}

/// Notifier, который подключается позже (бот создаётся после сервиса аккаунтов).
#[derive(Default)]
pub struct DeferredNotifier(std::sync::OnceLock<Arc<dyn Notifier>>);

impl DeferredNotifier {
    pub fn set(&self, n: Arc<dyn Notifier>) {
        let _ = self.0.set(n);
    }
}

impl Notifier for DeferredNotifier {
    fn telegram(&self, chat_id: i64, text: String) {
        match self.0.get() {
            Some(n) => n.telegram(chat_id, text),
            None => tracing::info!(chat_id, "telegram notification (bot disabled): {text}"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("имя пользователя: 3–32 символа, латиница, цифры, «_» и «.»")]
    InvalidUsername,
    #[error("имя пользователя занято")]
    UsernameTaken,
    #[error("{0}")]
    Password(#[from] PasswordPolicyError),
    #[error("слишком много попыток, попробуйте позже")]
    RateLimited,
    #[error("регистрация не найдена или истекла — начните заново")]
    DraftNotFound,
    #[error("этот Telegram уже привязан к другому аккаунту")]
    TelegramAlreadyUsed,
    #[error("сначала откройте бота и получите код")]
    CodeNotSent,
    #[error("неверный код (осталось попыток: {left})")]
    CodeInvalid { left: u32 },
    #[error("код истёк — запросите новый в боте")]
    CodeExpired,
    #[error("новый код можно запросить через {0} с")]
    CodeResendTooSoon(i64),
    #[error("регистрация не подтверждена через Telegram")]
    NotVerified,
    #[error("некорректный ключ")]
    BadKey,
    #[error("этот компьютер уже привязан к другому аккаунту")]
    DeviceBoundToOtherAccount,
    #[error("это оборудование уже привязано к другому аккаунту")]
    HardwareBoundToOtherAccount,
    #[error("неверное имя пользователя или пароль")]
    InvalidCredentials,
    #[error("вход временно заблокирован, повторите через {retry_after} с")]
    AccountLocked { retry_after: i64 },
    #[error("аккаунт ожидает одобрения администратором")]
    PendingApproval,
    #[error("сессия недействительна — войдите заново")]
    SessionInvalid,
    #[error("неверная подпись")]
    BadSignature,
    #[error(
        "это устройство ещё не подтверждено — подтвердите его со старого устройства или введите фразу"
    )]
    NotTrusted,
    #[error("устройство уже подтверждено")]
    AlreadyTrusted,
    #[error("запрос на подключение не найден или истёк")]
    LinkNotFound,
    #[error("сертификат устройства недействителен")]
    BadCertificate,
    #[error("{}", banned_text(*until, reason))]
    Banned { until: Option<i64>, reason: String },
    #[error("внутренняя ошибка")]
    Db(#[from] DbError),
}

pub type AuthResult<T> = Result<T, AuthError>;

fn banned_text(until: Option<i64>, reason: &str) -> String {
    let mut t = match until {
        Some(u) => format!("аккаунт заблокирован до {u} (unix-время)"),
        None => "аккаунт заблокирован бессрочно".to_string(),
    };
    if !reason.is_empty() {
        t.push_str(": ");
        t.push_str(reason);
    }
    t
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlg {
    Ed25519,
}

impl KeyAlg {
    fn as_str(self) -> &'static str {
        match self {
            KeyAlg::Ed25519 => "ed25519",
        }
    }
}

/// Устройство, с которого выполняется регистрация или вход.
#[derive(Clone, Debug)]
pub struct DeviceInfo {
    pub key: Vec<u8>,
    pub alg: KeyAlg,
    /// Сырой отпечаток оборудования от клиента (TPM EK или SMBIOS); сервер хранит только HMAC.
    pub hw_fingerprint: Option<Vec<u8>>,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct DraftStarted {
    pub draft_id: i64,
    pub start_token: String,
    pub deep_link: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct NewSession {
    pub account_id: i64,
    pub device_id: i64,
    /// Долгоживущий токен сессии (hex). На сервере хранится только SHA-256.
    pub token: String,
    pub new_device: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authed {
    pub account_id: i64,
    pub device_id: i64,
}

/// Ответ бота на /start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BotReply {
    Code(String),
    Error(String),
}

/// Контекст подписи при подключении: доказательство владения ключом устройства.
pub const AUTH_CONTEXT: &[u8] = b"nexus-auth-v1";
/// Контекст подписи сброса пароля ключом восстановления (ARK).
pub const RESET_CONTEXT: &[u8] = b"nexus-password-reset-v1";

fn random_hex32() -> String {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

pub fn valid_username(u: &str) -> bool {
    (3..=32).contains(&u.len())
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        && !u.starts_with('.')
}

pub struct AuthService {
    db: Db,
    cfg: Config,
    hasher: PasswordHasherPool,
    limiter: RateLimiter,
    clock: Arc<dyn Clock>,
    notifier: Arc<dyn Notifier>,
    pepper: Vec<u8>,
}

impl AuthService {
    pub fn new(
        db: Db,
        cfg: Config,
        clock: Arc<dyn Clock>,
        notifier: Arc<dyn Notifier>,
        pepper: Vec<u8>,
    ) -> Self {
        let hasher = PasswordHasherPool::new(&cfg.auth);
        Self {
            db,
            cfg,
            hasher,
            limiter: RateLimiter::new(),
            clock,
            notifier,
            pepper,
        }
    }

    fn mac(&self, label: &[u8], data: &[u8]) -> Vec<u8> {
        let mut m = Hmac::<Sha256>::new_from_slice(&self.pepper).expect("hmac key");
        m.update(label);
        m.update(data);
        m.finalize().into_bytes().to_vec()
    }

    fn hw_mac(&self, d: &DeviceInfo) -> Option<Vec<u8>> {
        d.hw_fingerprint.as_ref().map(|f| self.mac(b"hw\0", f))
    }

    fn code_mac(&self, draft_id: i64, code: &str) -> Vec<u8> {
        self.mac(b"code\0", format!("{draft_id}:{code}").as_bytes())
    }

    // ------------------------------------------------------------------ регистрация

    /// Шаг 1: логин и пароль. Создаёт черновик на `registration_draft_minutes`.
    pub async fn start_registration(
        &self,
        username: &str,
        password: &str,
        ip: IpAddr,
    ) -> AuthResult<DraftStarted> {
        if !valid_username(username) {
            return Err(AuthError::InvalidUsername);
        }
        check_policy(password, username)?;
        let now = self.clock.now();
        let l = &self.cfg.limits;
        if !self.limiter.allow(
            &format!("reg-ip:{ip}"),
            l.registrations_per_ip_hour,
            3600,
            now,
        ) || !self.limiter.allow(
            &format!("reg-net:{}", subnet(ip)),
            l.registrations_per_subnet_hour,
            3600,
            now,
        ) || !self
            .limiter
            .allow("reg-global", l.registrations_global_hour, 3600, now)
        {
            return Err(AuthError::RateLimited);
        }
        let password_hash = self.hasher.hash(password.to_string()).await;
        let token = random_hex32();
        let token_hash = sha256(token.as_bytes());
        let expires_at = now + self.cfg.auth.registration_draft_minutes as i64 * 60;
        let uname = username.to_string();
        let ip_s = ip.to_string();
        let draft_id = self
            .db
            .write(move |tx| {
                tx.execute("DELETE FROM registration_drafts WHERE expires_at <= ?1", [now])?;
                let taken: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM accounts WHERE username = ?1) OR EXISTS(SELECT 1 FROM registration_drafts WHERE username = ?1)",
                    [&uname],
                    |r| r.get(0),
                )?;
                if taken {
                    return Err(DbError::App("taken".into()));
                }
                tx.execute(
                    "INSERT INTO registration_drafts(username, password_hash, start_token_hash, ip, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![uname, password_hash, token_hash, ip_s, now, expires_at],
                )?;
                Ok(tx.last_insert_rowid())
            })
            .await
            .map_err(|e| match e {
                DbError::App(m) if m == "taken" => AuthError::UsernameTaken,
                e => e.into(),
            })?;
        Ok(DraftStarted {
            draft_id,
            deep_link: format!(
                "https://t.me/{}?start={}",
                self.cfg.telegram.bot_username, token
            ),
            start_token: token,
            expires_at,
        })
    }

    /// Бот получил `/start <токен>` от пользователя Telegram: выдаёт 6-значный код.
    pub async fn telegram_start(
        &self,
        start_token: &str,
        telegram_id: i64,
    ) -> AuthResult<BotReply> {
        let now = self.clock.now();
        let token_hash = sha256(start_token.as_bytes());
        let one_per_tg = self.cfg.telegram.one_account_per_telegram;
        let ttl = self.cfg.telegram.code_ttl_minutes as i64 * 60;
        let code = format!("{:06}", rand::random_range(0..1_000_000u32));
        let pepper_code = {
            // draft_id станет известен внутри транзакции; MAC считаем там же через замыкание.
            let pepper = self.pepper.clone();
            move |draft_id: i64, code: &str| {
                let mut m = Hmac::<Sha256>::new_from_slice(&pepper).unwrap();
                m.update(b"code\0");
                m.update(format!("{draft_id}:{code}").as_bytes());
                m.finalize().into_bytes().to_vec()
            }
        };
        let code_c = code.clone();
        let res = self
            .db
            .write(move |tx| {
                let draft: Option<(i64, Option<i64>)> = tx
                    .query_row(
                        "SELECT id, code_sent_at FROM registration_drafts WHERE start_token_hash = ?1 AND expires_at > ?2",
                        params![token_hash, now],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                let Some((id, sent_at)) = draft else { return Ok(Err(AuthError::DraftNotFound)) };
                if let Some(t) = sent_at
                    && now - t < 60
                {
                    return Ok(Err(AuthError::CodeResendTooSoon(60 - (now - t))));
                }
                if one_per_tg {
                    let used: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM accounts WHERE telegram_id = ?1)", [telegram_id], |r| r.get(0))?;
                    if used {
                        return Ok(Err(AuthError::TelegramAlreadyUsed));
                    }
                }
                tx.execute(
                    "UPDATE registration_drafts SET telegram_id = ?1, code_hash = ?2, code_sent_at = ?3, code_expires = ?4, code_attempts = 0, verified = 0 WHERE id = ?5",
                    params![telegram_id, pepper_code(id, &code_c), now, now + ttl, id],
                )?;
                Ok(Ok(()))
            })
            .await?;
        match res {
            Ok(()) => Ok(BotReply::Code(code)),
            Err(e) => Ok(BotReply::Error(e.to_string())),
        }
    }

    /// Шаг 2: пользователь вводит код в окне регистрации.
    pub async fn verify_code(
        &self,
        draft_id: i64,
        start_token: &str,
        code: &str,
    ) -> AuthResult<()> {
        let now = self.clock.now();
        let token_hash = sha256(start_token.as_bytes());
        let max = self.cfg.telegram.code_attempts;
        let expected_try = self.code_mac(draft_id, code.trim());
        self.db
            .write(move |tx| {
                let row: Option<(Option<Vec<u8>>, Option<i64>, u32)> = tx
                    .query_row(
                        "SELECT code_hash, code_expires, code_attempts FROM registration_drafts WHERE id = ?1 AND start_token_hash = ?2 AND expires_at > ?3",
                        params![draft_id, token_hash, now],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let Some((hash, expires, attempts)) = row else { return Ok(Err(AuthError::DraftNotFound)) };
                let (Some(hash), Some(expires)) = (hash, expires) else { return Ok(Err(AuthError::CodeNotSent)) };
                if attempts >= max {
                    return Ok(Err(AuthError::CodeInvalid { left: 0 }));
                }
                if now > expires {
                    return Ok(Err(AuthError::CodeExpired));
                }
                if bool::from(hash.ct_eq(&expected_try)) {
                    tx.execute("UPDATE registration_drafts SET verified = 1 WHERE id = ?1", [draft_id])?;
                    Ok(Ok(()))
                } else {
                    tx.execute("UPDATE registration_drafts SET code_attempts = code_attempts + 1 WHERE id = ?1", [draft_id])?;
                    Ok(Err(AuthError::CodeInvalid { left: max - attempts - 1 }))
                }
            })
            .await?
    }

    /// Шаги 3–4 выполняет клиент (12 слов, проверка трёх). Затем — атомарное создание аккаунта.
    pub async fn complete_registration(
        &self,
        draft_id: i64,
        start_token: &str,
        account_key: &[u8],
        recovery_key: &[u8],
        device: DeviceInfo,
        ip: IpAddr,
    ) -> AuthResult<NewSession> {
        for k in [account_key, recovery_key, &device.key] {
            VerifyingKey::try_from(k).map_err(|_| AuthError::BadKey)?;
        }
        let now = self.clock.now();
        let token_hash = sha256(start_token.as_bytes());
        let session_token = random_hex32();
        let session_hash = sha256(session_token.as_bytes());
        let hw = self.hw_mac(&device);
        let approved = !self.cfg.auth.require_admin_approval;
        let (ak, rk) = (account_key.to_vec(), recovery_key.to_vec());
        let ip_s = ip.to_string();
        self.db
            .write(move |tx| {
                let row: Option<(String, String, Option<i64>, bool)> = tx
                    .query_row(
                        "SELECT username, password_hash, telegram_id, verified FROM registration_drafts WHERE id = ?1 AND start_token_hash = ?2 AND expires_at > ?3",
                        params![draft_id, token_hash, now],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?;
                let Some((username, pw_hash, tg, verified)) = row else { return Ok(Err(AuthError::DraftNotFound)) };
                if !verified {
                    return Ok(Err(AuthError::NotVerified));
                }
                if let Err(e) = device_lock_check(tx, None, &device.key, hw.as_deref())? {
                    return Ok(Err(e));
                }
                if let Some(e) = crate::moderation::hardware_banned(tx, &device.key, hw.as_deref(), now)? {
                    return Ok(Err(e));
                }
                tx.execute(
                    &format!("INSERT INTO accounts(id, username, password_hash, telegram_id, account_key, recovery_key, approved, created_at) VALUES ({}, ?1, ?2, ?3, ?4, ?5, ?6, ?7)", crate::db::NEXT_ACCOUNT_ID),
                    params![username, pw_hash, tg, ak, rk, approved, now],
                )?;
                let account_id = tx.last_insert_rowid();
                tx.execute(
                    &format!("INSERT INTO devices(id, account_id, device_key, key_alg, hw_fingerprint, name, trusted, created_at, last_seen) VALUES ({}, ?1, ?2, ?3, ?4, ?5, 1, ?6, ?6)", crate::db::NEXT_DEVICE_ID),
                    params![account_id, device.key, device.alg.as_str(), hw, device.name, now],
                )?;
                let device_id = tx.last_insert_rowid();
                tx.execute(
                    "INSERT INTO sessions(account_id, device_id, token_hash, created_at, last_used) VALUES (?1, ?2, ?3, ?4, ?4)",
                    params![account_id, device_id, session_hash, now],
                )?;
                tx.execute("DELETE FROM registration_drafts WHERE id = ?1", [draft_id])?;
                tx.execute(
                    "INSERT INTO login_log(account_id, device_id, ip, event, at) VALUES (?1, ?2, ?3, 'register', ?4)",
                    params![account_id, device_id, ip_s, now],
                )?;
                Ok(Ok(NewSession { account_id, device_id, token: session_token, new_device: true }))
            })
            .await?
    }

    // ------------------------------------------------------------------ вход и сессии

    pub async fn login(
        &self,
        username: &str,
        password: &str,
        device: DeviceInfo,
        ip: IpAddr,
    ) -> AuthResult<NewSession> {
        VerifyingKey::try_from(device.key.as_slice()).map_err(|_| AuthError::BadKey)?;
        let now = self.clock.now();
        if !self.limiter.allow(
            &format!("login-ip:{ip}"),
            self.cfg.limits.logins_per_ip_minute,
            60,
            now,
        ) {
            return Err(AuthError::RateLimited);
        }
        let fail_key = format!("login-fail:{}", username.to_lowercase());
        let fails = self.limiter.count(&fail_key, 3600, now);
        let max = self.cfg.limits.login_failures_per_account;
        if fails >= max {
            // Растущая задержка: 30 с × 2^(неудач сверх лимита), не больше часа.
            let wait = (30i64 << (fails - max).min(7)).min(3600);
            return Err(AuthError::AccountLocked { retry_after: wait });
        }
        let uname = username.to_string();
        let acc: Option<(i64, String, Option<i64>, bool)> = self
            .db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT id, password_hash, telegram_id, approved FROM accounts WHERE username = ?1",
                    [&uname],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?)
            })
            .await?;
        let Some((account_id, hash, telegram_id, approved)) = acc else {
            self.hasher.burn().await;
            self.limiter.record(&fail_key, now);
            return Err(AuthError::InvalidCredentials);
        };
        if !self.hasher.verify(password.to_string(), hash).await {
            self.limiter.record(&fail_key, now);
            let ip_s = ip.to_string();
            self.db
                .write(move |tx| {
                    tx.execute("INSERT INTO login_log(account_id, ip, event, at) VALUES (?1, ?2, 'login_failed', ?3)", params![account_id, ip_s, now])?;
                    Ok(())
                })
                .await?;
            return Err(AuthError::InvalidCredentials);
        }
        self.limiter.clear(&fail_key);
        if !approved {
            return Err(AuthError::PendingApproval);
        }
        let session_token = random_hex32();
        let session_hash = sha256(session_token.as_bytes());
        let hw = self.hw_mac(&device);
        let ip_s = ip.to_string();
        let dname = device.name.clone();
        let res = self
            .db
            .write(move |tx| {
                if let Err(e) = device_lock_check(tx, Some(account_id), &device.key, hw.as_deref())? {
                    return Ok(Err(e));
                }
                if let Some((until, reason)) = crate::moderation::active_ban(tx, account_id, now)? {
                    return Ok(Err(AuthError::Banned { until, reason }));
                }
                if let Some(e) = crate::moderation::hardware_banned(tx, &device.key, hw.as_deref(), now)? {
                    return Ok(Err(e));
                }
                let existing: Option<i64> =
                    tx.query_row("SELECT id FROM devices WHERE device_key = ?1", [&device.key], |r| r.get(0)).optional()?;
                let (device_id, new_device) = match existing {
                    Some(id) => {
                        tx.execute("UPDATE devices SET last_seen = ?1 WHERE id = ?2", params![now, id])?;
                        (id, false)
                    }
                    None => {
                        tx.execute(
                            &format!("INSERT INTO devices(id, account_id, device_key, key_alg, hw_fingerprint, name, trusted, created_at, last_seen) VALUES ({}, ?1, ?2, ?3, ?4, ?5, 0, ?6, ?6)", crate::db::NEXT_DEVICE_ID),
                            params![account_id, device.key, device.alg.as_str(), hw, device.name, now],
                        )?;
                        (tx.last_insert_rowid(), true)
                    }
                };
                tx.execute(
                    "INSERT INTO sessions(account_id, device_id, token_hash, created_at, last_used) VALUES (?1, ?2, ?3, ?4, ?4)",
                    params![account_id, device_id, session_hash, now],
                )?;
                tx.execute(
                    "INSERT INTO login_log(account_id, device_id, ip, event, at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![account_id, device_id, ip_s, if new_device { "login_new_device" } else { "login" }, now],
                )?;
                Ok(Ok(NewSession { account_id, device_id, token: session_token, new_device }))
            })
            .await??;
        if res.new_device
            && self.cfg.telegram.notify_new_device
            && let Some(chat) = telegram_id
        {
            self.notifier.telegram(
                chat,
                format!("NEXUS: вход с нового устройства «{dname}», IP {ip}. Если это были не вы — завершите все сессии в настройках и смените пароль."),
            );
        }
        Ok(res)
    }

    /// Случайный вызов (nonce) для подтверждения владения ключом устройства при подключении.
    pub fn challenge() -> [u8; 32] {
        let mut b = [0u8; 32];
        rand::rng().fill_bytes(&mut b);
        b
    }

    /// Каждое подключение: токен сессии + подпись `AUTH_CONTEXT || nonce` ключом устройства этой сессии.
    /// Украденный токен без ключа устройства бесполезен.
    pub async fn authenticate(
        &self,
        token: &str,
        nonce: &[u8; 32],
        signature: &[u8],
    ) -> AuthResult<Authed> {
        let now = self.clock.now();
        let th = sha256(token.as_bytes());
        let row: Option<(i64, i64, i64, Vec<u8>)> = self
            .db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT s.id, s.account_id, s.device_id, d.device_key FROM sessions s JOIN devices d ON d.id = s.device_id WHERE s.token_hash = ?1",
                    [th],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?)
            })
            .await?;
        let Some((sid, account_id, device_id, key)) = row else {
            return Err(AuthError::SessionInvalid);
        };
        if let Some((until, reason)) = self
            .db
            .read(move |c| Ok(crate::moderation::active_ban(c, account_id, now)?))
            .await?
        {
            return Err(AuthError::Banned { until, reason });
        }
        let vk = VerifyingKey::try_from(key.as_slice()).map_err(|_| AuthError::BadKey)?;
        let sig = Signature::from_slice(signature).map_err(|_| AuthError::BadSignature)?;
        let mut msg = AUTH_CONTEXT.to_vec();
        msg.extend_from_slice(nonce);
        vk.verify(&msg, &sig).map_err(|_| AuthError::BadSignature)?;
        self.db
            .write(move |tx| {
                tx.execute(
                    "UPDATE sessions SET last_used = ?1 WHERE id = ?2",
                    params![now, sid],
                )?;
                tx.execute(
                    "UPDATE devices SET last_seen = ?1 WHERE id = ?2",
                    params![now, device_id],
                )?;
                Ok(())
            })
            .await?;
        Ok(Authed {
            account_id,
            device_id,
        })
    }

    pub async fn logout(&self, token: &str) -> AuthResult<()> {
        let th = sha256(token.as_bytes());
        self.db
            .write(move |tx| {
                tx.execute("DELETE FROM sessions WHERE token_hash = ?1", [th])?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// «Завершить все сессии» (со всех устройств аккаунта).
    pub async fn revoke_all(&self, account_id: i64) -> AuthResult<usize> {
        Ok(self
            .db
            .write(move |tx| {
                Ok(tx.execute("DELETE FROM sessions WHERE account_id = ?1", [account_id])?)
            })
            .await?)
    }

    /// Сброс пароля по фразе: клиент подписывает ключом восстановления (ARK)
    /// `RESET_CONTEXT || username || "\0" || unix_ts(8 байт BE) || SHA-256(новый пароль)`.
    /// Подпись действительна 5 минут; все сессии завершаются.
    pub async fn reset_password(
        &self,
        username: &str,
        new_password: &str,
        ts: i64,
        signature: &[u8],
        ip: IpAddr,
    ) -> AuthResult<()> {
        check_policy(new_password, username)?;
        let now = self.clock.now();
        if (now - ts).abs() > 300 {
            return Err(AuthError::BadSignature);
        }
        if !self
            .limiter
            .allow(&format!("reset:{}", username.to_lowercase()), 5, 3600, now)
        {
            return Err(AuthError::RateLimited);
        }
        let uname = username.to_string();
        let acc: Option<(i64, Vec<u8>)> = self
            .db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT id, recovery_key FROM accounts WHERE username = ?1",
                    [&uname],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?)
            })
            .await?;
        let Some((account_id, rk)) = acc else {
            return Err(AuthError::InvalidCredentials);
        };
        let vk = VerifyingKey::try_from(rk.as_slice()).map_err(|_| AuthError::BadKey)?;
        let sig = Signature::from_slice(signature).map_err(|_| AuthError::BadSignature)?;
        vk.verify(&reset_message(username, ts, new_password), &sig)
            .map_err(|_| AuthError::BadSignature)?;
        let hash = self.hasher.hash(new_password.to_string()).await;
        let ip_s = ip.to_string();
        self.db
            .write(move |tx| {
                tx.execute("UPDATE accounts SET password_hash = ?1 WHERE id = ?2", params![hash, account_id])?;
                tx.execute("DELETE FROM sessions WHERE account_id = ?1", [account_id])?;
                tx.execute("INSERT INTO login_log(account_id, ip, event, at) VALUES (?1, ?2, 'password_reset', ?3)", params![account_id, ip_s, now])?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    // ------------------------------------------------------------------ администрирование (nexus-admin)

    /// Полное удаление аккаунта (08-decisions §3): устройства, сессии, привязка Telegram — каскадом.
    pub async fn admin_delete_account(&self, username: &str, actor: &str) -> AuthResult<bool> {
        let now = self.clock.now();
        let (u, a) = (username.to_string(), actor.to_string());
        Ok(self
            .db
            .write(move |tx| {
                let n = tx.execute("DELETE FROM accounts WHERE username = ?1", [&u])?;
                if n > 0 {
                    tx.execute("INSERT INTO audit_log(actor, action, target, at) VALUES (?1, 'account.delete', ?2, ?3)", params![a, u, now])?;
                }
                Ok(n > 0)
            })
            .await?)
    }

    pub async fn admin_unbind_telegram(&self, username: &str, actor: &str) -> AuthResult<bool> {
        let now = self.clock.now();
        let (u, a) = (username.to_string(), actor.to_string());
        Ok(self
            .db
            .write(move |tx| {
                let n = tx.execute("UPDATE accounts SET telegram_id = NULL WHERE username = ?1", [&u])?;
                if n > 0 {
                    tx.execute("INSERT INTO audit_log(actor, action, target, at) VALUES (?1, 'telegram.unbind', ?2, ?3)", params![a, u, now])?;
                }
                Ok(n > 0)
            })
            .await?)
    }

    /// Одобрить аккаунт (режим `require_admin_approval`).
    pub async fn admin_approve(&self, username: &str, actor: &str) -> AuthResult<bool> {
        let now = self.clock.now();
        let (u, a) = (username.to_string(), actor.to_string());
        Ok(self
            .db
            .write(move |tx| {
                let n = tx.execute("UPDATE accounts SET approved = 1 WHERE username = ?1 AND approved = 0", [&u])?;
                if n > 0 {
                    tx.execute("INSERT INTO audit_log(actor, action, target, at) VALUES (?1, 'account.approve', ?2, ?3)", params![a, u, now])?;
                }
                Ok(n > 0)
            })
            .await?)
    }

    /// Подтверждено ли устройство для E2EE (есть действительный сертификат).
    /// Ключ устройства (тот же, что в его сертификате).
    pub async fn device_key(&self, device_id: i64) -> AuthResult<Vec<u8>> {
        Ok(self
            .db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT device_key FROM devices WHERE id = ?1",
                    [device_id],
                    |r| r.get(0),
                )
                .optional()?)
            })
            .await?
            .unwrap_or_default())
    }

    pub async fn device_trusted(&self, a: Authed) -> AuthResult<bool> {
        let d = a.device_id;
        Ok(self
            .db
            .read(move |c| {
                Ok(
                    c.query_row("SELECT trusted FROM devices WHERE id = ?1", [d], |r| {
                        r.get(0)
                    })
                    .optional()?,
                )
            })
            .await?
            .unwrap_or(false))
    }

    pub fn db(&self) -> &Db {
        &self.db
    }

    /// Хешер паролей (общий семафор Argon2id — для паролей комнат тоже).
    pub fn hasher(&self) -> PasswordHasherPool {
        self.hasher.clone()
    }

    pub async fn admin_unbind_device(&self, device_id: i64, actor: &str) -> AuthResult<bool> {
        let now = self.clock.now();
        let a = actor.to_string();
        Ok(self
            .db
            .write(move |tx| {
                let n = tx.execute("DELETE FROM devices WHERE id = ?1", [device_id])?;
                if n > 0 {
                    tx.execute("INSERT INTO audit_log(actor, action, target, at) VALUES (?1, 'device.unbind', ?2, ?3)", params![a, device_id.to_string(), now])?;
                }
                Ok(n > 0)
            })
            .await?)
    }

    /// Очистка по срокам хранения (jobs): черновики, журнал входов, audit log.
    pub async fn cleanup(&self) -> AuthResult<()> {
        let now = self.clock.now();
        let ip_cut = now - self.cfg.retention.ip_log_days as i64 * 86400;
        let audit_cut = now - self.cfg.retention.audit_days as i64 * 86400;
        self.db
            .write(move |tx| {
                tx.execute(
                    "DELETE FROM registration_drafts WHERE expires_at <= ?1",
                    [now],
                )?;
                tx.execute("DELETE FROM login_log WHERE at < ?1", [ip_cut])?;
                tx.execute("DELETE FROM audit_log WHERE at < ?1", [audit_cut])?;
                Ok(())
            })
            .await?;
        self.cleanup_links(now).await?;
        self.limiter.gc(3600, now);
        Ok(())
    }
}

pub fn reset_message(username: &str, ts: i64, new_password: &str) -> Vec<u8> {
    let mut m = RESET_CONTEXT.to_vec();
    m.extend_from_slice(username.to_lowercase().as_bytes());
    m.push(0);
    m.extend_from_slice(&ts.to_be_bytes());
    m.extend_from_slice(&sha256(new_password.as_bytes()));
    m
}

/// Device Lock: ключ устройства и отпечаток оборудования не должны принадлежать другому аккаунту.
/// `account` = None — новый аккаунт (регистрация).
fn device_lock_check(
    tx: &rusqlite::Transaction<'_>,
    account: Option<i64>,
    key: &[u8],
    hw: Option<&[u8]>,
) -> Result<Result<(), AuthError>, DbError> {
    let owner: Option<i64> = tx
        .query_row(
            "SELECT account_id FROM devices WHERE device_key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(o) = owner
        && Some(o) != account
    {
        return Ok(Err(AuthError::DeviceBoundToOtherAccount));
    }
    if let Some(hw) = hw {
        let other: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE hw_fingerprint = ?1 AND account_id IS NOT ?2)",
            params![hw, account],
            |r| r.get(0),
        )?;
        if other {
            return Ok(Err(AuthError::HardwareBoundToOtherAccount));
        }
    }
    Ok(Ok(()))
}

#[cfg(test)]
mod tests;
