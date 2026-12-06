//! Протокол signaling NEXUS: сообщения клиент ↔ сервер (protobuf, prost).
//!
//! Транспорт: TLS 1.3 → WebSocket, один бинарный кадр = одно сообщение.
//! Схема описана derive-макросами prost (внешний `protoc` не нужен); номера полей менять нельзя,
//! только добавлять новые. Несовместимые изменения — новая `PROTOCOL_VERSION`.
//!
//! Порядок подключения:
//! 1. `Hello` → `HelloOk` (проверка версии протокола);
//! 2. без сессии: `RegisterStart` → `RegisterStarted` (ссылка на бота) → `RegisterVerifyCode` → `Ok`
//!    → `RegisterComplete` → `Session`; или `Login` → `Session`;
//! 3. `Resume{token}` → `Challenge{nonce}` → `Prove{signature}` → `Authenticated`.
//!    Подпись: Ed25519 ключом устройства над `"nexus-auth-v1" || nonce`.

use prost::{Message, Oneof};

pub use prost;

pub const PROTOCOL_VERSION: u32 = 1;
/// Максимальный размер одного сообщения signaling (вложения идут отдельно по HTTPS).
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

#[derive(Clone, PartialEq, Message)]
pub struct ClientMsg {
    /// Идентификатор запроса; ответ сервера несёт тот же `request_id`.
    #[prost(uint64, tag = "1")]
    pub request_id: u64,
    #[prost(
        oneof = "client_msg::Body",
        tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20"
    )]
    pub body: Option<client_msg::Body>,
}

pub mod client_msg {
    use super::*;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Body {
        #[prost(message, tag = "10")]
        Hello(Hello),
        #[prost(message, tag = "11")]
        RegisterStart(RegisterStart),
        #[prost(message, tag = "12")]
        RegisterVerifyCode(RegisterVerifyCode),
        #[prost(message, tag = "13")]
        RegisterComplete(RegisterComplete),
        #[prost(message, tag = "14")]
        Login(Login),
        #[prost(message, tag = "15")]
        Resume(Resume),
        #[prost(message, tag = "16")]
        Prove(Prove),
        #[prost(message, tag = "17")]
        ResetPassword(ResetPassword),
        #[prost(message, tag = "18")]
        Logout(Empty),
        #[prost(message, tag = "19")]
        RevokeAllSessions(Empty),
        #[prost(message, tag = "20")]
        Ping(Empty),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct ServerMsg {
    #[prost(uint64, tag = "1")]
    pub request_id: u64,
    #[prost(oneof = "server_msg::Body", tags = "10, 11, 12, 13, 14, 15, 16, 17")]
    pub body: Option<server_msg::Body>,
}

pub mod server_msg {
    use super::*;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Body {
        #[prost(message, tag = "10")]
        HelloOk(HelloOk),
        #[prost(message, tag = "11")]
        Error(Error),
        #[prost(message, tag = "12")]
        Ok(Empty),
        #[prost(message, tag = "13")]
        RegisterStarted(RegisterStarted),
        #[prost(message, tag = "14")]
        Session(Session),
        #[prost(message, tag = "15")]
        Challenge(Challenge),
        #[prost(message, tag = "16")]
        Authenticated(Authenticated),
        #[prost(message, tag = "17")]
        Pong(Empty),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct Empty {}

#[derive(Clone, PartialEq, Message)]
pub struct Hello {
    #[prost(uint32, tag = "1")]
    pub protocol_version: u32,
    #[prost(string, tag = "2")]
    pub client_version: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct HelloOk {
    #[prost(uint32, tag = "1")]
    pub protocol_version: u32,
    #[prost(int64, tag = "2")]
    pub server_time: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Error {
    /// Машиночитаемый код (`rate_limited`, `unauthenticated`, `code_invalid`, …).
    #[prost(string, tag = "1")]
    pub code: String,
    /// Текст для пользователя (русский).
    #[prost(string, tag = "2")]
    pub message: String,
    /// Через сколько секунд можно повторить (0 — не применимо).
    #[prost(int64, tag = "3")]
    pub retry_after: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Device {
    /// Публичный ключ устройства (Ed25519, 32 байта).
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    #[prost(string, tag = "2")]
    pub alg: String,
    /// Отпечаток оборудования (сервер хранит только HMAC).
    #[prost(bytes = "vec", tag = "3")]
    pub hw_fingerprint: Vec<u8>,
    #[prost(string, tag = "4")]
    pub name: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RegisterStart {
    #[prost(string, tag = "1")]
    pub username: String,
    #[prost(string, tag = "2")]
    pub password: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RegisterStarted {
    #[prost(int64, tag = "1")]
    pub draft_id: i64,
    #[prost(string, tag = "2")]
    pub start_token: String,
    /// Ссылка на Telegram-бота (кнопка и QR-код в окне регистрации).
    #[prost(string, tag = "3")]
    pub deep_link: String,
    #[prost(int64, tag = "4")]
    pub expires_at: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct RegisterVerifyCode {
    #[prost(int64, tag = "1")]
    pub draft_id: i64,
    #[prost(string, tag = "2")]
    pub start_token: String,
    #[prost(string, tag = "3")]
    pub code: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RegisterComplete {
    #[prost(int64, tag = "1")]
    pub draft_id: i64,
    #[prost(string, tag = "2")]
    pub start_token: String,
    /// Публичный ключ аккаунта (AIK) и ключ восстановления (ARK), выведенные из 12 слов на клиенте.
    #[prost(bytes = "vec", tag = "3")]
    pub account_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub recovery_key: Vec<u8>,
    #[prost(message, optional, tag = "5")]
    pub device: Option<Device>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Login {
    #[prost(string, tag = "1")]
    pub username: String,
    #[prost(string, tag = "2")]
    pub password: String,
    #[prost(message, optional, tag = "3")]
    pub device: Option<Device>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Session {
    #[prost(string, tag = "1")]
    pub token: String,
    #[prost(int64, tag = "2")]
    pub account_id: i64,
    #[prost(int64, tag = "3")]
    pub device_id: i64,
    #[prost(bool, tag = "4")]
    pub new_device: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct Resume {
    #[prost(string, tag = "1")]
    pub token: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct Challenge {
    #[prost(bytes = "vec", tag = "1")]
    pub nonce: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Prove {
    #[prost(bytes = "vec", tag = "1")]
    pub signature: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Authenticated {
    #[prost(int64, tag = "1")]
    pub account_id: i64,
    #[prost(int64, tag = "2")]
    pub device_id: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ResetPassword {
    #[prost(string, tag = "1")]
    pub username: String,
    #[prost(string, tag = "2")]
    pub new_password: String,
    #[prost(int64, tag = "3")]
    pub ts: i64,
    #[prost(bytes = "vec", tag = "4")]
    pub signature: Vec<u8>,
}

impl ClientMsg {
    pub fn new(request_id: u64, body: client_msg::Body) -> Self {
        Self {
            request_id,
            body: Some(body),
        }
    }
}

impl ServerMsg {
    pub fn new(request_id: u64, body: server_msg::Body) -> Self {
        Self {
            request_id,
            body: Some(body),
        }
    }

    pub fn error(
        request_id: u64,
        code: &str,
        message: impl Into<String>,
        retry_after: i64,
    ) -> Self {
        Self::new(
            request_id,
            server_msg::Body::Error(Error {
                code: code.into(),
                message: message.into(),
                retry_after,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_unknown_fields() {
        let m = ClientMsg::new(
            7,
            client_msg::Body::Login(Login {
                username: "a".into(),
                password: "b".into(),
                device: None,
            }),
        );
        let bytes = m.encode_to_vec();
        assert_eq!(ClientMsg::decode(bytes.as_slice()).unwrap(), m);
        // Неизвестное поле от более нового клиента игнорируется (совместимость вперёд).
        let mut extended = bytes.clone();
        extended.extend_from_slice(&[0xF8, 0x07, 0x01]); // поле 127, varint 1
        assert_eq!(ClientMsg::decode(extended.as_slice()).unwrap(), m);
        // Мусор не роняет разбор, а даёт ошибку.
        assert!(ClientMsg::decode(&[0xFF, 0xFF, 0xFF][..]).is_err());
    }
}
