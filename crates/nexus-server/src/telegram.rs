//! Telegram-бот внутри nexus-server (08-decisions §2): коды подтверждения регистрации и уведомления.
//!
//! * Long polling `getUpdates` в отдельном потоке — домен, входящий порт и webhook не нужны.
//! * Отправка сообщений — отдельный поток с очередью (уведомления не блокируют вход пользователя).
//! * Адрес API настраивается (`telegram.api_base`): Local Bot API server или прокси, если
//!   `api.telegram.org` недоступен с VPS.
//! * Через бота никогда не передаётся содержимое переписки.

use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use serde::Deserialize;

use crate::auth::{AuthService, BotReply, Notifier};

#[derive(Debug, Clone, Deserialize)]
pub struct Update {
    pub update_id: i64,
    pub message: Option<TgMessage>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TgMessage {
    pub chat: Chat,
    pub from: Option<User>,
    pub text: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Chat {
    pub id: i64,
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct User {
    pub id: i64,
    #[serde(default)]
    pub is_bot: bool,
}

/// Минимальный Bot API (две операции) — трейт ради тестов без сети.
pub trait TelegramApi: Send + Sync {
    fn get_updates(&self, offset: i64, timeout_s: u64) -> Result<Vec<Update>, String>;
    fn send_message(&self, chat_id: i64, text: &str) -> Result<(), String>;
}

pub struct HttpTelegram {
    agent: ureq::Agent,
    base: String,
}

impl HttpTelegram {
    pub fn new(api_base: &str, token: &str) -> Self {
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .build();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .timeout_global(Some(Duration::from_secs(40)))
            .http_status_as_error(false)
            .build()
            .into();
        Self {
            agent,
            base: format!("{}/bot{}", api_base.trim_end_matches('/'), token.trim()),
        }
    }

    fn call(&self, method: &str, body: serde_json::Value) -> Result<serde_json::Value, String> {
        let mut resp = self
            .agent
            .post(format!("{}/{method}", self.base))
            .header("content-type", "application/json")
            .send(body.to_string())
            .map_err(|e| e.to_string())?;
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| e.to_string())?;
        let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        if v["ok"].as_bool() == Some(true) {
            Ok(v["result"].clone())
        } else {
            // Токен бота в ошибку не попадает: описание берётся из ответа Telegram.
            Err(format!(
                "telegram {method}: {}",
                v["description"].as_str().unwrap_or("error")
            ))
        }
    }
}

impl TelegramApi for HttpTelegram {
    fn get_updates(&self, offset: i64, timeout_s: u64) -> Result<Vec<Update>, String> {
        let r = self.call("getUpdates", serde_json::json!({ "offset": offset, "timeout": timeout_s, "allowed_updates": ["message"] }))?;
        serde_json::from_value(r).map_err(|e| e.to_string())
    }

    fn send_message(&self, chat_id: i64, text: &str) -> Result<(), String> {
        self.call("sendMessage", serde_json::json!({ "chat_id": chat_id, "text": text, "disable_web_page_preview": true })).map(|_| ())
    }
}

/// Очередь исходящих сообщений бота; реализует `Notifier` для сервиса аккаунтов.
pub struct BotOutbox {
    tx: mpsc::SyncSender<(i64, String)>,
}

impl Notifier for BotOutbox {
    fn telegram(&self, chat_id: i64, text: String) {
        if self.tx.try_send((chat_id, text)).is_err() {
            tracing::warn!("telegram outbox full, notification dropped");
        }
    }
}

const HELP: &str = "Это бот подтверждения аккаунта NEXUS.\n\nЧтобы получить код, нажмите кнопку «Открыть бота» в окне регистрации NEXUS — бот пришлёт 6 цифр, их нужно ввести в окне регистрации.";

/// Обработка одного обновления: `/start <токен>` → код подтверждения.
pub async fn handle_update(auth: &AuthService, u: &Update) -> Option<(i64, String)> {
    let m = u.message.as_ref()?;
    let from = m.from.as_ref()?;
    if from.is_bot || m.chat.kind != "private" {
        return None;
    }
    let text = m.text.as_deref().unwrap_or("").trim();
    let token = text
        .strip_prefix("/start")
        .map(str::trim)
        .filter(|t| !t.is_empty());
    let reply = match token {
        // Токен — 64 hex-символа (ограничение длины deep-link Telegram — 64).
        Some(t) if t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()) => {
            match auth.telegram_start(t, from.id).await {
                Ok(BotReply::Code(code)) => format!(
                    "Код подтверждения NEXUS: {code}\n\nВведите его в окне регистрации. Код действует 10 минут. Никому его не сообщайте."
                ),
                Ok(BotReply::Error(e)) => format!("Не получилось: {e}"),
                Err(e) => {
                    tracing::error!("telegram_start: {e}");
                    "Внутренняя ошибка сервера, попробуйте позже.".into()
                }
            }
        }
        _ => HELP.into(),
    };
    Some((m.chat.id, reply))
}

/// Запускает потоки опроса и отправки. Возвращает очередь для уведомлений.
pub fn spawn(
    api: Arc<dyn TelegramApi>,
    auth: Arc<AuthService>,
    rt: tokio::runtime::Handle,
) -> Arc<BotOutbox> {
    let (tx, rx) = mpsc::sync_channel::<(i64, String)>(1000);
    let outbox = Arc::new(BotOutbox { tx: tx.clone() });

    let sender_api = api.clone();
    std::thread::Builder::new()
        .name("tg-send".into())
        .spawn(move || {
            for (chat, text) in rx {
                for attempt in 0..3u64 {
                    match sender_api.send_message(chat, &text) {
                        Ok(()) => break,
                        Err(e) => {
                            tracing::warn!("telegram send (attempt {}): {e}", attempt + 1);
                            std::thread::sleep(Duration::from_secs(1 + attempt * 2));
                        }
                    }
                }
                // Не чаще ~25 сообщений/с (лимит Telegram — 30).
                std::thread::sleep(Duration::from_millis(40));
            }
        })
        .expect("tg-send thread");

    std::thread::Builder::new()
        .name("tg-poll".into())
        .spawn(move || {
            let mut offset = 0i64;
            let mut backoff = 1u64;
            loop {
                match api.get_updates(offset, 30) {
                    Ok(updates) => {
                        backoff = 1;
                        for u in updates {
                            offset = offset.max(u.update_id + 1);
                            if let Some(reply) = rt.block_on(handle_update(&auth, &u)) {
                                let _ = tx.try_send(reply);
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!("telegram getUpdates: {e} (retry in {backoff} s)");
                        std::thread::sleep(Duration::from_secs(backoff));
                        backoff = (backoff * 2).min(60);
                    }
                }
            }
        })
        .expect("tg-poll thread");
    outbox
}
