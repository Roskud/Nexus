//! Сервер NEXUS (библиотечная часть — для бинарника и интеграционных тестов).
//!
//! Этап 3a: конфиг, база данных, аккаунты (регистрация через Telegram, вход, сессии, Device Lock).
//! Шлюз TLS/WebSocket, Telegram-бот, admin-сокет и SFU подключаются на этапах 3b–3c.

pub mod admin;
pub mod auth;
pub mod blobs;
pub mod chat;
pub mod config;
pub mod db;
pub mod dm;
pub mod gateway;
pub mod hub;
pub mod metrics;
pub mod mls_ds;
pub mod moderation;
pub mod rooms;
pub mod social;
pub mod systemd;
pub mod telegram;
pub mod tls;
