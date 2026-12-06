//! SFU NEXUS (этап 5c): пересылка голоса по комнатам.
//!
//! * Один поток медиа, один UDP-порт, str0m в RTP-режиме и ICE-lite (замеры этапа 2a:
//!   [docs/stage2/01-sfu-benchmark.md]). Пакетный приём (до 128 датаграмм), затем один проход
//!   таймеров на каждого затронутого получателя — без этого str0m упирается в CPU.
//! * Полезную нагрузку SFU не трогает (там SFrame); видит только заголовки RTP и audio level.
//! * Клиент предлагает 1 отправляющую аудиодорожку и K принимающих «слотов». Говорящий
//!   закрепляется за свободным слотом получателя; при уходе говорящего слот освобождается.
//!   Номера пакетов и метки времени переписываются для каждого слота (перебазирование), чтобы
//!   у получателя поток слота оставался непрерывным, а потери отправителя были видны как пропуски.
//! * Команды приходят из tokio через канал ([`SfuHandle`]), ответы — через oneshot.

mod engine;
#[cfg(feature = "test-client")]
pub mod test_client;

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc;
use std::thread;

pub use engine::Stats;

/// Идентификатор участника — id устройства.
pub type PeerId = i64;

#[derive(Debug, thiserror::Error)]
pub enum SfuError {
    #[error("неверное SDP-предложение: {0}")]
    BadOffer(String),
    #[error("SFU остановлен")]
    Stopped,
}

/// События SFU для signaling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SfuEvent {
    /// Медиасоединение установлено (ICE + DTLS).
    Connected { peer: PeerId },
    /// Медиасоединение закрыто (таймаут ICE, ошибка, `leave`).
    Disconnected { peer: PeerId },
    /// Получателю: в слот `mid` теперь идёт голос участника `origin` (`None` — слот свободен).
    Slot {
        receiver: PeerId,
        mid: String,
        origin: Option<PeerId>,
    },
}

#[derive(Debug, Clone)]
pub struct SfuConfig {
    /// Адрес UDP-сокета.
    pub bind: SocketAddr,
    /// Адрес для ICE-кандидата (внешний IP сервера и медиапорт).
    pub public: SocketAddr,
    /// «N самых громких»: сколько говорящих одной комнаты пересылать одновременно (0 — всех).
    pub voice_top_n: usize,
}

pub(crate) enum Cmd {
    Join {
        peer: PeerId,
        room: i64,
        offer: String,
        reply: tokio::sync::oneshot::Sender<Result<String, SfuError>>,
    },
    Move {
        peer: PeerId,
        room: i64,
    },
    Leave {
        peer: PeerId,
    },
    Mute {
        peer: PeerId,
        muted: bool,
    },
    Stats {
        reply: tokio::sync::oneshot::Sender<Stats>,
    },
    Stop,
}

/// Управление SFU из signaling. Дешёвый клон.
#[derive(Clone)]
pub struct SfuHandle {
    cmd: mpsc::SyncSender<Cmd>,
    local: SocketAddr,
}

impl SfuHandle {
    /// Запустить поток медиа. События идут в `events` (при переполнении отбрасываются).
    pub fn start(
        cfg: SfuConfig,
        events: tokio::sync::mpsc::Sender<SfuEvent>,
    ) -> io::Result<(SfuHandle, thread::JoinHandle<()>)> {
        // Процессный провайдер криптографии str0m (aws-lc-rs); повторная установка безвредна.
        str0m::crypto::from_feature_flags().install_process_default();
        let socket = UdpSocket::bind(cfg.bind)?;
        let local = socket.local_addr()?;
        let (tx, rx) = mpsc::sync_channel(256);
        let public = if cfg.public.port() == 0 {
            SocketAddr::new(cfg.public.ip(), local.port())
        } else {
            cfg.public
        };
        let join = thread::Builder::new()
            .name("nexus-sfu".into())
            .spawn(move || engine::run(socket, public, cfg.voice_top_n, rx, events))?;
        Ok((SfuHandle { cmd: tx, local }, join))
    }

    /// Фактический адрес UDP-сокета.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    fn send(&self, c: Cmd) -> Result<(), SfuError> {
        self.cmd.try_send(c).map_err(|_| SfuError::Stopped)?;
        self.wake();
        Ok(())
    }

    /// Разбудить поток медиа (он спит в recv до ближайшего таймаута).
    fn wake(&self) {
        let target = if self.local.ip().is_unspecified() {
            SocketAddr::new(
                if self.local.is_ipv4() {
                    std::net::Ipv4Addr::LOCALHOST.into()
                } else {
                    std::net::Ipv6Addr::LOCALHOST.into()
                },
                self.local.port(),
            )
        } else {
            self.local
        };
        let any: SocketAddr = if target.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        if let Ok(s) = UdpSocket::bind(any) {
            let _ = s.send_to(&[0], target);
        }
    }

    /// Новое медиасоединение участника в комнате: SDP-предложение → ответ.
    /// Прежнее соединение того же участника закрывается.
    pub async fn join(&self, peer: PeerId, room: i64, offer: String) -> Result<String, SfuError> {
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.send(Cmd::Join {
            peer,
            room,
            offer,
            reply,
        })?;
        rx.await.map_err(|_| SfuError::Stopped)?
    }

    /// Перейти в другую комнату без нового соединения.
    pub fn move_to(&self, peer: PeerId, room: i64) -> Result<(), SfuError> {
        self.send(Cmd::Move { peer, room })
    }

    pub fn leave(&self, peer: PeerId) -> Result<(), SfuError> {
        self.send(Cmd::Leave { peer })
    }

    /// Серверный mute: голос участника перестаёт пересылаться.
    pub fn mute(&self, peer: PeerId, muted: bool) -> Result<(), SfuError> {
        self.send(Cmd::Mute { peer, muted })
    }

    pub async fn stats(&self) -> Result<Stats, SfuError> {
        let (reply, rx) = tokio::sync::oneshot::channel();
        self.send(Cmd::Stats { reply })?;
        rx.await.map_err(|_| SfuError::Stopped)
    }

    pub fn stop(&self) {
        let _ = self.send(Cmd::Stop);
    }
}
