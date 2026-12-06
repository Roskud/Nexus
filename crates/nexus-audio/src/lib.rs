//! Аудиотракт NEXUS.
//!
//! Платформонезависимое ядро (этап 2b): кодек Opus, адаптивный jitter buffer, VAD и логика
//! PTT/VAD/mute, микшер, симулятор сети для проверки качества.
//! Windows-часть (WASAPI, WebRTC APM) будет добавлена под `#[cfg(windows)]`.

pub mod codec;
pub mod jitter;
pub mod mixer;
pub mod sim;
pub mod vad;

/// Частота дискретизации тракта.
pub const SAMPLE_RATE: u32 = 48_000;
/// Кадр 20 мс.
pub const FRAME_SAMPLES: usize = 960;
/// Длительность кадра, мкс.
pub const FRAME_US: u64 = 20_000;
