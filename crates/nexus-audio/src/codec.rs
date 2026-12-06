//! Opus: кодер и декодер голоса (48 кГц, моно, кадр 20 мс).

use opus::{Application, Bitrate, Channels, Decoder, Encoder};

use crate::{FRAME_SAMPLES, SAMPLE_RATE};

/// Настройки кодера голоса.
#[derive(Clone, Debug)]
pub struct EncoderConfig {
    /// Битрейт, бит/с. Диапазон в интерфейсе: 24 000–64 000, по умолчанию 40 000.
    pub bitrate: i32,
    /// In-band FEC: следующий пакет несёт грубую копию предыдущего кадра.
    pub fec: bool,
    /// Ожидаемые потери, % — подсказка кодеру, сколько битов тратить на FEC.
    pub expected_loss_pct: i32,
    /// DTX: в тишине кодер выдаёт пакеты по 1–2 байта, их не отправляем.
    pub dtx: bool,
    /// Сложность 0..10. 10 — лучшее качество; на современных CPU стоит < 1 % ядра.
    pub complexity: i32,
}

impl Default for EncoderConfig {
    fn default() -> Self {
        Self {
            bitrate: 40_000,
            fec: true,
            expected_loss_pct: 5,
            dtx: true,
            complexity: 10,
        }
    }
}

pub struct VoiceEncoder {
    enc: Encoder,
    buf: Vec<u8>,
}

impl VoiceEncoder {
    pub fn new(cfg: &EncoderConfig) -> Result<Self, opus::Error> {
        let mut enc = Encoder::new(SAMPLE_RATE, Channels::Mono, Application::Voip)?;
        enc.set_bitrate(Bitrate::Bits(cfg.bitrate))?;
        enc.set_inband_fec(cfg.fec)?;
        enc.set_packet_loss_perc(cfg.expected_loss_pct)?;
        enc.set_dtx(cfg.dtx)?;
        enc.set_complexity(cfg.complexity)?;
        Ok(Self {
            enc,
            buf: vec![0; 1500],
        })
    }

    /// Кодирует один кадр (960 отсчётов). `None` — DTX-кадр, который не нужно отправлять.
    pub fn encode(&mut self, pcm: &[f32]) -> Result<Option<&[u8]>, opus::Error> {
        debug_assert_eq!(pcm.len(), FRAME_SAMPLES);
        let n = self.enc.encode_float(pcm, &mut self.buf)?;
        // Пакеты <= 2 байт — это DTX/тишина; WebRTC их тоже не отправляет.
        if n <= 2 {
            Ok(None)
        } else {
            Ok(Some(&self.buf[..n]))
        }
    }

    pub fn set_expected_loss(&mut self, pct: i32) -> Result<(), opus::Error> {
        self.enc.set_packet_loss_perc(pct.clamp(0, 100))
    }
}

/// Декодер, которым пользуется jitter buffer. Вынесен в трейт ради тестов.
pub trait FrameDecoder {
    /// Обычное декодирование пакета.
    fn decode(&mut self, payload: &[u8], out: &mut [f32]);
    /// Восстановление предыдущего (потерянного) кадра из FEC-данных следующего пакета.
    fn decode_fec(&mut self, next_payload: &[u8], out: &mut [f32]);
    /// Маскировка потери (PLC) без данных.
    fn conceal(&mut self, out: &mut [f32]);
}

pub struct VoiceDecoder {
    dec: Decoder,
}

impl VoiceDecoder {
    pub fn new() -> Result<Self, opus::Error> {
        Ok(Self {
            dec: Decoder::new(SAMPLE_RATE, Channels::Mono)?,
        })
    }
}

impl FrameDecoder for VoiceDecoder {
    fn decode(&mut self, payload: &[u8], out: &mut [f32]) {
        if self.dec.decode_float(payload, out, false).is_err() {
            self.conceal(out);
        }
    }

    fn decode_fec(&mut self, next_payload: &[u8], out: &mut [f32]) {
        if self.dec.decode_float(next_payload, out, true).is_err() {
            self.conceal(out);
        }
    }

    fn conceal(&mut self, out: &mut [f32]) {
        if self.dec.decode_float(&[], out, false).is_err() {
            out.fill(0.0);
        }
    }
}
