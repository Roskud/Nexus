//! Симулятор сквозного голосового тракта: кодер → сеть → jitter buffer → декодер.
//!
//! * Сигнал: синтетическая «речь» — реплики (гармоники с плавающим тоном и шумом) и паузы,
//!   во время пауз кодер уходит в DTX и пакеты не отправляются.
//! * Сеть: базовая задержка, коррелированный джиттер (AR(1)), редкие всплески задержки
//!   (Wi-Fi/мобильная сеть), потери пачками (модель Гилберта — Эллиотта), дрейф часов звуковой карты.
//! * Метрики: задержка «рот — ухо» (без захвата/вывода устройства), доля потерянных для слушателя
//!   кадров речи после FEC и PLC, восстановления FEC, ускорения/растяжения, опоздавшие пакеты.
//!
//! Модель синтетическая: она проверяет поведение буфера, а не воспринимаемое качество речи.

use crate::codec::{EncoderConfig, VoiceDecoder, VoiceEncoder};
use crate::jitter::{FrameKind, JitterBuffer, JitterConfig};
use crate::{FRAME_SAMPLES, FRAME_US, SAMPLE_RATE};

/// Простой детерминированный генератор (xorshift64*).
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Равномерно [0, 1).
    pub fn uniform(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
    /// Нормальное распределение (Бокс — Мюллер).
    pub fn normal(&mut self) -> f64 {
        let u1 = self.uniform().max(1e-12);
        let u2 = self.uniform();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }
}

#[derive(Clone, Debug)]
pub struct NetModel {
    pub name: &'static str,
    /// Базовая задержка в одну сторону, мс.
    pub base_ms: f64,
    /// СКО джиттера, мс.
    pub jitter_ms: f64,
    /// Корреляция джиттера между соседними пакетами (0..1).
    pub jitter_corr: f64,
    /// Вероятность начала всплеска задержки на пакет.
    pub spike_prob: f64,
    /// Величина всплеска, мс (спадает линейно за `spike_len_ms`).
    pub spike_ms: f64,
    pub spike_len_ms: f64,
    /// Средние потери, % (модель Гилберта — Эллиотта).
    pub loss_pct: f64,
    /// Средняя длина пачки потерь, пакетов.
    pub loss_burst: f64,
    /// Дрейф часов звуковой карты относительно отправителя, ppm.
    pub drift_ppm: f64,
}

impl NetModel {
    pub fn preset(name: &str) -> Option<NetModel> {
        let base = NetModel {
            name: "ideal",
            base_ms: 25.0,
            jitter_ms: 0.0,
            jitter_corr: 0.0,
            spike_prob: 0.0,
            spike_ms: 0.0,
            spike_len_ms: 0.0,
            loss_pct: 0.0,
            loss_burst: 1.0,
            drift_ppm: 0.0,
        };
        Some(match name {
            "ideal" => base,
            "wired" => NetModel {
                name: "wired",
                jitter_ms: 3.0,
                jitter_corr: 0.5,
                loss_pct: 0.5,
                ..base
            },
            "wifi" => NetModel {
                name: "wifi",
                jitter_ms: 8.0,
                jitter_corr: 0.7,
                spike_prob: 0.004,
                spike_ms: 120.0,
                spike_len_ms: 200.0,
                loss_pct: 2.0,
                loss_burst: 1.5,
                ..base
            },
            "mobile" => NetModel {
                name: "mobile",
                base_ms: 45.0,
                jitter_ms: 20.0,
                jitter_corr: 0.8,
                spike_prob: 0.002,
                spike_ms: 250.0,
                spike_len_ms: 400.0,
                loss_pct: 5.0,
                loss_burst: 2.0,
                ..base
            },
            "loss10" => NetModel {
                name: "loss10",
                jitter_ms: 5.0,
                jitter_corr: 0.5,
                loss_pct: 10.0,
                loss_burst: 2.0,
                ..base
            },
            "drift" => NetModel {
                name: "drift",
                jitter_ms: 3.0,
                jitter_corr: 0.5,
                loss_pct: 0.5,
                drift_ppm: 300.0,
                ..base
            },
            "drift-neg" => NetModel {
                name: "drift-neg",
                jitter_ms: 3.0,
                jitter_corr: 0.5,
                loss_pct: 0.5,
                drift_ppm: -300.0,
                ..base
            },
            _ => return None,
        })
    }

    pub const PRESETS: [&'static str; 7] = [
        "ideal",
        "wired",
        "wifi",
        "mobile",
        "loss10",
        "drift",
        "drift-neg",
    ];
}

/// Синтетическая «речь»: реплики и паузы.
pub struct SpeechGen {
    rng: Rng,
    t: u64,
    talking: bool,
    left: u64,
    phase: f64,
}

impl SpeechGen {
    pub fn new(seed: u64) -> Self {
        Self {
            rng: Rng::new(seed ^ 0xABCD),
            t: 0,
            talking: true,
            left: 0,
            phase: 0.0,
        }
    }

    /// Следующий кадр; возвращает «идёт реплика».
    pub fn frame(&mut self, out: &mut [f32]) -> bool {
        if self.left == 0 {
            self.talking = !self.talking;
            // Реплика ~0,5–4 с, пауза ~0,3–2 с.
            let (lo, hi) = if self.talking {
                (25.0, 200.0)
            } else {
                (15.0, 100.0)
            };
            self.left = (lo + self.rng.uniform() * (hi - lo)) as u64;
        }
        self.left -= 1;
        for (i, o) in out.iter_mut().enumerate() {
            let n = self.t + i as u64;
            if self.talking {
                let ts = n as f64 / SAMPLE_RATE as f64;
                let f0 = 140.0 + 40.0 * (ts * 2.3).sin() + 15.0 * (ts * 7.1).sin();
                self.phase += 2.0 * std::f64::consts::PI * f0 / SAMPLE_RATE as f64;
                let env = 0.6 + 0.4 * (ts * 4.0 * std::f64::consts::PI).sin().abs();
                let mut v = 0.0;
                for h in 1..12 {
                    v += (self.phase * h as f64).sin() / (h as f64).powf(1.2);
                }
                v = v * 0.08 * env + self.rng.normal() * 0.01;
                *o = v as f32;
            } else {
                *o = (self.rng.normal() * 0.0003) as f32;
            }
        }
        self.t += out.len() as u64;
        self.talking
    }
}

#[derive(Clone, Debug, Default)]
pub struct SimResult {
    pub net: String,
    pub buffer: String,
    pub speech_frames: u64,
    pub sent: u64,
    pub lost_in_net: u64,
    /// Кадры речи, которые слушатель не услышал по-настоящему (PLC вместо кадра), % от кадров речи.
    pub concealed_pct: f64,
    /// Восстановлено из FEC, % от кадров речи.
    pub fec_pct: f64,
    pub late: u64,
    pub accelerate_per_min: f64,
    pub expand_per_min: f64,
    /// Кадры ожидания посреди речи (слышимое растягивание звука при пустом буфере) в минуту.
    pub wait_per_min: f64,
    /// Задержка «рот — ухо» без устройств: сеть + буфер, мс.
    pub delay_mean_ms: f64,
    pub delay_p95_ms: f64,
    pub target_mean_ms: f64,
}

/// Прогон: `seconds` секунд голоса через модель сети.
pub fn run(
    net: &NetModel,
    jcfg: &JitterConfig,
    buffer_name: &str,
    seconds: u64,
    seed: u64,
) -> SimResult {
    let frames = seconds * 1000 / 20;
    let mut rng = Rng::new(seed);
    let mut speech = SpeechGen::new(seed);
    let mut enc = VoiceEncoder::new(&EncoderConfig {
        expected_loss_pct: net.loss_pct.ceil() as i32,
        ..Default::default()
    })
    .unwrap();
    let mut dec = VoiceDecoder::new().unwrap();
    let mut jb = JitterBuffer::new(jcfg.clone());

    // 1) Отправитель + сеть: список (время прибытия, rtp_ts, payload).
    let mut pcm = vec![0.0f32; FRAME_SAMPLES];
    let mut arrivals: Vec<(u64, u32, Vec<u8>)> = Vec::new();
    let mut is_speech = vec![false; frames as usize];
    let mut sent_frame = vec![false; frames as usize];
    let mut jitter = 0.0f64;
    let mut spike_start: Option<f64> = None;
    // Гилберт — Эллиотт: потери только в «плохом» состоянии.
    let p_bg = 1.0 / net.loss_burst.max(1.0);
    let loss = net.loss_pct / 100.0;
    let p_gb = if loss > 0.0 {
        loss * p_bg / (1.0 - loss)
    } else {
        0.0
    };
    let mut bad = false;
    let (mut sent, mut lost) = (0u64, 0u64);
    for k in 0..frames {
        is_speech[k as usize] = speech.frame(&mut pcm);
        let Some(payload) = enc.encode(&pcm).unwrap() else {
            continue;
        };
        sent += 1;
        sent_frame[k as usize] = true;
        let t_send = (k * FRAME_US) as f64 / 1000.0;
        bad = if bad {
            rng.uniform() >= p_bg
        } else {
            rng.uniform() < p_gb
        };
        jitter = net.jitter_corr * jitter
            + (1.0 - net.jitter_corr * net.jitter_corr).sqrt() * rng.normal() * net.jitter_ms;
        if spike_start.is_none() && rng.uniform() < net.spike_prob {
            spike_start = Some(t_send);
        }
        let mut spike = 0.0;
        if let Some(s) = spike_start {
            let el = t_send - s;
            if el < net.spike_len_ms {
                spike = net.spike_ms * (1.0 - el / net.spike_len_ms);
            } else {
                spike_start = None;
            }
        }
        if bad {
            lost += 1;
            continue;
        }
        let delay = (net.base_ms + jitter.abs() + spike).max(0.0);
        let arrival_us = ((t_send + delay) * 1000.0) as u64;
        arrivals.push((
            arrival_us,
            (k * FRAME_SAMPLES as u64) as u32,
            payload.to_vec(),
        ));
    }
    arrivals.sort_by_key(|a| a.0);

    // 2) Приёмник: устройство вытягивает кадр каждые 20 мс по своим (дрейфующим) часам.
    let period = FRAME_US as f64 * (1.0 - net.drift_ppm * 1e-6);
    let mut out = vec![0.0f32; FRAME_SAMPLES];
    let mut played_ok = vec![false; frames as usize];
    let mut fec = 0u64;
    let mut delays: Vec<f64> = Vec::new();
    let mut i = 0usize;
    let total_pulls = frames + 50 * 3;
    for p in 0..total_pulls {
        let now = (p as f64 * period) as u64;
        while i < arrivals.len() && arrivals[i].0 <= now {
            jb.push(arrivals[i].1, &arrivals[i].2, arrivals[i].0);
            i += 1;
        }
        let r = jb.pop(now, &mut dec, &mut out);
        let mark = |ts: u64, played: &mut Vec<bool>| {
            let k = ((ts - (1u64 << 32)) / FRAME_SAMPLES as u64) as usize;
            if k < played.len() {
                played[k] = true;
            }
            k
        };
        if let Some(ts) = r.dropped_ts {
            mark(ts, &mut played_ok);
        }
        if let Some(ts) = r.ts {
            let k = mark(ts, &mut played_ok);
            if r.kind == FrameKind::Fec {
                fec += 1;
            }
            if k < is_speech.len() && is_speech[k] {
                delays.push(now as f64 / 1000.0 - (k as u64 * FRAME_US) as f64 / 1000.0);
            }
        }
    }

    let speech_frames = is_speech.iter().filter(|s| **s).count() as u64;
    let concealed = (0..frames as usize)
        .filter(|&k| is_speech[k] && sent_frame[k] && !played_ok[k])
        .count() as u64
        + (0..frames as usize)
            .filter(|&k| is_speech[k] && !sent_frame[k])
            .count() as u64;
    delays.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let minutes = seconds as f64 / 60.0;
    let s = &jb.stats;
    SimResult {
        net: net.name.to_string(),
        buffer: buffer_name.to_string(),
        speech_frames,
        sent,
        lost_in_net: lost,
        concealed_pct: concealed as f64 * 100.0 / speech_frames.max(1) as f64,
        fec_pct: fec as f64 * 100.0 / speech_frames.max(1) as f64,
        late: s.late,
        accelerate_per_min: s.accelerate as f64 / minutes,
        expand_per_min: s.expand as f64 / minutes,
        wait_per_min: s.wait_mid_speech as f64 / minutes,
        delay_mean_ms: if delays.is_empty() {
            0.0
        } else {
            delays.iter().sum::<f64>() / delays.len() as f64
        },
        delay_p95_ms: delays
            .get(((delays.len().max(1) - 1) as f64 * 0.95) as usize)
            .copied()
            .unwrap_or(0.0),
        target_mean_ms: s.mean_target_ms(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adaptive(net: &str, secs: u64) -> SimResult {
        run(
            &NetModel::preset(net).unwrap(),
            &JitterConfig::default(),
            "adaptive",
            secs,
            7,
        )
    }

    #[test]
    fn ideal_network_is_clean_and_fast() {
        let r = adaptive("ideal", 60);
        assert!(r.concealed_pct < 0.5, "{r:?}");
        assert!(r.delay_mean_ms < 25.0 + 50.0, "{r:?}");
    }

    #[test]
    fn wired_network_low_delay_and_loss() {
        let r = adaptive("wired", 120);
        assert!(r.concealed_pct < 1.0, "{r:?}");
        assert!(r.delay_mean_ms < 90.0, "{r:?}");
    }

    #[test]
    fn wifi_spikes_are_absorbed() {
        let r = adaptive("wifi", 300);
        assert!(r.concealed_pct < 4.0, "{r:?}");
        assert!(r.delay_mean_ms < 200.0, "{r:?}");
    }

    #[test]
    fn clock_drift_stays_bounded() {
        for net in ["drift", "drift-neg"] {
            let r = adaptive(net, 600);
            assert!(r.delay_p95_ms < 150.0, "{r:?}");
            assert!(r.concealed_pct < 1.5, "{r:?}");
        }
    }
}
