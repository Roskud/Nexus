//! Микшер приёма: громкость каждого участника, локальное заглушение, мягкое ограничение,
//! индикатор «говорит» для аватара.

use std::collections::HashMap;

use crate::vad::level_dbfs;

#[derive(Clone, Debug)]
pub struct SourceSettings {
    /// Громкость участника, 0.0..=2.0 (0–200 %).
    pub gain: f32,
    /// Локальное заглушение (только у себя).
    pub muted: bool,
}

impl Default for SourceSettings {
    fn default() -> Self {
        Self {
            gain: 1.0,
            muted: false,
        }
    }
}

pub struct Mixer {
    settings: HashMap<u32, SourceSettings>,
    levels: HashMap<u32, f32>,
    /// Общая громкость вывода.
    pub master: f32,
    /// Порог индикатора «говорит», дБFS.
    pub speaking_threshold_db: f32,
}

impl Default for Mixer {
    fn default() -> Self {
        Self {
            settings: HashMap::new(),
            levels: HashMap::new(),
            master: 1.0,
            speaking_threshold_db: -50.0,
        }
    }
}

impl Mixer {
    pub fn settings_mut(&mut self, source: u32) -> &mut SourceSettings {
        self.settings.entry(source).or_default()
    }

    /// Сглаженный уровень источника, дБFS (для индикатора).
    pub fn level_db(&self, source: u32) -> f32 {
        self.levels.get(&source).copied().unwrap_or(-90.0)
    }

    pub fn is_speaking(&self, source: u32) -> bool {
        self.level_db(source) >= self.speaking_threshold_db
    }

    /// Смешивает кадры источников в `out`.
    pub fn mix(&mut self, inputs: &[(u32, &[f32])], out: &mut [f32]) {
        out.fill(0.0);
        for (src, frame) in inputs {
            // Индикатор: быстрый подъём, медленный спад.
            let l = level_dbfs(frame);
            let e = self.levels.entry(*src).or_insert(-90.0);
            *e = if l > *e { l } else { *e * 0.8 + l * 0.2 };

            let s = self.settings.get(src).cloned().unwrap_or_default();
            if s.muted || s.gain <= 0.0 {
                continue;
            }
            for (o, x) in out.iter_mut().zip(frame.iter()) {
                *o += x * s.gain;
            }
        }
        for o in out.iter_mut() {
            *o = soft_clip(*o * self.master);
        }
    }
}

/// Мягкое ограничение: линейно до 0,8, дальше плавно к ±1 (без резких щелчков при перегрузке).
#[inline]
pub fn soft_clip(x: f32) -> f32 {
    let a = x.abs();
    if a <= 0.8 {
        x
    } else {
        let y = 0.8 + 0.2 * ((a - 0.8) / 0.2).tanh();
        y.copysign(x)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gains_mute_and_clip() {
        let mut m = Mixer::default();
        let a = vec![0.25f32; 960];
        let b = vec![0.25f32; 960];
        let mut out = vec![0.0; 960];
        m.settings_mut(2).gain = 2.0;
        m.mix(&[(1, &a), (2, &b)], &mut out);
        assert!((out[0] - 0.75).abs() < 1e-6);
        m.settings_mut(2).muted = true;
        m.mix(&[(1, &a), (2, &b)], &mut out);
        assert!((out[0] - 0.25).abs() < 1e-6);
        assert!(
            m.is_speaking(2),
            "muted source still shows the speaking indicator"
        );
        let loud = vec![0.9f32; 960];
        m.settings_mut(2).muted = false;
        m.mix(&[(1, &loud), (2, &loud)], &mut out);
        assert!(out[0] <= 1.0 && out[0] > 0.9);
    }
}
