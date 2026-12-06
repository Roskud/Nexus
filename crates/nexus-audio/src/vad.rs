//! Детектор голоса (VAD) и логика передачи: PTT / VAD / mute.
//!
//! VAD — энергетический с гистерезисом и «хвостом», порог задаёт пользователь (дБFS).
//! Это прототип: на Windows его дополнит VAD из WebRTC APM, но настройка порога и
//! логика PTT/VAD/mute останутся здесь.

/// Уровень кадра в дБFS (0 — максимум, тишина ~ −90).
pub fn level_dbfs(frame: &[f32]) -> f32 {
    let e = frame.iter().map(|v| v * v).sum::<f32>() / frame.len().max(1) as f32;
    10.0 * (e.max(1e-9)).log10()
}

#[derive(Clone, Debug)]
pub struct VadConfig {
    /// Порог срабатывания, дБFS (настройка «чувствительность»).
    pub threshold_db: f32,
    /// Гистерезис: выключение на столько дБ ниже порога.
    pub hysteresis_db: f32,
    /// Сколько кадров подряд выше порога нужно для включения (1 кадр = 20 мс).
    pub attack_frames: u32,
    /// «Хвост» после окончания речи, кадров (чтобы не обрезать концы слов).
    pub hangover_frames: u32,
}

impl Default for VadConfig {
    fn default() -> Self {
        Self {
            threshold_db: -45.0,
            hysteresis_db: 6.0,
            attack_frames: 1,
            hangover_frames: 20,
        }
    }
}

pub struct Vad {
    pub cfg: VadConfig,
    active: bool,
    above: u32,
    hang: u32,
}

impl Vad {
    pub fn new(cfg: VadConfig) -> Self {
        Self {
            cfg,
            active: false,
            above: 0,
            hang: 0,
        }
    }

    /// Обрабатывает кадр, возвращает «идёт речь».
    pub fn process(&mut self, level_db: f32) -> bool {
        let on = self.cfg.threshold_db;
        let off = on - self.cfg.hysteresis_db;
        if level_db >= on {
            self.above += 1;
            if self.above >= self.cfg.attack_frames {
                self.active = true;
            }
            self.hang = self.cfg.hangover_frames;
        } else {
            self.above = 0;
            if self.active {
                if level_db >= off {
                    self.hang = self.cfg.hangover_frames;
                } else if self.hang > 0 {
                    self.hang -= 1;
                } else {
                    self.active = false;
                }
            }
        }
        self.active
    }

    pub fn is_active(&self) -> bool {
        self.active
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxMode {
    PushToTalk,
    VoiceActivity,
}

/// Решает, отправлять ли кадр микрофона. Режим и mute меняются в любой момент.
pub struct TxGate {
    pub mode: TxMode,
    pub muted: bool,
    ptt_down: bool,
    /// «Хвост» после отпускания PTT, кадров.
    pub ptt_release_frames: u32,
    ptt_tail: u32,
    pub vad: Vad,
}

impl TxGate {
    pub fn new(mode: TxMode, vad: VadConfig) -> Self {
        Self {
            mode,
            muted: false,
            ptt_down: false,
            ptt_release_frames: 10,
            ptt_tail: 0,
            vad: Vad::new(vad),
        }
    }

    pub fn set_ptt(&mut self, down: bool) {
        if self.ptt_down && !down {
            self.ptt_tail = self.ptt_release_frames;
        }
        self.ptt_down = down;
    }

    /// Вызывается на каждый кадр микрофона. Возвращает «передавать».
    pub fn process(&mut self, frame: &[f32]) -> bool {
        // VAD работает всегда — для индикатора уровня и быстрого переключения режимов.
        let speech = self.vad.process(level_dbfs(frame));
        if self.muted {
            self.ptt_tail = 0;
            return false;
        }
        match self.mode {
            TxMode::VoiceActivity => speech,
            TxMode::PushToTalk => {
                if self.ptt_down {
                    true
                } else if self.ptt_tail > 0 {
                    self.ptt_tail -= 1;
                    true
                } else {
                    false
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(db: f32) -> Vec<f32> {
        let a = 10f32.powf(db / 20.0) * std::f32::consts::SQRT_2;
        (0..960).map(|i| a * (i as f32 * 0.05).sin()).collect()
    }

    #[test]
    fn level_matches_tone() {
        assert!((level_dbfs(&tone(-20.0)) + 20.0).abs() < 0.5);
    }

    #[test]
    fn vad_hysteresis_and_hangover() {
        let mut v = Vad::new(VadConfig {
            hangover_frames: 3,
            ..Default::default()
        });
        assert!(!v.process(-60.0));
        assert!(v.process(-30.0));
        // Между порогом выключения и включения — держим.
        assert!(v.process(-48.0));
        // Ниже — ещё 3 кадра хвоста, затем выключение.
        assert!(v.process(-70.0));
        assert!(v.process(-70.0));
        assert!(v.process(-70.0));
        assert!(!v.process(-70.0));
    }

    #[test]
    fn gate_modes_and_mute() {
        let loud = tone(-20.0);
        let quiet = tone(-80.0);
        let mut g = TxGate::new(TxMode::VoiceActivity, VadConfig::default());
        assert!(g.process(&loud));
        g.muted = true;
        assert!(!g.process(&loud));
        g.muted = false;
        g.mode = TxMode::PushToTalk;
        assert!(!g.process(&loud));
        g.set_ptt(true);
        assert!(g.process(&quiet));
        g.set_ptt(false);
        for _ in 0..g.ptt_release_frames {
            assert!(g.process(&quiet));
        }
        assert!(!g.process(&quiet));
    }
}
