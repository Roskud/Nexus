//! Адаптивный jitter buffer для голоса (облегчённый аналог NetEq).
//!
//! * Оценка джиттера: относительная задержка пакетов `прибытие − RTP-время` в скользящем окне;
//!   целевая задержка = квантиль(0,95) − минимум + запас, в пределах [min, max].
//!   Растёт сразу, уменьшается медленно (10 мс/с) — чтобы не «качаться».
//! * Воспроизведение тянет звуковое устройство по одному кадру (20 мс):
//!   есть кадр → декодируем; нет, но есть следующий → восстанавливаем из FEC; иначе PLC.
//! * Управление размером буфера: если буфер долго больше цели — «ускорение» (выбрасываем один кадр,
//!   предпочтительно тихий, с плавным переходом); если меньше — «растяжение» (вставляем PLC-кадр
//!   на тихом месте). Это компенсирует и смену цели, и дрейф часов отправителя и звуковой карты.
//! * Начало реплики после тишины (DTX): буфер заново набирает целевую задержку.
//!
//! Время передаётся снаружи (микросекунды) — модуль детерминирован и тестируется без часов.

use std::collections::{BTreeMap, VecDeque};

use crate::codec::FrameDecoder;
use crate::{FRAME_SAMPLES, FRAME_US, SAMPLE_RATE};

#[derive(Clone, Debug)]
pub struct JitterConfig {
    pub min_delay_ms: u32,
    pub max_delay_ms: u32,
    /// Фиксированная задержка вместо адаптивной (для сравнения).
    pub fixed_delay_ms: Option<u32>,
    /// Квантиль относительной задержки, который должен покрываться буфером.
    pub quantile: f32,
    /// Окно оценки, мс.
    pub window_ms: u32,
    /// Сколько пустых кадров подряд считать окончанием реплики.
    pub idle_frames: u32,
}

impl Default for JitterConfig {
    fn default() -> Self {
        Self {
            min_delay_ms: 20,
            max_delay_ms: 300,
            fixed_delay_ms: None,
            quantile: 0.90,
            window_ms: 4000,
            idle_frames: 5,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    /// Обычный декодированный кадр.
    Normal,
    /// Кадр восстановлен из FEC следующего пакета.
    Fec,
    /// Маскировка потери (пакета нет).
    Plc,
    /// Вставленный кадр для увеличения буфера.
    Expand,
    /// Тишина (буфер пуст, реплики нет).
    Silence,
}

/// Результат одного вытягивания кадра.
#[derive(Clone, Copy, Debug)]
pub struct Played {
    pub kind: FrameKind,
    /// RTP-время (расширенное) воспроизведённого кадра, если он соответствует пакету.
    pub ts: Option<u64>,
    /// Если кадр был «ускорен», здесь RTP-время выброшенного кадра.
    pub dropped_ts: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct JitterStats {
    pub normal: u64,
    pub fec: u64,
    pub plc: u64,
    pub expand: u64,
    /// Кадры ожидания при пустом буфере (всплеск задержки или конец реплики).
    pub wait: u64,
    /// Из них — ожидания посреди речи (после них воспроизведение продолжилось): слышимое растягивание.
    pub wait_mid_speech: u64,
    pub silence: u64,
    pub accelerate: u64,
    pub late: u64,
    pub duplicate: u64,
    pub target_sum_ms: f64,
    pub target_n: u64,
}

impl JitterStats {
    pub fn mean_target_ms(&self) -> f64 {
        if self.target_n == 0 {
            0.0
        } else {
            self.target_sum_ms / self.target_n as f64
        }
    }
}

struct Pkt {
    payload: Vec<u8>,
    arrival_us: u64,
}

const TS_STEP: u64 = FRAME_SAMPLES as u64;

pub struct JitterBuffer {
    cfg: JitterConfig,
    packets: BTreeMap<u64, Pkt>,
    last_ext: Option<u64>,
    next_ts: Option<u64>,
    /// Всё, что раньше этого времени, уже сыграно или пропущено (защита от опоздавших пакетов).
    floor_ts: Option<u64>,
    playing: bool,
    delays: VecDeque<(u64, i64)>,
    /// Моменты, когда замечены потери внутри реплики (разрыв в 1–2 кадра).
    losses: VecDeque<u64>,
    /// Сглаженный уровень буфера, мкс (для решений об ускорении/растяжении).
    level_ema: f64,
    last_inserted: Option<u64>,
    target_us: u64,
    high_count: u32,
    frames_since_scale: u32,
    empty_count: u32,
    last_energy: f32,
    scratch: Vec<f32>,
    pub stats: JitterStats,
}

fn ts_to_us(ts: u64) -> i64 {
    (ts as i128 * 1_000_000 / SAMPLE_RATE as i128) as i64
}

fn energy(x: &[f32]) -> f32 {
    x.iter().map(|v| v * v).sum::<f32>() / x.len() as f32
}

/// Порог «тихого» кадра для мест ускорения/растяжения (~ −40 dBFS).
const QUIET_ENERGY: f32 = 1e-4;

impl JitterBuffer {
    pub fn new(cfg: JitterConfig) -> Self {
        let target_us = cfg.fixed_delay_ms.unwrap_or(cfg.min_delay_ms.max(40)) as u64 * 1000;
        Self {
            cfg,
            packets: BTreeMap::new(),
            last_ext: None,
            next_ts: None,
            floor_ts: None,
            playing: false,
            delays: VecDeque::new(),
            losses: VecDeque::new(),
            level_ema: 0.0,
            last_inserted: None,
            target_us,
            high_count: 0,
            frames_since_scale: 0,
            empty_count: 0,
            last_energy: 0.0,
            scratch: vec![0.0; FRAME_SAMPLES],
            stats: JitterStats::default(),
        }
    }

    pub fn target_ms(&self) -> f64 {
        self.target_us as f64 / 1000.0
    }

    /// Текущий объём буфера (от следующего кадра до последнего полученного), мкс.
    pub fn level_us(&self) -> u64 {
        match (self.next_ts, self.packets.keys().next_back()) {
            (Some(n), Some(&max)) if max >= n => {
                (max + TS_STEP - n) * 1_000_000 / SAMPLE_RATE as u64
            }
            _ => 0,
        }
    }

    fn unwrap_ts(&mut self, ts: u32) -> u64 {
        let ext = match self.last_ext {
            None => ts as u64 + (1u64 << 32),
            Some(last) => {
                let diff = ts.wrapping_sub(last as u32) as i32 as i64;
                (last as i64 + diff) as u64
            }
        };
        if self.last_ext.is_none_or(|l| ext > l) {
            self.last_ext = Some(ext);
        }
        ext
    }

    /// Пакет пришёл из сети.
    pub fn push(&mut self, rtp_ts: u32, payload: &[u8], now_us: u64) {
        let ext = self.unwrap_ts(rtp_ts);
        if self.floor_ts.is_some_and(|f| ext < f) {
            self.stats.late += 1;
            return;
        }
        if self.packets.contains_key(&ext) {
            self.stats.duplicate += 1;
            return;
        }
        // Разрыв в 1–2 кадра от последнего полученного — признак потерь (не пауза DTX).
        if let Some(prev) = self.last_inserted
            && ext > prev
        {
            let gap = (ext - prev) / TS_STEP;
            if (2..=3).contains(&gap) {
                self.losses.push_back(now_us);
            }
        }
        self.last_inserted = Some(self.last_inserted.map_or(ext, |l| l.max(ext)));
        self.packets.insert(
            ext,
            Pkt {
                payload: payload.to_vec(),
                arrival_us: now_us,
            },
        );

        // Оценка джиттера.
        let rel = now_us as i64 - ts_to_us(ext);
        self.delays.push_back((now_us, rel));
        let window = self.cfg.window_ms as u64 * 1000;
        while self
            .delays
            .front()
            .is_some_and(|(t, _)| now_us.saturating_sub(*t) > window)
        {
            self.delays.pop_front();
        }
        self.update_target(now_us);
    }

    fn update_target(&mut self, now_us: u64) {
        if let Some(f) = self.cfg.fixed_delay_ms {
            self.target_us = f as u64 * 1000;
            return;
        }
        let mut v: Vec<i64> = self.delays.iter().map(|(_, d)| *d).collect();
        if v.is_empty() {
            return;
        }
        v.sort_unstable();
        let min = v[0];
        let q = v[((v.len() - 1) as f32 * self.cfg.quantile) as usize];
        while self
            .losses
            .front()
            .is_some_and(|t| now_us.saturating_sub(*t) > 10_000_000)
        {
            self.losses.pop_front();
        }
        // Джиттер + полкадра запаса на разбиение по кадрам.
        let mut want = (q - min).max(0) as u64 + FRAME_US / 2;
        // Редкие всплески не учитываем: их поглощает ожидание при пустом буфере (см. pop),
        // а постоянное удержание буфера на высоте пика лишь увеличивало задержку (замер этапа 2b).
        // Были потери — нужен ещё кадр, чтобы к моменту воспроизведения пришёл пакет с FEC.
        if !self.losses.is_empty() {
            want += FRAME_US;
        }
        let want = want.clamp(
            self.cfg.min_delay_ms as u64 * 1000,
            self.cfg.max_delay_ms as u64 * 1000,
        );
        if want > self.target_us {
            self.target_us = want;
        } else {
            // Медленное снижение: ~10 мс в секунду при 50 пакетах/с.
            self.target_us = want.max(self.target_us.saturating_sub(200));
        }
    }

    /// Звуковое устройство просит следующий кадр (960 отсчётов).
    pub fn pop(&mut self, now_us: u64, dec: &mut dyn FrameDecoder, out: &mut [f32]) -> Played {
        debug_assert_eq!(out.len(), FRAME_SAMPLES);
        self.stats.target_sum_ms += self.target_ms();
        self.stats.target_n += 1;
        self.frames_since_scale = self.frames_since_scale.saturating_add(1);

        if !self.playing {
            // Предзаполнение: ждём, пока самый старый пакет пролежит целевое время.
            let start = self
                .packets
                .iter()
                .next()
                .map(|(&ts, p)| (ts, p.arrival_us));
            match start {
                Some((ts, arrival))
                    if now_us.saturating_sub(arrival) + FRAME_US / 2 >= self.target_us =>
                {
                    self.playing = true;
                    self.next_ts = Some(ts);
                    self.empty_count = 0;
                    self.level_ema = 0.0;
                }
                _ => return self.silence(out),
            }
        }

        let n = self.next_ts.unwrap();
        // Выбросить всё, что старше следующего кадра.
        while let Some((&k, _)) = self.packets.iter().next() {
            if k < n {
                self.packets.remove(&k);
            } else {
                break;
            }
        }

        if self.packets.is_empty() {
            self.empty_count += 1;
            if self.empty_count > self.cfg.idle_frames {
                // Конец реплики (DTX): начнём заново с предзаполнением.
                self.playing = false;
                self.floor_ts = Some(n);
                self.next_ts = None;
                return self.silence(out);
            }
            // Буфер пуст посреди реплики — скорее всего всплеск задержки: ждём (растягиваем звук),
            // не сдвигая позицию, чтобы задержанные пакеты были сыграны, а не выброшены.
            dec.conceal(out);
            self.stats.wait += 1;
            return Played {
                kind: FrameKind::Expand,
                ts: None,
                dropped_ts: None,
            };
        }
        self.stats.wait_mid_speech += self.empty_count as u64;
        self.empty_count = 0;

        // Разрыв больше 3 кадров (новая реплика после короткой паузы или длинная пачка потерь):
        // переходим сразу к первому пакету, а не «шагаем» через разрыв по кадру.
        let mut n = n;
        let first = *self.packets.keys().next().unwrap();
        if first > n + 3 * TS_STEP {
            n = first;
            self.advance(n);
        }

        let raw_level = self.level_us() as f64;
        self.level_ema = if self.level_ema == 0.0 {
            raw_level
        } else {
            self.level_ema * 0.9 + raw_level * 0.1
        };
        let level = self.level_ema as u64;
        let has_n = self.packets.contains_key(&n);
        let has_n1 = self.packets.contains_key(&(n + TS_STEP));

        // Ускорение: буфер долго больше цели.
        if level > self.target_us + FRAME_US * 3 / 2 && has_n && has_n1 {
            self.high_count += 1;
        } else {
            self.high_count = 0;
        }
        if self.high_count >= 3 && self.frames_since_scale >= 2 {
            let quiet = self.last_energy < QUIET_ENERGY;
            if quiet || self.high_count >= 25 || level > self.target_us + FRAME_US * 4 {
                let a = self.packets.remove(&n).unwrap();
                dec.decode(&a.payload, &mut self.scratch);
                let b = self.packets.remove(&(n + TS_STEP)).unwrap();
                dec.decode(&b.payload, out);
                // Плавный переход 5 мс от выброшенного кадра к следующему.
                let xf = SAMPLE_RATE as usize / 200;
                for (i, (o, a)) in out.iter_mut().zip(self.scratch.iter()).take(xf).enumerate() {
                    let w = i as f32 / xf as f32;
                    *o = a * (1.0 - w) + *o * w;
                }
                self.last_energy = energy(out);
                self.advance(n + 2 * TS_STEP);
                self.level_ema -= FRAME_US as f64;
                self.high_count = 0;
                self.frames_since_scale = 0;
                self.stats.accelerate += 1;
                self.stats.normal += 1;
                return Played {
                    kind: FrameKind::Normal,
                    ts: Some(n + TS_STEP),
                    dropped_ts: Some(n),
                };
            }
        }

        // Растяжение: буфер заметно меньше цели — вставляем кадр на тихом месте.
        if level + FRAME_US * 3 / 2 < self.target_us
            && has_n
            && self.frames_since_scale >= 5
            && self.last_energy < QUIET_ENERGY
        {
            dec.conceal(out);
            self.level_ema += FRAME_US as f64;
            self.frames_since_scale = 0;
            self.stats.expand += 1;
            return Played {
                kind: FrameKind::Expand,
                ts: None,
                dropped_ts: None,
            };
        }

        if let Some(p) = self.packets.remove(&n) {
            dec.decode(&p.payload, out);
            self.last_energy = energy(out);
            self.advance(n + TS_STEP);
            self.stats.normal += 1;
            return Played {
                kind: FrameKind::Normal,
                ts: Some(n),
                dropped_ts: None,
            };
        }
        if let Some(p) = self.packets.get(&(n + TS_STEP)) {
            dec.decode_fec(&p.payload, out);
            self.last_energy = energy(out);
            self.advance(n + TS_STEP);
            self.stats.fec += 1;
            return Played {
                kind: FrameKind::Fec,
                ts: Some(n),
                dropped_ts: None,
            };
        }
        dec.conceal(out);
        self.advance(n + TS_STEP);
        self.stats.plc += 1;
        Played {
            kind: FrameKind::Plc,
            ts: None,
            dropped_ts: None,
        }
    }

    fn advance(&mut self, next: u64) {
        self.next_ts = Some(next);
        self.floor_ts = Some(next);
    }

    fn silence(&mut self, out: &mut [f32]) -> Played {
        out.fill(0.0);
        self.last_energy = 0.0;
        self.stats.silence += 1;
        Played {
            kind: FrameKind::Silence,
            ts: None,
            dropped_ts: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Тестовый декодер: кадр заполняется значением из первого байта.
    struct Fake;
    impl FrameDecoder for Fake {
        fn decode(&mut self, p: &[u8], out: &mut [f32]) {
            out.fill(p[0] as f32 / 255.0);
        }
        fn decode_fec(&mut self, _p: &[u8], out: &mut [f32]) {
            out.fill(0.5);
        }
        fn conceal(&mut self, out: &mut [f32]) {
            out.fill(0.0);
        }
    }

    fn run(cfg: JitterConfig, arrivals: &[(u32, u64)], pulls: usize) -> (Vec<Played>, JitterStats) {
        let mut jb = JitterBuffer::new(cfg);
        let mut out = vec![0.0; FRAME_SAMPLES];
        let mut res = Vec::new();
        let mut i = 0;
        for k in 0..pulls {
            let now = k as u64 * FRAME_US;
            while i < arrivals.len() && arrivals[i].1 <= now {
                jb.push(arrivals[i].0, &[10], arrivals[i].1);
                i += 1;
            }
            res.push(jb.pop(now, &mut Fake, &mut out));
        }
        (res, jb.stats.clone())
    }

    #[test]
    fn ideal_network_plays_everything_without_concealment() {
        let arr: Vec<(u32, u64)> = (0..200)
            .map(|k| ((k * 960) as u32, k as u64 * FRAME_US + 30_000))
            .collect();
        let (_, s) = run(JitterConfig::default(), &arr, 260);
        assert_eq!(s.normal, 200);
        // After the last packet the buffer conceals up to `idle_frames` before declaring end of talkspurt.
        assert_eq!(s.fec + s.expand + s.plc, 0);
        assert!(s.wait <= JitterConfig::default().idle_frames as u64);
        assert!(s.mean_target_ms() <= 40.0, "target {}", s.mean_target_ms());
    }

    #[test]
    fn single_loss_is_recovered_from_fec() {
        let arr: Vec<(u32, u64)> = (0..100)
            .filter(|k| *k != 50)
            .map(|k| ((k * 960) as u32, k as u64 * FRAME_US + 30_000))
            .collect();
        let (_, s) = run(JitterConfig::default(), &arr, 150);
        assert_eq!(s.fec, 1);
        assert_eq!(s.normal, 99);
    }

    #[test]
    fn rtp_timestamp_wraparound() {
        let base = u32::MAX - 960 * 10;
        let arr: Vec<(u32, u64)> = (0..50u32)
            .map(|k| (base.wrapping_add(k * 960), k as u64 * FRAME_US + 30_000))
            .collect();
        let (_, s) = run(JitterConfig::default(), &arr, 100);
        assert_eq!(s.normal, 50);
        assert_eq!(s.late + s.plc, 0);
        assert!(s.wait <= JitterConfig::default().idle_frames as u64);
    }

    #[test]
    fn target_grows_with_jitter() {
        // Каждый 10-й пакет задерживается на 80 мс.
        let arr: Vec<(u32, u64)> = {
            let mut v: Vec<(u32, u64)> = (0..500)
                .map(|k| {
                    (
                        (k * 960) as u32,
                        k as u64 * FRAME_US + 30_000 + if k % 10 == 0 { 80_000 } else { 0 },
                    )
                })
                .collect();
            v.sort_by_key(|x| x.1);
            v
        };
        let mut jb = JitterBuffer::new(JitterConfig::default());
        for (ts, t) in &arr {
            jb.push(*ts, &[1], *t);
        }
        assert!(jb.target_ms() >= 80.0, "target {}", jb.target_ms());
    }
}
