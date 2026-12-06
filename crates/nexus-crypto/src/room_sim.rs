//! Симулятор комнаты с E2EE: смена участников во время разговора (риск R-3).
//!
//! Модель:
//! * Сервер (Delivery Service) выполняет операции состава **по одной**: вход (External Commit по
//!   GroupInfo) или удаление (внешнее предложение Remove → назначенный участник коммитит).
//!   Сообщения сервера каждому участнику идут по одному TCP-соединению — порядок сохраняется
//!   (предложение всегда приходит раньше Commit-а, который на него ссылается).
//! * Говорящие шлют кадр SFrame каждые 20 мс; SFU пересылает его всем в комнате и, для проверки
//!   безопасности, недавно удалённым (как если бы злоумышленник перехватывал трафик).
//! * Задержки: медиа 20–60 мс, служебные сообщения 20–150 мс, независимо для каждого участника —
//!   поэтому кадры новой эпохи могут прийти раньше Commit-а.
//!
//! Метрики: доля кадров, которые законный слушатель не смог расшифровать («обрывы»), утечки
//! к удалённым, нарушения обратной секретности, размер и стоимость Commit-ов, время входа.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::time::Instant;

use crate::room::{KeyPolicy, Member, ServerSender, message_epoch};

#[derive(Clone, Debug)]
pub struct SimCfg {
    pub min_members: usize,
    pub max_members: usize,
    pub churn_ms: u64,
    pub duration_ms: u64,
    pub talkers: usize,
    pub media_delay_ms: (u64, u64),
    pub signal_delay_ms: (u64, u64),
    pub policy: KeyPolicy,
    /// Удержание на приёме кадров ещё неизвестной (будущей) эпохи до прихода Commit-а, мс (0 — выкл.).
    pub hold_ms: u64,
    pub seed: u64,
}

impl Default for SimCfg {
    fn default() -> Self {
        Self {
            min_members: 4,
            max_members: 16,
            churn_ms: 700,
            duration_ms: 60_000,
            talkers: 3,
            media_delay_ms: (20, 60),
            signal_delay_ms: (20, 150),
            policy: KeyPolicy::default(),
            hold_ms: 500,
            seed: 1,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SimReport {
    pub joins: u64,
    pub removes: u64,
    pub epochs: u64,
    pub rejected: u64,
    /// Кадры, которые законный слушатель должен был расшифровать.
    pub legit_rx: u64,
    /// Из них не расшифрованы (слышимый обрыв).
    pub glitches: u64,
    /// Расшифрованы после удержания (пришли раньше Commit-а): число и задержка удержания p95, мс.
    pub held_recovered: u64,
    pub hold_p95_ms: u64,
    pub glitch_pct: f64,
    /// Кадры, расшифрованные удалённым участником после применения Commit-а об удалении у отправителя.
    pub leaks: u64,
    /// Наибольшее время от удаления (Commit принят сервером) до последнего расшифрованного им кадра, мс.
    pub leak_max_ms: u64,
    /// Новый участник расшифровал кадр эпохи до своего входа.
    pub backward_violations: u64,
    pub commit_bytes_avg: f64,
    pub group_info_bytes_avg: f64,
    /// Обработка Commit-а одним участником, мкс (среднее / максимум).
    pub commit_process_us_avg: f64,
    pub commit_process_us_max: u64,
    /// Создание External Commit новым участником, мкс.
    pub join_build_us_avg: f64,
    /// От запроса на вход до подтверждения сервером, мс (среднее / максимум, включая очередь).
    pub join_latency_ms_avg: f64,
    pub join_latency_ms_max: u64,
    /// SFrame: шифрование / расшифровка кадра 120 байт, мкс.
    pub sframe_enc_us: f64,
    pub sframe_dec_us: f64,
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn range(&mut self, (lo, hi): (u64, u64)) -> u64 {
        lo + self.next() % (hi - lo + 1)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Joining,
    Active,
    Removed,
}

struct SimMember {
    m: Member,
    state: State,
    join_epoch: u64,
    /// Эпоха, созданная Commit-ом об удалении, и время его принятия сервером.
    removed: Option<(u64, u64)>,
    join_requested: u64,
    /// Время, до которого занят служебный канал к участнику (FIFO).
    sig_busy: u64,
    /// Удержанные кадры будущей эпохи: (данные, эпоха, время прихода).
    held: Vec<(Vec<u8>, u64, u64)>,
}

enum Ev {
    Churn,
    Media,
    Frame {
        to: usize,
        data: Vec<u8>,
        epoch: u64,
        sender_active: bool,
        sent_at: u64,
    },
    /// Новый участник получил GroupInfo и строит External Commit.
    JoinStart {
        id: usize,
        group_info: Vec<u8>,
    },
    /// Сообщение пришло на сервер.
    DsSubmit {
        from: usize,
        data: Vec<u8>,
    },
    /// Служебное сообщение пришло участнику.
    Deliver {
        to: usize,
        data: Vec<u8>,
        is_proposal_for_commit: bool,
    },
    /// Сервер подтвердил Commit автору.
    Ack {
        to: usize,
        accepted: bool,
    },
}

enum Op {
    Join(usize),
    Remove(usize),
}

struct Sim {
    cfg: SimCfg,
    rng: Rng,
    now: u64,
    seq: u64,
    heap: BinaryHeap<Reverse<(u64, u64)>>,
    events: HashMap<u64, Ev>,
    members: Vec<SimMember>,
    server: ServerSender,
    ds_epoch: u64,
    ds_group_info: Vec<u8>,
    ds_group_id: Vec<u8>,
    /// Индексы листьев, которые знает сервер (видит внешние Commit-ы и сам инициирует удаления).
    ds_leaf: HashMap<usize, u32>,
    in_flight: Option<(Op, Option<usize>)>,
    queue: VecDeque<Op>,
    r: SimReport,
    commit_bytes: Vec<usize>,
    gi_bytes: Vec<usize>,
    commit_us: Vec<u64>,
    join_us: Vec<u64>,
    join_lat: Vec<u64>,
    enc_t: (u128, u64),
    dec_t: (u128, u64),
    hold_times: Vec<u64>,
}

impl Sim {
    fn at(&mut self, t: u64, ev: Ev) {
        self.seq += 1;
        self.heap.push(Reverse((t, self.seq)));
        self.events.insert(self.seq, ev);
    }

    fn signal(&mut self, to: usize, data: Vec<u8>, is_proposal_for_commit: bool) {
        let d = self.rng.range(self.cfg.signal_delay_ms);
        let t = (self.now + d).max(self.members[to].sig_busy + 1);
        self.members[to].sig_busy = t;
        self.at(
            t,
            Ev::Deliver {
                to,
                data,
                is_proposal_for_commit,
            },
        );
    }

    fn active_ids(&self) -> Vec<usize> {
        (0..self.members.len())
            .filter(|&i| self.members[i].state == State::Active)
            .collect()
    }

    /// После Commit-а — повторить удержанные кадры; просроченные считаются обрывом.
    fn retry_held(&mut self, to: usize) {
        let now = self.now;
        let held = std::mem::take(&mut self.members[to].held);
        for (data, epoch, t) in held {
            if now - t > self.cfg.hold_ms {
                // Слишком поздно: jitter buffer уже не сможет его сыграть.
                self.r.glitches += 1;
            } else if self.members[to].m.decrypt(&data, now).is_ok() {
                self.r.held_recovered += 1;
                self.hold_times.push(now - t);
            } else if epoch <= self.members[to].m.epoch().unwrap_or(0) {
                self.r.glitches += 1;
            } else {
                self.members[to].held.push((data, epoch, t));
            }
        }
    }

    fn start_next_op(&mut self) {
        if self.in_flight.is_some() {
            return;
        }
        let Some(op) = self.queue.pop_front() else {
            return;
        };
        match op {
            Op::Join(id) => {
                let gi = self.ds_group_info.clone();
                let d = self.rng.range(self.cfg.signal_delay_ms);
                self.at(self.now + d, Ev::JoinStart { id, group_info: gi });
                self.in_flight = Some((Op::Join(id), None));
            }
            Op::Remove(victim) => {
                let active = self.active_ids();
                if self.members[victim].state != State::Active || active.len() < 2 {
                    return self.start_next_op();
                }
                let committer = *active.iter().find(|&&i| i != victim).unwrap();
                // Сервер знает состав (метаданные): индекс листа удаляемого.
                let leaf = self.ds_leaf[&victim];
                let prop = self
                    .server
                    .propose_remove(&self.ds_group_id, self.ds_epoch, leaf);
                for &i in &active {
                    self.signal(i, prop.clone(), i == committer);
                }
                self.in_flight = Some((Op::Remove(victim), Some(committer)));
            }
        }
    }

    fn handle(&mut self, ev: Ev) {
        match ev {
            Ev::Churn => {
                let active = self.active_ids().len()
                    + self
                        .members
                        .iter()
                        .filter(|m| m.state == State::Joining)
                        .count();
                let join = if active <= self.cfg.min_members {
                    true
                } else if active >= self.cfg.max_members {
                    false
                } else {
                    self.rng.next().is_multiple_of(2)
                };
                if join {
                    let id = self.members.len();
                    self.members.push(SimMember {
                        m: Member::new(&format!("m{id}"), self.cfg.policy),
                        state: State::Joining,
                        join_epoch: 0,
                        removed: None,
                        join_requested: self.now,
                        sig_busy: 0,
                        held: Vec::new(),
                    });
                    self.queue.push_back(Op::Join(id));
                } else {
                    // Удаляем случайного, кроме первых `talkers` (чтобы говорящие оставались).
                    let cands: Vec<usize> = self
                        .active_ids()
                        .into_iter()
                        .skip(self.cfg.talkers)
                        .collect();
                    if !cands.is_empty() {
                        let v = cands[(self.rng.next() % cands.len() as u64) as usize];
                        self.queue.push_back(Op::Remove(v));
                    }
                }
                self.start_next_op();
                let t = self.now + self.cfg.churn_ms;
                self.at(t, Ev::Churn);
            }
            Ev::Media => {
                let active = self.active_ids();
                for &i in &active {
                    if !self.members[i].held.is_empty() {
                        self.retry_held(i);
                    }
                }
                let talkers: Vec<usize> = active.iter().copied().take(self.cfg.talkers).collect();
                let recent_removed: Vec<usize> = (0..self.members.len())
                    .filter(|&i| {
                        self.members[i]
                            .removed
                            .is_some_and(|(_, t)| self.now < t + 5000)
                    })
                    .collect();
                for s in talkers {
                    let payload = vec![0x5au8; 120];
                    let t0 = Instant::now();
                    let Ok(data) = self.members[s].m.encrypt(&payload, self.now) else {
                        continue;
                    };
                    self.enc_t.0 += t0.elapsed().as_nanos();
                    self.enc_t.1 += 1;
                    let epoch = self.members[s].m.send_epoch().unwrap();
                    for &r in active.iter().chain(recent_removed.iter()) {
                        if r == s {
                            continue;
                        }
                        let d = self.rng.range(self.cfg.media_delay_ms);
                        self.at(
                            self.now + d,
                            Ev::Frame {
                                to: r,
                                data: data.clone(),
                                epoch,
                                sender_active: true,
                                sent_at: self.now,
                            },
                        );
                    }
                }
                let t = self.now + 20;
                self.at(t, Ev::Media);
            }
            Ev::Frame {
                to,
                data,
                epoch,
                sender_active,
                sent_at,
            } => {
                let now = self.now;
                let t0 = Instant::now();
                let ok = self.members[to].m.decrypt(&data, now).is_ok();
                self.dec_t.0 += t0.elapsed().as_nanos();
                self.dec_t.1 += 1;
                let mem = &self.members[to];
                match mem.state {
                    State::Active => {
                        if epoch < mem.join_epoch {
                            if ok {
                                self.r.backward_violations += 1;
                            }
                        } else if sender_active {
                            self.r.legit_rx += 1;
                            let future = epoch > mem.m.epoch().unwrap_or(0);
                            if !ok && future && self.cfg.hold_ms > 0 {
                                self.members[to].held.push((data, epoch, now));
                            } else if !ok {
                                self.r.glitches += 1;
                            }
                        }
                    }
                    State::Removed => {
                        // Злонамеренный удалённый сохранил ключи: утечка — любой кадр, отправленный
                        // после принятия Commit-а об удалении и им расшифрованный.
                        if let Some((rem_epoch, rem_t)) = mem.removed
                            && ok
                            && sent_at > rem_t
                        {
                            self.r.leaks += 1;
                            self.r.leak_max_ms = self.r.leak_max_ms.max(sent_at - rem_t);
                            if epoch >= rem_epoch {
                                // Кадр эпохи после удаления — это была бы настоящая ошибка криптографии.
                                self.r.backward_violations += 1;
                            }
                        }
                    }
                    State::Joining => {}
                }
            }
            Ev::JoinStart { id, group_info } => {
                let t0 = Instant::now();
                match self.members[id].m.join_external(&group_info, self.now) {
                    Ok(commit) => {
                        self.join_us.push(t0.elapsed().as_micros() as u64);
                        let d = self.rng.range(self.cfg.signal_delay_ms);
                        self.at(
                            self.now + d,
                            Ev::DsSubmit {
                                from: id,
                                data: commit,
                            },
                        );
                    }
                    Err(e) => panic!("join failed: {e}"),
                }
            }
            Ev::DsSubmit { from, data } => {
                let accepted = message_epoch(&data) == Some(self.ds_epoch);
                if !accepted {
                    self.r.rejected += 1;
                } else {
                    self.ds_epoch += 1;
                    self.r.epochs += 1;
                    self.commit_bytes.push(data.len());
                    let mut targets = self.active_ids();
                    // Удаляемому Commit не отправляем: моделируем злонамеренного, который сохраняет ключи.
                    let victim = match &self.in_flight {
                        Some((Op::Remove(v), _)) => Some(*v),
                        _ => None,
                    };
                    targets.retain(|&i| i != from && Some(i) != victim);
                    for i in targets {
                        self.signal(i, data.clone(), false);
                    }
                }
                let d = self.rng.range(self.cfg.signal_delay_ms);
                self.at(self.now + d, Ev::Ack { to: from, accepted });
            }
            Ev::Deliver {
                to,
                data,
                is_proposal_for_commit,
            } => {
                if self.members[to].state == State::Removed {
                    return;
                }
                let t0 = Instant::now();
                let res = self.members[to].m.handle(&data, self.now);
                let us = t0.elapsed().as_micros() as u64;
                if let Err(e) = res {
                    panic!("member {to} failed to process message: {e}");
                }
                if !is_proposal_for_commit {
                    self.commit_us.push(us);
                }
                self.retry_held(to);
                if self.members[to].state == State::Active && !self.members[to].m.is_active() {
                    // Commit об удалении: участник перестал быть членом группы.
                    self.members[to].state = State::Removed;
                }
                if is_proposal_for_commit {
                    let commit = self.members[to].m.commit_pending().expect("commit");
                    let d = self.rng.range(self.cfg.signal_delay_ms);
                    self.at(
                        self.now + d,
                        Ev::DsSubmit {
                            from: to,
                            data: commit,
                        },
                    );
                }
            }
            Ev::Ack { to, accepted } => {
                let (op, _) = self.in_flight.take().expect("op in flight");
                match op {
                    Op::Join(id) => {
                        assert_eq!(id, to);
                        if accepted {
                            let m = &mut self.members[id];
                            m.state = State::Active;
                            m.join_epoch = m.m.epoch().unwrap();
                            let leaf = m.m.leaf().unwrap();
                            self.ds_leaf.insert(id, leaf);
                            self.r.joins += 1;
                            self.join_lat.push(self.now - m.join_requested);
                            self.ds_group_info = m.m.group_info().unwrap();
                            self.gi_bytes.push(self.ds_group_info.len());
                        } else {
                            self.members[id].m.abort_join();
                            self.queue.push_front(Op::Join(id));
                        }
                    }
                    Op::Remove(victim) => {
                        if accepted {
                            self.members[to].m.confirm_commit(self.now).unwrap();
                            self.retry_held(to);
                            self.r.removes += 1;
                            // Удалённому больше не шлём служебные сообщения.
                            let rem_epoch = self.members[to].m.epoch().unwrap();
                            self.members[victim].removed = Some((rem_epoch, self.now));
                            self.ds_leaf.remove(&victim);
                            self.members[victim].state = State::Removed;
                            self.ds_group_info = self.members[to].m.group_info().unwrap();
                            self.gi_bytes.push(self.ds_group_info.len());
                        } else {
                            self.members[to].m.reject_commit().unwrap();
                            self.queue.push_front(Op::Remove(victim));
                        }
                    }
                }
                self.start_next_op();
            }
        }
    }
}

pub fn run(cfg: SimCfg) -> SimReport {
    let server = ServerSender::new();
    let mut first = Member::new("m0", cfg.policy);
    let gi = first.create_room(&server, 0).unwrap();
    let ds_group_id = first.group_id().unwrap();
    let mut sim = Sim {
        rng: Rng(cfg.seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1),
        cfg,
        now: 0,
        seq: 0,
        heap: BinaryHeap::new(),
        events: HashMap::new(),
        members: vec![SimMember {
            m: first,
            state: State::Active,
            join_epoch: 0,
            removed: None,
            join_requested: 0,
            sig_busy: 0,
            held: Vec::new(),
        }],
        server,
        ds_epoch: 0,
        ds_group_info: gi,
        ds_group_id,
        ds_leaf: HashMap::from([(0usize, 0u32)]),
        in_flight: None,
        queue: VecDeque::new(),
        r: SimReport::default(),
        commit_bytes: Vec::new(),
        gi_bytes: Vec::new(),
        commit_us: Vec::new(),
        join_us: Vec::new(),
        join_lat: Vec::new(),
        enc_t: (0, 0),
        dec_t: (0, 0),
        hold_times: Vec::new(),
    };
    sim.at(1, Ev::Churn);
    sim.at(2, Ev::Media);
    while let Some(Reverse((t, id))) = sim.heap.pop() {
        if t > sim.cfg.duration_ms {
            break;
        }
        sim.now = t;
        let ev = sim.events.remove(&id).unwrap();
        sim.handle(ev);
    }
    let avg = |v: &[usize]| {
        if v.is_empty() {
            0.0
        } else {
            v.iter().sum::<usize>() as f64 / v.len() as f64
        }
    };
    let avg64 = |v: &[u64]| {
        if v.is_empty() {
            0.0
        } else {
            v.iter().sum::<u64>() as f64 / v.len() as f64
        }
    };
    // Кадры, оставшиеся в удержании к концу, — обрывы.
    let leftover: u64 = sim.members.iter().map(|m| m.held.len() as u64).sum();
    let mut r = sim.r;
    r.glitches += leftover;
    sim.hold_times.sort_unstable();
    r.hold_p95_ms = sim
        .hold_times
        .get(((sim.hold_times.len().max(1) - 1) as f64 * 0.95) as usize)
        .copied()
        .unwrap_or(0);
    r.glitch_pct = r.glitches as f64 * 100.0 / r.legit_rx.max(1) as f64;
    r.commit_bytes_avg = avg(&sim.commit_bytes);
    r.group_info_bytes_avg = avg(&sim.gi_bytes);
    r.commit_process_us_avg = avg64(&sim.commit_us);
    r.commit_process_us_max = sim.commit_us.iter().copied().max().unwrap_or(0);
    r.join_build_us_avg = avg64(&sim.join_us);
    r.join_latency_ms_avg = avg64(&sim.join_lat);
    r.join_latency_ms_max = sim.join_lat.iter().copied().max().unwrap_or(0);
    r.sframe_enc_us = sim.enc_t.0 as f64 / 1000.0 / sim.enc_t.1.max(1) as f64;
    r.sframe_dec_us = sim.dec_t.0 as f64 / 1000.0 / sim.dec_t.1.max(1) as f64;
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn churn_keeps_voice_and_security() {
        let r = run(SimCfg {
            duration_ms: 20_000,
            ..Default::default()
        });
        assert!(r.joins >= 5 && r.removes >= 2, "{r:?}");
        assert_eq!(r.backward_violations, 0, "{r:?}");
        assert!(r.glitch_pct < 0.1, "{r:?}");
        // Удалённый может слышать не дольше задержки переключения + сеть.
        assert!(
            r.leak_max_ms <= KeyPolicy::default().switch_delay_ms + 200,
            "{r:?}"
        );
    }
}
