//! Delivery Service MLS для голосовых комнат (этап 5b-2).
//!
//! Сервер **не участвует** в группе MLS и не видит ключей (решение 08 §8): он только
//! * выполняет операции состава по одной на комнату (вход или удаление), чтобы два Commit-а
//!   одной эпохи не столкнулись;
//! * хранит последнюю GroupInfo (для входящих по External Commit) и номер эпохи;
//! * пересылает принятый Commit остальным участникам группы.
//!
//! Удаление ушедшего коммитит **назначенный участник** (устройство с наименьшим id среди
//! оставшихся). Не ответил вовремя — назначается следующий по кругу. Входящий, не приславший Commit
//! вовремя, пропускается (он может войти заново).
//!
//! Эпоху Commit-а объявляет клиент: сервер её не проверяет криптографически. Ложная эпоха
//! вредит только самому лжецу — остальные участники отвергнут чужой Commit при обработке
//! (OpenMLS проверяет эпоху и подпись), а сервер выдаст операцию заново.
//!
//! Модуль без ввода-вывода: методы возвращают список событий «кому что отправить».

use std::collections::{BTreeSet, HashMap, VecDeque};

use nexus_proto::{MlsCommitted, MlsJoin, MlsRemove, RoomRef, event::Kind as Ev};

/// Сколько ждать ответа на операцию, мс.
pub const OP_TIMEOUT_MS: u64 = 10_000;
/// Предел размера GroupInfo и Commit-а (кадр протокола — 64 КиБ).
pub const MAX_MLS_BYTES: usize = 60 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Join(i64),
    Remove(i64),
}

#[derive(Debug)]
struct Inflight {
    op: Op,
    operator: i64,
    deadline: u64,
}

#[derive(Debug, Default)]
struct RoomDs {
    epoch: u64,
    group_info: Option<Vec<u8>>,
    /// Устройства, состоящие в группе MLS.
    members: BTreeSet<i64>,
    queue: VecDeque<Op>,
    inflight: Option<Inflight>,
    /// Не ответивший исполнитель: следующее удаление поручается тому, кто после него.
    skip_after: Option<i64>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DsError {
    #[error("нет такой операции в комнате (возможно, истекло время)")]
    NoSuchOp,
    #[error("эпоха устарела")]
    StaleEpoch,
    #[error("слишком большое сообщение MLS")]
    TooLarge,
    #[error("пустой Commit или GroupInfo")]
    Empty,
}

/// Событие для отправки устройству.
pub type Out = (i64, Ev);

pub struct Ds {
    rooms: HashMap<i64, RoomDs>,
    /// Ключ устройства для `MlsRemove` (клиент находит лист по сертификату).
    device_keys: HashMap<i64, Vec<u8>>,
    timeout_ms: u64,
}

impl Default for Ds {
    fn default() -> Self {
        Self::new(OP_TIMEOUT_MS)
    }
}

impl Ds {
    pub fn new(timeout_ms: u64) -> Self {
        Self {
            rooms: HashMap::new(),
            device_keys: HashMap::new(),
            timeout_ms,
        }
    }

    /// Устройство вошло в комнату (голос): встаёт в очередь на вход в группу.
    pub fn join(&mut self, room: i64, device: i64, device_key: Vec<u8>, now: u64) -> Vec<Out> {
        self.device_keys.insert(device, device_key);
        let r = self.rooms.entry(room).or_default();
        let queued = r.queue.contains(&Op::Join(device))
            || r.inflight
                .as_ref()
                .is_some_and(|f| f.op == Op::Join(device));
        if !r.members.contains(&device) && !queued {
            r.queue.retain(|&o| o != Op::Remove(device));
            r.queue.push_back(Op::Join(device));
        }
        self.pump(room, now)
    }

    /// Устройство вышло из комнаты (или отключилось).
    pub fn leave(&mut self, room: i64, device: i64, now: u64) -> Vec<Out> {
        let Some(r) = self.rooms.get_mut(&room) else {
            return vec![];
        };
        r.queue.retain(|&o| o != Op::Join(device));
        let mut reissue = false;
        if let Some(f) = &r.inflight {
            if f.op == Op::Join(device) {
                // Входящий ушёл, не закончив вход: его Commit больше не примем.
                r.inflight = None;
            } else if f.operator == device {
                // Ушёл назначенный исполнитель — выдать операцию другому.
                reissue = true;
            }
        }
        if r.members.contains(&device) && !r.queue.contains(&Op::Remove(device)) {
            r.queue.push_back(Op::Remove(device));
        }
        let mut out = vec![];
        if reissue {
            let f = r.inflight.take().expect("inflight");
            r.queue.push_front(f.op);
        }
        out.extend(self.pump(room, now));
        out
    }

    /// Комната удалена: забыть её состояние.
    pub fn drop_room(&mut self, room: i64) {
        self.rooms.remove(&room);
    }

    /// Первый участник создал группу.
    pub fn group_created(
        &mut self,
        room: i64,
        device: i64,
        group_info: Vec<u8>,
        now: u64,
    ) -> Result<Vec<Out>, DsError> {
        if group_info.len() > MAX_MLS_BYTES {
            return Err(DsError::TooLarge);
        }
        if group_info.is_empty() {
            return Err(DsError::Empty);
        }
        let r = self.rooms.get_mut(&room).ok_or(DsError::NoSuchOp)?;
        let ok = r.members.is_empty()
            && r.inflight
                .as_ref()
                .is_some_and(|f| f.op == Op::Join(device) && f.operator == device);
        if !ok {
            return Err(DsError::NoSuchOp);
        }
        r.inflight = None;
        r.epoch = 0;
        r.group_info = Some(group_info);
        r.members.insert(device);
        Ok(self.pump(room, now))
    }

    /// Commit от исполнителя текущей операции.
    pub fn commit(
        &mut self,
        room: i64,
        device: i64,
        epoch: u64,
        commit: Vec<u8>,
        group_info: Vec<u8>,
        now: u64,
    ) -> Result<Vec<Out>, DsError> {
        if commit.len() > MAX_MLS_BYTES || group_info.len() > MAX_MLS_BYTES {
            return Err(DsError::TooLarge);
        }
        if commit.is_empty() || group_info.is_empty() {
            return Err(DsError::Empty);
        }
        let r = self.rooms.get_mut(&room).ok_or(DsError::NoSuchOp)?;
        let op = match &r.inflight {
            Some(f) if f.operator == device && !r.members.is_empty() => f.op,
            _ => return Err(DsError::NoSuchOp),
        };
        if epoch != r.epoch {
            // Исполнитель отстал: выдадим операцию заново с актуальным состоянием.
            let f = r.inflight.take().expect("inflight");
            r.queue.push_front(f.op);
            return Err(DsError::StaleEpoch);
        }
        r.inflight = None;
        let mut out: Vec<Out> = r
            .members
            .iter()
            // Автору — нет (применит по подтверждению), удаляемому — тоже: он уже вышел.
            .filter(|&&d| d != device && op != Op::Remove(d))
            .map(|&d| {
                (
                    d,
                    Ev::MlsCommitted(MlsCommitted {
                        room_id: room,
                        epoch,
                        commit: commit.clone(),
                    }),
                )
            })
            .collect();
        match op {
            Op::Join(d) => {
                r.members.insert(d);
            }
            Op::Remove(d) => {
                r.members.remove(&d);
            }
        }
        r.epoch += 1;
        r.group_info = Some(group_info);
        out.extend(self.pump(room, now));
        Ok(out)
    }

    /// Истёкшие операции: удаление — другому участнику, вход — пропустить.
    pub fn tick(&mut self, now: u64) -> Vec<Out> {
        let expired: Vec<i64> = self
            .rooms
            .iter()
            .filter(|(_, r)| r.inflight.as_ref().is_some_and(|f| now >= f.deadline))
            .map(|(&id, _)| id)
            .collect();
        let mut out = vec![];
        for room in expired {
            let r = self.rooms.get_mut(&room).expect("room");
            let f = r.inflight.take().expect("inflight");
            match f.op {
                Op::Join(d) => tracing::warn!("room {room}: device {d} did not finish MLS join"),
                Op::Remove(d) => {
                    tracing::warn!(
                        "room {room}: device {} did not commit removal of {d}, reassigning",
                        f.operator
                    );
                    // Поручить следующему по кругу. Если молчащий действительно пропал, его
                    // соединение закроется по таймауту и он будет удалён обычным порядком.
                    r.skip_after = Some(f.operator);
                    r.queue.push_front(f.op);
                }
            }
            out.extend(self.pump(room, now));
        }
        out
    }

    pub fn epoch(&self, room: i64) -> Option<u64> {
        self.rooms.get(&room).map(|r| r.epoch)
    }

    pub fn group_members(&self, room: i64) -> Vec<i64> {
        self.rooms
            .get(&room)
            .map(|r| r.members.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Запустить следующую операцию, если комната свободна.
    fn pump(&mut self, room: i64, now: u64) -> Vec<Out> {
        let Some(r) = self.rooms.get_mut(&room) else {
            return vec![];
        };
        while r.inflight.is_none() {
            let Some(op) = r.queue.pop_front() else {
                break;
            };
            match op {
                Op::Join(d) if r.members.is_empty() => {
                    r.group_info = None;
                    r.epoch = 0;
                    r.inflight = Some(Inflight {
                        op,
                        operator: d,
                        deadline: now + self.timeout_ms,
                    });
                    return vec![(d, Ev::MlsCreate(RoomRef { room_id: room }))];
                }
                Op::Join(d) => {
                    let Some(gi) = r.group_info.clone() else {
                        continue;
                    };
                    r.inflight = Some(Inflight {
                        op,
                        operator: d,
                        deadline: now + self.timeout_ms,
                    });
                    return vec![(
                        d,
                        Ev::MlsJoin(MlsJoin {
                            room_id: room,
                            epoch: r.epoch,
                            group_info: gi,
                        }),
                    )];
                }
                Op::Remove(d) => {
                    if !r.members.contains(&d) {
                        continue;
                    }
                    let after = r.skip_after.take().unwrap_or(i64::MIN);
                    let pick = r
                        .members
                        .range(after.saturating_add(1)..)
                        .chain(r.members.range(..=after))
                        .find(|&&m| m != d)
                        .copied();
                    let Some(operator) = pick else {
                        // Ушёл последний — группа больше не нужна; следующий вход создаст новую.
                        r.members.clear();
                        r.group_info = None;
                        continue;
                    };
                    r.inflight = Some(Inflight {
                        op,
                        operator,
                        deadline: now + self.timeout_ms,
                    });
                    return vec![(
                        operator,
                        Ev::MlsRemove(MlsRemove {
                            room_id: room,
                            epoch: r.epoch,
                            device_id: d,
                            device_key: self.device_keys.get(&d).cloned().unwrap_or_default(),
                        }),
                    )];
                }
            }
        }
        if r.inflight.is_none() && r.members.is_empty() && r.queue.is_empty() {
            self.rooms.remove(&room);
        }
        vec![]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gi(n: u8) -> Vec<u8> {
        vec![n; 8]
    }

    #[test]
    fn ops_are_serialized_and_stale_commits_rejected() {
        let mut ds = Ds::new(1000);
        let out = ds.join(1, 10, vec![10], 0);
        assert!(matches!(out.as_slice(), [(10, Ev::MlsCreate(_))]));
        // Пока группа не создана, следующие ждут.
        assert!(ds.join(1, 11, vec![11], 0).is_empty());
        assert!(ds.join(1, 12, vec![12], 0).is_empty());
        let out = ds.group_created(1, 10, gi(0), 1).unwrap();
        let [(11, Ev::MlsJoin(j))] = out.as_slice() else {
            panic!("{out:?}")
        };
        assert_eq!((j.epoch, j.group_info.clone()), (0, gi(0)));
        // Чужой Commit или повтор создания — отказ.
        assert_eq!(
            ds.commit(1, 12, 0, vec![1], gi(1), 2),
            Err(DsError::NoSuchOp)
        );
        assert_eq!(ds.group_created(1, 11, gi(0), 2), Err(DsError::NoSuchOp));
        // Commit 11 рассылается 10, затем очередь 12.
        let out = ds.commit(1, 11, 0, vec![1], gi(1), 2).unwrap();
        assert!(matches!(&out[0], (10, Ev::MlsCommitted(c)) if c.epoch == 0));
        assert!(matches!(&out[1], (12, Ev::MlsJoin(j)) if j.epoch == 1 && j.group_info == gi(1)));
        // Устаревшая эпоха — отказ и повторная выдача.
        assert_eq!(
            ds.commit(1, 12, 0, vec![2], gi(2), 3),
            Err(DsError::StaleEpoch)
        );
        let out = ds.tick(3);
        assert!(out.is_empty());
        let out = ds.leave(1, 99, 3); // не участник — ничего
        assert!(matches!(out.as_slice(), [(12, Ev::MlsJoin(j))] if j.epoch == 1));
        ds.commit(1, 12, 1, vec![2], gi(2), 4).unwrap();
        assert_eq!(ds.group_members(1), vec![10, 11, 12]);
        assert_eq!(ds.epoch(1), Some(2));
    }

    #[test]
    fn removal_by_designated_member_and_reassignment() {
        let mut ds = Ds::new(1000);
        ds.join(1, 10, vec![10], 0);
        ds.group_created(1, 10, gi(0), 0).unwrap();
        ds.join(1, 11, vec![11], 0);
        ds.commit(1, 11, 0, vec![1], gi(1), 0).unwrap();
        ds.join(1, 12, vec![12], 0);
        ds.commit(1, 12, 1, vec![1], gi(2), 0).unwrap();
        // 11 ушёл: удаляет назначенный (наименьший id) — 10.
        let out = ds.leave(1, 11, 10);
        let [(10, Ev::MlsRemove(rm))] = out.as_slice() else {
            panic!("{out:?}")
        };
        assert_eq!(
            (rm.device_id, rm.device_key.clone(), rm.epoch),
            (11, vec![11], 2)
        );
        // 10 молчит — через таймаут удаление поручается следующему, 12.
        let out = ds.tick(1010);
        assert!(matches!(out.as_slice(), [(12, Ev::MlsRemove(rm))] if rm.device_id == 11));
        // Опоздавший Commit от 10 уже не принимается.
        assert_eq!(
            ds.commit(1, 10, 2, vec![8], gi(3), 1011),
            Err(DsError::NoSuchOp)
        );
        let out = ds.commit(1, 12, 2, vec![9], gi(3), 1011).unwrap();
        assert!(matches!(out.as_slice(), [(10, Ev::MlsCommitted(c))] if c.commit == vec![9]));
        // 10 отключился — его удаляет 12.
        let out = ds.leave(1, 10, 1012);
        assert!(matches!(out.as_slice(), [(12, Ev::MlsRemove(rm))] if rm.device_id == 10));
        ds.commit(1, 12, 3, vec![1], gi(4), 1012).unwrap();
        assert_eq!(ds.group_members(1), vec![12]);
        // Ушёл последний — группа забыта, следующий создаёт новую.
        assert!(ds.leave(1, 12, 1013).is_empty());
        assert_eq!(ds.epoch(1), None);
        assert!(matches!(
            ds.join(1, 13, vec![13], 1014).as_slice(),
            [(13, Ev::MlsCreate(_))]
        ));
    }

    #[test]
    fn joiner_leaving_or_timing_out_is_skipped() {
        let mut ds = Ds::new(1000);
        ds.join(1, 10, vec![10], 0);
        ds.group_created(1, 10, gi(0), 0).unwrap();
        ds.join(1, 11, vec![11], 0);
        ds.join(1, 12, vec![12], 0);
        // 11 ушёл, не войдя в группу — сразу очередь 12, удалять 11 не нужно.
        let out = ds.leave(1, 11, 1);
        assert!(matches!(out.as_slice(), [(12, Ev::MlsJoin(_))]));
        // 12 не ответил — пропущен.
        assert!(ds.tick(1001).is_empty());
        assert_eq!(ds.group_members(1), vec![10]);
        // Первый ушёл до создания группы — создаёт следующий.
        let mut ds = Ds::new(1000);
        ds.join(2, 20, vec![20], 0);
        ds.join(2, 21, vec![21], 0);
        assert!(matches!(
            ds.leave(2, 20, 1).as_slice(),
            [(21, Ev::MlsCreate(_))]
        ));
    }
}
