//! Личные сообщения: серверная часть (этап 7b, 03-e2ee-identity §7.1).
//!
//! Сервер — Delivery Service для MLS-группы пары собеседников (все доверенные устройства обоих):
//! * **KeyPackage** устройств: заранее выложенные ключи, чтобы добавить устройство в группу,
//!   даже когда оно не в сети. Обычные расходуются, «последний резервный» — нет.
//! * **Очередь доставки:** каждое транспортное сообщение MLS (Commit, Welcome, сообщение) ждёт,
//!   пока его заберут все устройства-получатели (не дольше 30 дней). Когда все устройства
//!   собеседника забрали сообщение, отправитель получает «доставлено». «Прочитано» — E2EE-квитанция
//!   внутри переписки, сервер её не видит.
//! * **Порядок Commit-ов:** для пары хранится эпоха; Commit принимается только для текущей.
//! * **Архив:** каждая сторона хранит свою копию сообщения, зашифрованную своим ключом AAK
//!   (бессрочно) — так история восстанавливается на новом устройстве.
//! * **Удалить у всех** может только отправитель: удаляются обе копии в архиве и всё, что ещё в очереди.
//!
//! Писать можно, только если [`crate::social::Social::can_dm`] разрешает (нет блокировки,
//! приватность «от всех» или дружба).

use std::sync::Arc;

use rusqlite::{OptionalExtension, params};

use crate::auth::Clock;
use crate::db::{Db, DbError};

pub const MAX_DM_BYTES: usize = 60 * 1024;
pub const MAX_KEY_PACKAGES_PER_DEVICE: i64 = 100;
/// Сколько транспортное сообщение ждёт офлайн-устройство.
pub const QUEUE_TTL_S: i64 = 30 * 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    App = 1,
    Commit = 2,
    Welcome = 3,
}

impl Kind {
    pub fn from_i32(v: i32) -> Option<Kind> {
        Some(match v {
            1 => Kind::App,
            2 => Kind::Commit,
            3 => Kind::Welcome,
            _ => return None,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DmError {
    #[error("писать этому пользователю нельзя")]
    NotAllowed,
    #[error("пользователь не найден")]
    NotFound,
    #[error("эпоха устарела — примените новые сообщения и повторите")]
    StaleEpoch,
    #[error("пустое или слишком большое сообщение")]
    BadSize,
    #[error("Welcome должен быть адресован устройствам этой пары")]
    BadRecipients,
    #[error("слишком много ключей устройства")]
    TooManyKeyPackages,
    #[error("архив переполнен (квота пользователя)")]
    QuotaExceeded,
    #[error("внутренняя ошибка")]
    Db(#[from] DbError),
}

pub type DmResult<T> = Result<T, DmError>;

/// Транспортное сообщение для устройства.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmItem {
    pub id: i64,
    pub peer: i64,
    pub from_account: i64,
    pub from_device: i64,
    pub kind: i32,
    pub epoch: u64,
    pub data: Vec<u8>,
    pub created_at: i64,
}

/// Результат отправки: номер, время и кому доставить (устройства).
#[derive(Debug, Clone)]
pub struct Sent {
    pub item: DmItem,
    pub recipients: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveItem {
    pub message_id: i64,
    pub peer: i64,
    pub data: Vec<u8>,
    pub created_at: i64,
}

pub struct Dm {
    db: Db,
    clock: Arc<dyn Clock>,
    /// Квота архива на пользователя, байт.
    quota: i64,
}

fn pair(x: i64, y: i64) -> (i64, i64) {
    if x < y { (x, y) } else { (y, x) }
}

impl Dm {
    pub fn new(db: Db, clock: Arc<dyn Clock>, quota_bytes: i64) -> Self {
        Self {
            db,
            clock,
            quota: quota_bytes,
        }
    }

    /// Выложить KeyPackage устройства (и, по желанию, новый «резервный»).
    pub async fn upload_key_packages(
        &self,
        device: i64,
        packages: Vec<Vec<u8>>,
        last_resort: Option<Vec<u8>>,
    ) -> DmResult<()> {
        if packages
            .iter()
            .chain(last_resort.iter())
            .any(|p| p.is_empty() || p.len() > MAX_DM_BYTES)
        {
            return Err(DmError::BadSize);
        }
        let now = self.clock.now();
        self.db
            .write(move |tx| {
                let have: i64 = tx.query_row(
                    "SELECT count(*) FROM key_packages WHERE device_id = ?1 AND last_resort = 0",
                    [device],
                    |r| r.get(0),
                )?;
                if have + packages.len() as i64 > MAX_KEY_PACKAGES_PER_DEVICE {
                    return Ok(Err(DmError::TooManyKeyPackages));
                }
                for p in packages {
                    tx.execute(
                        "INSERT INTO key_packages(device_id, data, last_resort, created_at) VALUES (?1, ?2, 0, ?3)",
                        params![device, p, now],
                    )?;
                }
                if let Some(lr) = last_resort {
                    tx.execute("DELETE FROM key_packages WHERE device_id = ?1 AND last_resort = 1", [device])?;
                    tx.execute(
                        "INSERT INTO key_packages(device_id, data, last_resort, created_at) VALUES (?1, ?2, 1, ?3)",
                        params![device, lr, now],
                    )?;
                }
                Ok(Ok(()))
            })
            .await?
    }

    /// Сколько обычных KeyPackage осталось у устройства (клиент докладывает, когда мало).
    pub async fn key_package_count(&self, device: i64) -> DmResult<i64> {
        Ok(self
            .db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT count(*) FROM key_packages WHERE device_id = ?1 AND last_resort = 0",
                    [device],
                    |r| r.get(0),
                )?)
            })
            .await?)
    }

    /// Получить по одному KeyPackage на каждое доверенное устройство аккаунтов (кроме своего
    /// устройства). Обычные расходуются, резервный выдаётся, когда обычных нет.
    pub async fn claim_key_packages(
        &self,
        me_device: i64,
        accounts: Vec<i64>,
    ) -> DmResult<Vec<(i64, i64, Vec<u8>)>> {
        self.db
            .write(move |tx| {
                let mut out = Vec::new();
                for acc in accounts {
                    let mut st = tx.prepare(
                        "SELECT id FROM devices WHERE account_id = ?1 AND trusted = 1 AND id != ?2 ORDER BY id",
                    )?;
                    let devices: Vec<i64> = st
                        .query_map(params![acc, me_device], |r| r.get(0))?
                        .collect::<Result<_, _>>()?;
                    for d in devices {
                        let kp: Option<(i64, Vec<u8>, bool)> = tx
                            .query_row(
                                "SELECT id, data, last_resort FROM key_packages WHERE device_id = ?1 ORDER BY last_resort, id LIMIT 1",
                                [d],
                                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                            )
                            .optional()?;
                        if let Some((id, data, last_resort)) = kp {
                            if !last_resort {
                                tx.execute("DELETE FROM key_packages WHERE id = ?1", [id])?;
                            }
                            out.push((acc, d, data));
                        }
                    }
                }
                Ok(out)
            })
            .await
            .map_err(DmError::from)
    }

    /// Отправить транспортное сообщение MLS собеседнику `peer`. Права (`can_dm`) проверяет
    /// вызывающий. Для Welcome — `to_devices` (устройства пары), иначе все доверенные устройства
    /// обоих, кроме отправителя.
    #[allow(clippy::too_many_arguments)]
    pub async fn send(
        &self,
        me: i64,
        me_device: i64,
        peer: i64,
        kind: Kind,
        epoch: u64,
        data: Vec<u8>,
        to_devices: Vec<i64>,
    ) -> DmResult<Sent> {
        if data.is_empty() || data.len() > MAX_DM_BYTES {
            return Err(DmError::BadSize);
        }
        if me == peer {
            return Err(DmError::NotAllowed);
        }
        let now = self.clock.now();
        let (a, b) = pair(me, peer);
        let d2 = data.clone();
        let (id, recipients) = self
            .db
            .write(move |tx| {
                let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM accounts WHERE id = ?1)", [peer], |r| r.get(0))?;
                if !exists {
                    return Ok(Err(DmError::NotFound));
                }
                tx.execute("INSERT OR IGNORE INTO dm_pairs(a, b, epoch) VALUES (?1, ?2, 0)", params![a, b])?;
                let cur: i64 = tx.query_row("SELECT epoch FROM dm_pairs WHERE a = ?1 AND b = ?2", params![a, b], |r| r.get(0))?;
                if kind == Kind::Commit {
                    if cur as u64 != epoch {
                        return Ok(Err(DmError::StaleEpoch));
                    }
                    tx.execute("UPDATE dm_pairs SET epoch = epoch + 1 WHERE a = ?1 AND b = ?2", params![a, b])?;
                }
                let mut st = tx.prepare(
                    "SELECT id FROM devices WHERE account_id IN (?1, ?2) AND trusted = 1 AND id != ?3 ORDER BY id",
                )?;
                let all: Vec<i64> = st.query_map(params![me, peer, me_device], |r| r.get(0))?.collect::<Result<_, _>>()?;
                let recipients = if kind == Kind::Welcome {
                    if to_devices.is_empty() || to_devices.iter().any(|d| !all.contains(d)) {
                        return Ok(Err(DmError::BadRecipients));
                    }
                    to_devices
                } else {
                    all
                };
                tx.execute(
                    "INSERT INTO dm_messages(a, b, from_account, from_device, kind, epoch, data, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![a, b, me, me_device, kind as i32, epoch as i64, d2, now],
                )?;
                let id = tx.last_insert_rowid();
                for d in &recipients {
                    tx.execute("INSERT INTO dm_queue(message_id, device_id) VALUES (?1, ?2)", params![id, d])?;
                }
                if recipients.is_empty() {
                    tx.execute("UPDATE dm_messages SET data = NULL WHERE id = ?1", [id])?;
                }
                Ok(Ok((id, recipients)))
            })
            .await??;
        Ok(Sent {
            item: DmItem {
                id,
                peer,
                from_account: me,
                from_device: me_device,
                kind: kind as i32,
                epoch,
                data,
                created_at: now,
            },
            recipients,
        })
    }

    /// Неполученное устройством (после переподключения), по порядку.
    pub async fn fetch(&self, device: i64, after: i64, limit: u32) -> DmResult<Vec<DmItem>> {
        let limit = limit.clamp(1, 200);
        let acc_sql = "SELECT account_id FROM devices WHERE id = ?1";
        Ok(self
            .db
            .read(move |c| {
                let me: i64 = c.query_row(acc_sql, [device], |r| r.get(0))?;
                let mut st = c.prepare(
                    "SELECT m.id, m.a, m.b, m.from_account, m.from_device, m.kind, m.epoch, m.data, m.created_at
                     FROM dm_queue q JOIN dm_messages m ON m.id = q.message_id
                     WHERE q.device_id = ?1 AND m.id > ?2 AND m.data IS NOT NULL ORDER BY m.id LIMIT ?3",
                )?;
                let v = st
                    .query_map(params![device, after, limit], |r| {
                        let (a, b): (i64, i64) = (r.get(1)?, r.get(2)?);
                        Ok(DmItem {
                            id: r.get(0)?,
                            peer: if a == me { b } else { a },
                            from_account: r.get(3)?,
                            from_device: r.get(4)?,
                            kind: r.get(5)?,
                            epoch: r.get::<_, i64>(6)? as u64,
                            data: r.get(7)?,
                            created_at: r.get(8)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(v)
            })
            .await?)
    }

    /// Устройство забрало сообщения. Возвращает сообщения, ставшие «доставленными»
    /// (все устройства собеседника забрали): (номер, отправитель, получатель).
    pub async fn ack(&self, device: i64, ids: Vec<i64>) -> DmResult<Vec<(i64, i64, i64)>> {
        let now = self.clock.now();
        Ok(self
            .db
            .write(move |tx| {
                let mut delivered = Vec::new();
                for id in ids {
                    if tx.execute("DELETE FROM dm_queue WHERE device_id = ?1 AND message_id = ?2", params![device, id])? == 0 {
                        continue;
                    }
                    let row: Option<(i64, i64, i64, i32, Option<i64>)> = tx
                        .query_row(
                            "SELECT a, b, from_account, kind, delivered_at FROM dm_messages WHERE id = ?1",
                            [id],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                        )
                        .optional()?;
                    let Some((a, b, from, kind, delivered_at)) = row else { continue };
                    let to = if from == a { b } else { a };
                    // Все устройства собеседника забрали — «доставлено» (только для сообщений).
                    let left_peer: i64 = tx.query_row(
                        "SELECT count(*) FROM dm_queue q JOIN devices d ON d.id = q.device_id WHERE q.message_id = ?1 AND d.account_id = ?2",
                        params![id, to],
                        |r| r.get(0),
                    )?;
                    if left_peer == 0 && delivered_at.is_none() {
                        tx.execute("UPDATE dm_messages SET delivered_at = ?1 WHERE id = ?2", params![now, id])?;
                        if kind == Kind::App as i32 {
                            delivered.push((id, from, to));
                        }
                    }
                    let left: i64 = tx.query_row("SELECT count(*) FROM dm_queue WHERE message_id = ?1", [id], |r| r.get(0))?;
                    if left == 0 {
                        tx.execute("UPDATE dm_messages SET data = NULL WHERE id = ?1", [id])?;
                    }
                }
                Ok(delivered)
            })
            .await?)
    }

    /// Положить копии в свой архив (зашифрованы клиентом ключом AAK).
    pub async fn archive_put(&self, me: i64, items: Vec<(i64, i64, Vec<u8>)>) -> DmResult<()> {
        if items
            .iter()
            .any(|(_, _, d)| d.is_empty() || d.len() > MAX_DM_BYTES)
        {
            return Err(DmError::BadSize);
        }
        let now = self.clock.now();
        let quota = self.quota;
        self.db
            .write(move |tx| {
                let used: i64 = tx.query_row(
                    "SELECT coalesce(sum(length(data)), 0) FROM dm_archive WHERE account_id = ?1",
                    [me],
                    |r| r.get(0),
                )?;
                let add: i64 = items.iter().map(|(_, _, d)| d.len() as i64).sum();
                if used + add > quota {
                    return Ok(Err(DmError::QuotaExceeded));
                }
                for (message_id, peer, data) in items {
                    // Сообщение должно принадлежать этой паре (нельзя подложить чужой номер).
                    let (a, b) = pair(me, peer);
                    let ok: bool = tx.query_row(
                        "SELECT EXISTS(SELECT 1 FROM dm_messages WHERE id = ?1 AND a = ?2 AND b = ?3)",
                        params![message_id, a, b],
                        |r| r.get(0),
                    )?;
                    if !ok {
                        return Ok(Err(DmError::NotFound));
                    }
                    tx.execute(
                        "INSERT OR REPLACE INTO dm_archive(account_id, message_id, peer, data, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![me, message_id, peer, data, now],
                    )?;
                }
                Ok(Ok(()))
            })
            .await?
    }

    /// Страница своего архива переписки с `peer` (0 — все собеседники): id < `before`, по возрастанию.
    pub async fn archive_fetch(
        &self,
        me: i64,
        peer: i64,
        before: i64,
        limit: u32,
    ) -> DmResult<Vec<ArchiveItem>> {
        let before = if before <= 0 { i64::MAX } else { before };
        let limit = limit.clamp(1, 500);
        let mut v = self
            .db
            .read(move |c| {
                let mut st = c.prepare(
                    "SELECT message_id, peer, data, created_at FROM dm_archive
                     WHERE account_id = ?1 AND (?2 = 0 OR peer = ?2) AND message_id < ?3
                     ORDER BY message_id DESC LIMIT ?4",
                )?;
                let v = st
                    .query_map(params![me, peer, before, limit], |r| {
                        Ok(ArchiveItem {
                            message_id: r.get(0)?,
                            peer: r.get(1)?,
                            data: r.get(2)?,
                            created_at: r.get(3)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(v)
            })
            .await?;
        v.reverse();
        Ok(v)
    }

    /// Удалить у всех (только отправитель): обе копии архива и неполученное. Возвращает собеседника.
    pub async fn delete_for_all(&self, me: i64, message_id: i64) -> DmResult<i64> {
        self.db
            .write(move |tx| {
                let row: Option<(i64, i64, i64)> = tx
                    .query_row(
                        "SELECT a, b, from_account FROM dm_messages WHERE id = ?1",
                        [message_id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                    .optional()?;
                let Some((a, b, from)) = row else {
                    return Ok(Err(DmError::NotFound));
                };
                if from != me {
                    return Ok(Err(DmError::NotAllowed));
                }
                tx.execute(
                    "DELETE FROM dm_archive WHERE message_id = ?1 AND account_id IN (?2, ?3)",
                    params![message_id, a, b],
                )?;
                tx.execute("DELETE FROM dm_queue WHERE message_id = ?1", [message_id])?;
                tx.execute(
                    "UPDATE dm_messages SET data = NULL WHERE id = ?1",
                    [message_id],
                )?;
                Ok(Ok(if me == a { b } else { a }))
            })
            .await?
    }

    /// Удалить у себя (получатель или отправитель): только своя копия архива.
    pub async fn delete_for_me(&self, me: i64, message_id: i64) -> DmResult<()> {
        self.db
            .write(move |tx| {
                tx.execute(
                    "DELETE FROM dm_archive WHERE account_id = ?1 AND message_id = ?2",
                    params![me, message_id],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Раз в час: транспорт старше 30 дней для офлайн-устройств удаляется.
    pub async fn cleanup(&self) -> DmResult<usize> {
        let cut = self.clock.now() - QUEUE_TTL_S;
        Ok(self
            .db
            .write(move |tx| {
                let n = tx.execute(
                    "DELETE FROM dm_queue WHERE message_id IN (SELECT id FROM dm_messages WHERE created_at < ?1)",
                    [cut],
                )?;
                tx.execute(
                    "UPDATE dm_messages SET data = NULL WHERE created_at < ?1 AND data IS NOT NULL",
                    [cut],
                )?;
                Ok(n)
            })
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::SystemClock;

    async fn env() -> (Dm, Db, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("d.db"), 2).unwrap();
        // ann: устройства 1 (доверенное), 2 (доверенное); bob: 3 (доверенное), 4 (не подтверждено).
        db.write(|tx| {
            for n in ["ann", "bob"] {
                tx.execute(
                    "INSERT INTO accounts(username, password_hash, account_key, recovery_key, created_at) VALUES (?1, 'x', x'00', x'00', 0)",
                    [n],
                )?;
            }
            for (acc, key, trusted) in [(1, 1u8, 1), (1, 2, 1), (2, 3, 1), (2, 4, 0)] {
                tx.execute(
                    "INSERT INTO devices(account_id, device_key, key_alg, name, trusted, created_at) VALUES (?1, ?2, 'ed25519', 'pc', ?3, 0)",
                    params![acc, vec![key], trusted],
                )?;
            }
            Ok(())
        })
        .await
        .unwrap();
        (Dm::new(db.clone(), Arc::new(SystemClock), 1000), db, dir)
    }

    #[tokio::test]
    async fn key_packages_queue_delivery_archive_and_delete() {
        let (dm, _db, _d) = env().await;
        // KeyPackage: обычные расходуются, резервный — нет.
        dm.upload_key_packages(3, vec![vec![31], vec![32]], Some(vec![39]))
            .await
            .unwrap();
        let c = dm.claim_key_packages(1, vec![1, 2]).await.unwrap();
        // Устройство 2 (своё второе) без ключей не выдаётся, 4 не подтверждено.
        assert_eq!(c, vec![(2, 3, vec![31])]);
        assert_eq!(
            dm.claim_key_packages(1, vec![1, 2]).await.unwrap()[0].2,
            vec![32]
        );
        assert_eq!(
            dm.claim_key_packages(1, vec![1, 2]).await.unwrap()[0].2,
            vec![39]
        );
        assert_eq!(
            dm.claim_key_packages(1, vec![1, 2]).await.unwrap()[0].2,
            vec![39]
        );

        // Commit-ы по эпохам: первый на эпоху принят, повтор — отказ.
        let s = dm
            .send(1, 1, 2, Kind::Commit, 0, vec![1], vec![])
            .await
            .unwrap();
        assert_eq!(
            s.recipients,
            vec![2, 3],
            "все доверенные устройства пары, кроме отправителя"
        );
        assert!(matches!(
            dm.send(2, 3, 1, Kind::Commit, 0, vec![1], vec![]).await,
            Err(DmError::StaleEpoch)
        ));
        // Welcome — только устройствам пары.
        assert!(matches!(
            dm.send(1, 1, 2, Kind::Welcome, 1, vec![1], vec![4]).await,
            Err(DmError::BadRecipients)
        ));
        dm.send(1, 1, 2, Kind::Welcome, 1, vec![7], vec![3])
            .await
            .unwrap();

        // Сообщение: доставлено, когда все устройства собеседника забрали.
        let m = dm
            .send(1, 1, 2, Kind::App, 1, vec![9, 9], vec![])
            .await
            .unwrap()
            .item;
        let q = dm.fetch(3, 0, 10).await.unwrap();
        assert_eq!(q.iter().map(|i| i.kind).collect::<Vec<_>>(), vec![2, 3, 1]);
        assert_eq!(q[2].peer, 1);
        // Второе устройство отправителя забрало — ещё не «доставлено».
        assert!(dm.ack(2, vec![m.id]).await.unwrap().is_empty());
        let d = dm.ack(3, q.iter().map(|i| i.id).collect()).await.unwrap();
        assert_eq!(d, vec![(m.id, 1, 2)]);
        assert!(dm.fetch(3, 0, 10).await.unwrap().is_empty());

        // Архив: своя копия, квота, чужой номер не подложить.
        dm.archive_put(1, vec![(m.id, 2, vec![1; 100])])
            .await
            .unwrap();
        dm.archive_put(2, vec![(m.id, 1, vec![2; 100])])
            .await
            .unwrap();
        assert!(matches!(
            dm.archive_put(1, vec![(m.id, 2, vec![1; 2000])]).await,
            Err(DmError::BadSize | DmError::QuotaExceeded)
        ));
        assert_eq!(
            dm.archive_fetch(2, 1, 0, 10).await.unwrap()[0].data,
            vec![2; 100]
        );
        // Удалить у всех — только отправитель; обе копии исчезают.
        assert!(matches!(
            dm.delete_for_all(2, m.id).await,
            Err(DmError::NotAllowed)
        ));
        assert_eq!(dm.delete_for_all(1, m.id).await.unwrap(), 2);
        assert!(dm.archive_fetch(2, 1, 0, 10).await.unwrap().is_empty());
        assert!(dm.archive_fetch(1, 2, 0, 10).await.unwrap().is_empty());
    }
}
