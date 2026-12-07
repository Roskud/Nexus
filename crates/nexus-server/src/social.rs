//! Друзья, заявки, блокировки, статусы и приватность личных сообщений (этап 7a, ТЗ п. 12).
//!
//! * Заявка → принятие или отклонение. Встречная заявка принимается автоматически.
//! * Блокировка (01-requirements B-5) убирает дружбу и заявки в обе стороны, запрещает ЛС, заявки
//!   и видимость статуса. Заблокированный не узнаёт о блокировке: ему отвечают так же, как при
//!   любом другом запрете.
//! * Статусы: online, away, dnd, invisible + свой текст. Invisible для других выглядит как «не в сети»
//!   (в голосовой комнате участник виден всегда — A-8).
//! * Приватность ЛС: от всех или только от друзей.

use std::sync::Arc;

use rusqlite::{OptionalExtension, params};

use crate::auth::Clock;
use crate::db::{Db, DbError};

/// Предел исходящих заявок без ответа (защита от рассылки).
pub const MAX_PENDING_REQUESTS: i64 = 100;
pub const MAX_STATUS_TEXT: usize = 128;

#[derive(Debug, thiserror::Error)]
pub enum SocialError {
    #[error("пользователь не найден")]
    NotFound,
    #[error("нельзя")]
    NotAllowed,
    #[error("вы уже друзья")]
    AlreadyFriends,
    #[error("заявка уже отправлена")]
    AlreadyRequested,
    #[error("слишком много заявок без ответа")]
    TooManyRequests,
    #[error("статус: до 128 символов")]
    BadStatus,
    #[error("внутренняя ошибка")]
    Db(#[from] DbError),
}

pub type SocialResult<T> = Result<T, SocialError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Online,
    Away,
    Dnd,
    Invisible,
}

impl Status {
    pub fn parse(s: &str) -> Option<Status> {
        Some(match s {
            "online" => Status::Online,
            "away" => Status::Away,
            "dnd" => Status::Dnd,
            "invisible" => Status::Invisible,
            _ => return None,
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Online => "online",
            Status::Away => "away",
            Status::Dnd => "dnd",
            Status::Invisible => "invisible",
        }
    }
}

/// Пользователь глазами другого (статус уже с учётом Invisible и блокировок — см. [`Social::view`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserView {
    pub id: i64,
    pub username: String,
    /// "online" | "away" | "dnd" | "offline"
    pub status: String,
    pub status_text: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SocialList {
    pub friends: Vec<UserView>,
    pub incoming: Vec<UserView>,
    pub outgoing: Vec<UserView>,
    pub blocked: Vec<UserView>,
}

/// Что изменилось у кого (для событий).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Touched(pub Vec<i64>);

pub struct Social {
    db: Db,
    clock: Arc<dyn Clock>,
}

fn pair(x: i64, y: i64) -> (i64, i64) {
    if x < y { (x, y) } else { (y, x) }
}

impl Social {
    pub fn new(db: Db, clock: Arc<dyn Clock>) -> Self {
        Self { db, clock }
    }

    pub async fn find(&self, username: &str) -> SocialResult<i64> {
        let u = username.trim().to_string();
        self.db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT id FROM accounts WHERE username = ?1 COLLATE NOCASE",
                    [u],
                    |r| r.get(0),
                )
                .optional()?)
            })
            .await?
            .ok_or(SocialError::NotFound)
    }

    pub async fn is_blocked_either(&self, x: i64, y: i64) -> SocialResult<bool> {
        Ok(self
            .db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM blocks WHERE (blocker = ?1 AND blocked = ?2) OR (blocker = ?2 AND blocked = ?1))",
                    params![x, y],
                    |r| r.get(0),
                )?)
            })
            .await?)
    }

    pub async fn are_friends(&self, x: i64, y: i64) -> SocialResult<bool> {
        let (a, b) = pair(x, y);
        Ok(self
            .db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM friends WHERE a = ?1 AND b = ?2)",
                    params![a, b],
                    |r| r.get(0),
                )?)
            })
            .await?)
    }

    /// Может ли `from` писать в ЛС `to`: нет блокировки и (у `to` «от всех» или они друзья).
    pub async fn can_dm(&self, from: i64, to: i64) -> SocialResult<bool> {
        if from == to {
            return Ok(true);
        }
        if self.is_blocked_either(from, to).await? {
            return Ok(false);
        }
        let friends_only: Option<bool> = self
            .db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT dm_friends_only FROM accounts WHERE id = ?1",
                    [to],
                    |r| r.get(0),
                )
                .optional()?)
            })
            .await?;
        match friends_only {
            None => Err(SocialError::NotFound),
            Some(false) => Ok(true),
            Some(true) => self.are_friends(from, to).await,
        }
    }

    /// Отправить заявку. Если встречная уже есть — сразу дружба. Возвращает, кого уведомить.
    pub async fn request(&self, me: i64, target: i64) -> SocialResult<Touched> {
        if me == target {
            return Err(SocialError::NotAllowed);
        }
        let now = self.clock.now();
        let (a, b) = pair(me, target);
        self.db
            .write(move |tx| {
                let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM accounts WHERE id = ?1)", [target], |r| r.get(0))?;
                if !exists {
                    return Ok(Err(SocialError::NotFound));
                }
                let blocked: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM blocks WHERE (blocker = ?1 AND blocked = ?2) OR (blocker = ?2 AND blocked = ?1))",
                    params![me, target],
                    |r| r.get(0),
                )?;
                if blocked {
                    return Ok(Err(SocialError::NotAllowed));
                }
                let friends: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM friends WHERE a = ?1 AND b = ?2)", params![a, b], |r| r.get(0))?;
                if friends {
                    return Ok(Err(SocialError::AlreadyFriends));
                }
                // Встречная заявка — это согласие.
                let reverse = tx.execute("DELETE FROM friend_requests WHERE from_id = ?1 AND to_id = ?2", params![target, me])?;
                if reverse > 0 {
                    tx.execute("INSERT INTO friends(a, b, since) VALUES (?1, ?2, ?3)", params![a, b, now])?;
                    return Ok(Ok(Touched(vec![me, target])));
                }
                let pending: i64 = tx.query_row("SELECT count(*) FROM friend_requests WHERE from_id = ?1", [me], |r| r.get(0))?;
                if pending >= MAX_PENDING_REQUESTS {
                    return Ok(Err(SocialError::TooManyRequests));
                }
                let n = tx.execute(
                    "INSERT OR IGNORE INTO friend_requests(from_id, to_id, created_at) VALUES (?1, ?2, ?3)",
                    params![me, target, now],
                )?;
                if n == 0 {
                    return Ok(Err(SocialError::AlreadyRequested));
                }
                Ok(Ok(Touched(vec![me, target])))
            })
            .await?
    }

    /// Принять (`accept`) или отклонить заявку от `from`.
    pub async fn respond(&self, me: i64, from: i64, accept: bool) -> SocialResult<Touched> {
        let now = self.clock.now();
        let (a, b) = pair(me, from);
        self.db
            .write(move |tx| {
                let n = tx.execute(
                    "DELETE FROM friend_requests WHERE from_id = ?1 AND to_id = ?2",
                    params![from, me],
                )?;
                if n == 0 {
                    return Ok(Err(SocialError::NotFound));
                }
                if accept {
                    tx.execute(
                        "INSERT OR IGNORE INTO friends(a, b, since) VALUES (?1, ?2, ?3)",
                        params![a, b, now],
                    )?;
                }
                Ok(Ok(Touched(vec![me, from])))
            })
            .await?
    }

    /// Отозвать свою заявку.
    pub async fn cancel(&self, me: i64, to: i64) -> SocialResult<Touched> {
        let n = self
            .db
            .write(move |tx| {
                Ok(tx.execute(
                    "DELETE FROM friend_requests WHERE from_id = ?1 AND to_id = ?2",
                    params![me, to],
                )?)
            })
            .await?;
        if n == 0 {
            return Err(SocialError::NotFound);
        }
        Ok(Touched(vec![me, to]))
    }

    pub async fn remove_friend(&self, me: i64, other: i64) -> SocialResult<Touched> {
        let (a, b) = pair(me, other);
        let n = self
            .db
            .write(move |tx| {
                Ok(tx.execute("DELETE FROM friends WHERE a = ?1 AND b = ?2", params![a, b])?)
            })
            .await?;
        if n == 0 {
            return Err(SocialError::NotFound);
        }
        Ok(Touched(vec![me, other]))
    }

    /// Заблокировать: дружба и заявки в обе стороны удаляются.
    pub async fn block(&self, me: i64, target: i64) -> SocialResult<Touched> {
        if me == target {
            return Err(SocialError::NotAllowed);
        }
        let now = self.clock.now();
        let (a, b) = pair(me, target);
        self.db
            .write(move |tx| {
                let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM accounts WHERE id = ?1)", [target], |r| r.get(0))?;
                if !exists {
                    return Ok(Err(SocialError::NotFound));
                }
                tx.execute("INSERT OR IGNORE INTO blocks(blocker, blocked, created_at) VALUES (?1, ?2, ?3)", params![me, target, now])?;
                tx.execute("DELETE FROM friends WHERE a = ?1 AND b = ?2", params![a, b])?;
                tx.execute(
                    "DELETE FROM friend_requests WHERE (from_id = ?1 AND to_id = ?2) OR (from_id = ?2 AND to_id = ?1)",
                    params![me, target],
                )?;
                Ok(Ok(Touched(vec![me, target])))
            })
            .await?
    }

    pub async fn unblock(&self, me: i64, target: i64) -> SocialResult<Touched> {
        let n = self
            .db
            .write(move |tx| {
                Ok(tx.execute(
                    "DELETE FROM blocks WHERE blocker = ?1 AND blocked = ?2",
                    params![me, target],
                )?)
            })
            .await?;
        if n == 0 {
            return Err(SocialError::NotFound);
        }
        Ok(Touched(vec![me]))
    }

    pub async fn set_status(&self, me: i64, status: Status, text: &str) -> SocialResult<()> {
        let text = text.trim().to_string();
        if text.chars().count() > MAX_STATUS_TEXT || text.chars().any(char::is_control) {
            return Err(SocialError::BadStatus);
        }
        let st = status.as_str();
        self.db
            .write(move |tx| {
                tx.execute(
                    "UPDATE accounts SET status = ?1, status_text = ?2 WHERE id = ?3",
                    params![st, text, me],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub async fn set_dm_friends_only(&self, me: i64, friends_only: bool) -> SocialResult<()> {
        self.db
            .write(move |tx| {
                tx.execute(
                    "UPDATE accounts SET dm_friends_only = ?1 WHERE id = ?2",
                    params![friends_only, me],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Свои настройки: (статус, текст, ЛС только от друзей).
    pub async fn my_settings(&self, me: i64) -> SocialResult<(String, String, bool)> {
        self.db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT status, status_text, dm_friends_only FROM accounts WHERE id = ?1",
                    [me],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?)
            })
            .await?
            .ok_or(SocialError::NotFound)
    }

    /// Друзья аккаунта (их уведомляем о смене присутствия).
    pub async fn friends_of(&self, me: i64) -> SocialResult<Vec<i64>> {
        Ok(self
            .db
            .read(move |c| {
                let mut st = c.prepare(
                    "SELECT b FROM friends WHERE a = ?1 UNION SELECT a FROM friends WHERE b = ?1",
                )?;
                let v = st
                    .query_map([me], |r| r.get(0))?
                    .collect::<Result<Vec<i64>, _>>()?;
                Ok(v)
            })
            .await?)
    }

    /// Пользователи глазами `viewer`. Статус виден только друзьям (и самому себе); Invisible и
    /// блокировка показываются как «не в сети». `online` — кто сейчас подключён.
    pub async fn view(
        &self,
        viewer: i64,
        ids: Vec<i64>,
        online: impl Fn(i64) -> bool,
    ) -> SocialResult<Vec<UserView>> {
        type Row = (i64, String, String, String, bool, bool);
        let rows: Vec<Row> = self
            .db
            .read(move |c| {
                let mut st = c.prepare_cached(
                    "SELECT a.id, a.username, a.status, a.status_text,
                            EXISTS(SELECT 1 FROM friends f WHERE (f.a = min(a.id, ?1) AND f.b = max(a.id, ?1))),
                            EXISTS(SELECT 1 FROM blocks k WHERE (k.blocker = a.id AND k.blocked = ?1) OR (k.blocker = ?1 AND k.blocked = a.id))
                     FROM accounts a WHERE a.id = ?2",
                )?;
                let mut out = Vec::with_capacity(ids.len());
                for id in ids {
                    if let Some(r) = st
                        .query_row(params![viewer, id], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?))
                        })
                        .optional()?
                    {
                        out.push(r);
                    }
                }
                Ok(out)
            })
            .await?;
        Ok(rows
            .into_iter()
            .map(|(id, username, status, text, friend, blocked)| {
                let me = id == viewer;
                let visible = (friend || me) && !blocked;
                let shown = if !visible || !online(id) || (status == "invisible" && !me) {
                    "offline".to_string()
                } else {
                    status
                };
                UserView {
                    id,
                    username,
                    status: shown,
                    status_text: if visible { text } else { String::new() },
                }
            })
            .collect())
    }

    pub async fn list(&self, me: i64, online: impl Fn(i64) -> bool) -> SocialResult<SocialList> {
        let ids = |sql: &'static str| async move {
            self.db
                .read(move |c| {
                    let mut st = c.prepare(sql)?;
                    let v = st
                        .query_map([me], |r| r.get(0))?
                        .collect::<Result<Vec<i64>, _>>()?;
                    Ok(v)
                })
                .await
        };
        let friends = self.friends_of(me).await?;
        let incoming =
            ids("SELECT from_id FROM friend_requests WHERE to_id = ?1 ORDER BY created_at").await?;
        let outgoing =
            ids("SELECT to_id FROM friend_requests WHERE from_id = ?1 ORDER BY created_at").await?;
        let blocked =
            ids("SELECT blocked FROM blocks WHERE blocker = ?1 ORDER BY created_at").await?;
        Ok(SocialList {
            friends: self.view(me, friends, &online).await?,
            incoming: self.view(me, incoming, &online).await?,
            outgoing: self.view(me, outgoing, &online).await?,
            blocked: self.view(me, blocked, &online).await?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::SystemClock;

    async fn env() -> (Social, Db, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("s.db"), 2).unwrap();
        for n in ["ann", "bob", "cid"] {
            let n = n.to_string();
            db.write(move |tx| {
                tx.execute(
                    "INSERT INTO accounts(username, password_hash, account_key, recovery_key, created_at) VALUES (?1, 'x', x'00', x'00', 0)",
                    [n],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        }
        (Social::new(db.clone(), Arc::new(SystemClock)), db, dir)
    }

    #[tokio::test]
    async fn requests_friends_blocks_privacy_and_visibility() {
        let (s, _db, _d) = env().await;
        let (ann, bob, cid) = (1, 2, 3);
        assert_eq!(s.find("BOB").await.unwrap(), bob);
        assert!(matches!(
            s.request(ann, ann).await,
            Err(SocialError::NotAllowed)
        ));
        s.request(ann, bob).await.unwrap();
        assert!(matches!(
            s.request(ann, bob).await,
            Err(SocialError::AlreadyRequested)
        ));
        let l = s.list(bob, |_| true).await.unwrap();
        assert_eq!(l.incoming[0].username, "ann");
        // Статус не друга не виден.
        assert_eq!(l.incoming[0].status, "offline");
        s.respond(bob, ann, true).await.unwrap();
        assert!(s.are_friends(ann, bob).await.unwrap());
        assert!(matches!(
            s.request(bob, ann).await,
            Err(SocialError::AlreadyFriends)
        ));
        // Встречная заявка = согласие.
        s.request(cid, ann).await.unwrap();
        s.request(ann, cid).await.unwrap();
        assert!(s.are_friends(ann, cid).await.unwrap());

        // Статусы: друг видит away и свой текст; invisible — «не в сети»; не подключён — тоже.
        s.set_status(bob, Status::Away, "обед").await.unwrap();
        let v = s.view(ann, vec![bob], |_| true).await.unwrap();
        assert_eq!(
            (v[0].status.as_str(), v[0].status_text.as_str()),
            ("away", "обед")
        );
        assert_eq!(
            s.view(ann, vec![bob], |_| false).await.unwrap()[0].status,
            "offline"
        );
        s.set_status(bob, Status::Invisible, "").await.unwrap();
        assert_eq!(
            s.view(ann, vec![bob], |_| true).await.unwrap()[0].status,
            "offline"
        );
        assert_eq!(
            s.view(bob, vec![bob], |_| true).await.unwrap()[0].status,
            "invisible"
        );
        assert!(matches!(
            s.set_status(bob, Status::Online, &"x".repeat(129)).await,
            Err(SocialError::BadStatus)
        ));

        // ЛС: от всех по умолчанию; «только от друзей» — чужой не пишет.
        assert!(s.can_dm(bob, cid).await.unwrap());
        s.set_dm_friends_only(cid, true).await.unwrap();
        assert!(!s.can_dm(bob, cid).await.unwrap());
        assert!(s.can_dm(ann, cid).await.unwrap());

        // Блокировка: дружба удалена, ЛС и заявки запрещены в обе стороны.
        s.block(bob, ann).await.unwrap();
        assert!(!s.are_friends(ann, bob).await.unwrap());
        assert!(!s.can_dm(ann, bob).await.unwrap());
        assert!(!s.can_dm(bob, ann).await.unwrap());
        assert!(matches!(
            s.request(ann, bob).await,
            Err(SocialError::NotAllowed)
        ));
        assert_eq!(s.list(bob, |_| true).await.unwrap().blocked[0].id, ann);
        s.unblock(bob, ann).await.unwrap();
        assert!(s.can_dm(ann, bob).await.unwrap());
    }
}
