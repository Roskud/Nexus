//! Чат комнаты (этап 6a): шифртекст сообщений хранится 24 ч в отдельной БД
//! (`rooms_ephemeral.db`, вне резервных копий). Сервер не может прочитать сообщения: он хранит
//! непрозрачные байты, эпоху MLS и автора (по сессии — подделать автора клиент не может).
//!
//! * Писать и читать историю может только тот, кто сейчас в комнате.
//! * Править — только автор; удалить у всех — автор, владелец комнаты, модератор или администратор
//!   (чужое удаление — в журнал аудита основной БД).

use std::sync::Arc;

use rusqlite::{OptionalExtension, params};

use crate::auth::Clock;
use crate::db::{Db, DbError};

pub const MESSAGE_TTL_S: i64 = 24 * 3600;
/// Предел шифртекста одного сообщения (текст до ~4000 символов + служебные поля E2EE).
pub const MAX_CIPHERTEXT: usize = 16 * 1024;
pub const MAX_HISTORY_PAGE: u32 = 100;

#[derive(Debug, thiserror::Error)]
pub enum ChatError {
    #[error("сообщение не найдено")]
    NotFound,
    #[error("недостаточно прав")]
    Forbidden,
    #[error("пустое или слишком большое сообщение")]
    BadSize,
    #[error("внутренняя ошибка")]
    Db(#[from] DbError),
}

pub type ChatResult<T> = Result<T, ChatError>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub id: i64,
    pub room_id: i64,
    pub sender_account: i64,
    pub sender_device: i64,
    pub epoch: u64,
    pub ciphertext: Vec<u8>,
    pub created_at: i64,
    pub edited_at: Option<i64>,
}

pub struct RoomChat {
    db: Db,
    clock: Arc<dyn Clock>,
}

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ChatMessage> {
    Ok(ChatMessage {
        id: r.get(0)?,
        room_id: r.get(1)?,
        sender_account: r.get(2)?,
        sender_device: r.get(3)?,
        epoch: r.get::<_, i64>(4)? as u64,
        ciphertext: r.get(5)?,
        created_at: r.get(6)?,
        edited_at: r.get(7)?,
    })
}

const COLS: &str =
    "id, room_id, sender_account, sender_device, epoch, ciphertext, created_at, edited_at";

impl RoomChat {
    pub fn new(db: Db, clock: Arc<dyn Clock>) -> Self {
        Self { db, clock }
    }

    fn check_size(ct: &[u8]) -> ChatResult<()> {
        if ct.is_empty() || ct.len() > MAX_CIPHERTEXT {
            return Err(ChatError::BadSize);
        }
        Ok(())
    }

    pub async fn post(
        &self,
        room_id: i64,
        account: i64,
        device: i64,
        epoch: u64,
        ciphertext: Vec<u8>,
    ) -> ChatResult<ChatMessage> {
        Self::check_size(&ciphertext)?;
        let now = self.clock.now();
        let ct = ciphertext.clone();
        let id = self
            .db
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO room_messages(room_id, sender_account, sender_device, epoch, ciphertext, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![room_id, account, device, epoch as i64, ct, now],
                )?;
                Ok(tx.last_insert_rowid())
            })
            .await?;
        Ok(ChatMessage {
            id,
            room_id,
            sender_account: account,
            sender_device: device,
            epoch,
            ciphertext,
            created_at: now,
            edited_at: None,
        })
    }

    pub async fn get(&self, id: i64) -> ChatResult<ChatMessage> {
        let sql = format!("SELECT {COLS} FROM room_messages WHERE id = ?1");
        self.db
            .read(move |c| Ok(c.query_row(&sql, [id], row).optional()?))
            .await?
            .ok_or(ChatError::NotFound)
    }

    /// Правка: новый шифртекст (зашифрован ключом текущей эпохи). Только автор.
    pub async fn edit(
        &self,
        id: i64,
        account: i64,
        epoch: u64,
        ciphertext: Vec<u8>,
    ) -> ChatResult<ChatMessage> {
        Self::check_size(&ciphertext)?;
        let mut m = self.get(id).await?;
        if m.sender_account != account {
            return Err(ChatError::Forbidden);
        }
        let now = self.clock.now();
        let ct = ciphertext.clone();
        self.db
            .write(move |tx| {
                tx.execute(
                    "UPDATE room_messages SET ciphertext = ?1, epoch = ?2, edited_at = ?3 WHERE id = ?4",
                    params![ct, epoch as i64, now, id],
                )?;
                Ok(())
            })
            .await?;
        m.ciphertext = ciphertext;
        m.epoch = epoch;
        m.edited_at = Some(now);
        Ok(m)
    }

    /// Удалить у всех (права проверяет вызывающий). Возвращает удалённое сообщение.
    pub async fn delete(&self, id: i64) -> ChatResult<ChatMessage> {
        let m = self.get(id).await?;
        self.db
            .write(move |tx| Ok(tx.execute("DELETE FROM room_messages WHERE id = ?1", [id])?))
            .await?;
        Ok(m)
    }

    /// Страница истории: сообщения с id < `before` (0 — последние), по возрастанию id.
    pub async fn history(
        &self,
        room_id: i64,
        before: i64,
        limit: u32,
    ) -> ChatResult<Vec<ChatMessage>> {
        let before = if before <= 0 { i64::MAX } else { before };
        let limit = limit.clamp(1, MAX_HISTORY_PAGE);
        let since = self.clock.now() - MESSAGE_TTL_S;
        let sql = format!(
            "SELECT {COLS} FROM room_messages WHERE room_id = ?1 AND id < ?2 AND created_at >= ?3 ORDER BY id DESC LIMIT ?4"
        );
        let mut v = self
            .db
            .read(move |c| {
                let mut st = c.prepare(&sql)?;
                let v = st
                    .query_map(params![room_id, before, since, limit], row)?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(v)
            })
            .await?;
        v.reverse();
        Ok(v)
    }

    /// Комната удалена — её чат тоже.
    pub async fn purge_room(&self, room_id: i64) -> ChatResult<usize> {
        Ok(self
            .db
            .write(move |tx| {
                Ok(tx.execute("DELETE FROM room_messages WHERE room_id = ?1", [room_id])?)
            })
            .await?)
    }

    /// Удалить сообщения старше 24 ч (раз в час) и заодно освободить место в файле.
    pub async fn cleanup(&self) -> ChatResult<usize> {
        let before = self.clock.now() - MESSAGE_TTL_S;
        Ok(self
            .db
            .write(move |tx| {
                Ok(tx.execute("DELETE FROM room_messages WHERE created_at < ?1", [before])?)
            })
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI64, Ordering};

    use super::*;

    struct ManualClock(AtomicI64);
    impl Clock for ManualClock {
        fn now(&self) -> i64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    #[tokio::test]
    async fn post_edit_delete_history_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let db =
            Db::open_with(&dir.path().join("e.db"), 1, crate::db::EPHEMERAL_MIGRATIONS).unwrap();
        let clock = Arc::new(ManualClock(AtomicI64::new(1_000_000)));
        let chat = RoomChat::new(db, clock.clone());
        assert!(matches!(
            chat.post(1, 10, 100, 0, vec![]).await,
            Err(ChatError::BadSize)
        ));
        assert!(matches!(
            chat.post(1, 10, 100, 0, vec![0; MAX_CIPHERTEXT + 1]).await,
            Err(ChatError::BadSize)
        ));
        let mut ids = Vec::new();
        for i in 0..5u8 {
            ids.push(chat.post(1, 10, 100, 3, vec![i]).await.unwrap().id);
            clock.0.fetch_add(10, Ordering::Relaxed);
        }
        chat.post(2, 11, 110, 0, vec![9]).await.unwrap();
        // Страницы: последние 2, затем до них.
        let last = chat.history(1, 0, 2).await.unwrap();
        assert_eq!(
            last.iter().map(|m| m.ciphertext[0]).collect::<Vec<_>>(),
            vec![3, 4]
        );
        let older = chat.history(1, last[0].id, 10).await.unwrap();
        assert_eq!(older.len(), 3);
        // Правит только автор.
        assert!(matches!(
            chat.edit(ids[0], 11, 4, vec![7]).await,
            Err(ChatError::Forbidden)
        ));
        let e = chat.edit(ids[0], 10, 4, vec![7]).await.unwrap();
        assert_eq!((e.epoch, e.edited_at.is_some()), (4, true));
        assert_eq!(chat.get(ids[0]).await.unwrap().ciphertext, vec![7]);
        chat.delete(ids[1]).await.unwrap();
        assert!(matches!(chat.get(ids[1]).await, Err(ChatError::NotFound)));
        // Через 24 ч сообщений нет — ни в истории, ни в файле.
        clock.0.fetch_add(MESSAGE_TTL_S + 1, Ordering::Relaxed);
        assert!(chat.history(1, 0, 10).await.unwrap().is_empty());
        assert_eq!(chat.cleanup().await.unwrap(), 5);
        assert_eq!(chat.purge_room(2).await.unwrap(), 0);
    }
}
