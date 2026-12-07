//! Вложения ЛС (изображения, файлы, голосовые сообщения) — зашифрованные файлы (blob).
//!
//! * Файл шифрует клиент (`archive::encrypt_attachment`, части по 64 КБ); ключ и хеш уходят
//!   внутри E2EE-сообщения, сервер их не знает и хранит только шифртекст.
//! * Номер вложения — 128 случайных бит: кто знает номер (получил его в зашифрованном сообщении),
//!   тот может скачать шифртекст. Без ключа он бесполезен.
//! * Квоты (решения 08): на пользователя `user_quota_mb`, всего `blobs_max_gb`, на файл
//!   `max_file_mb`. Место резервируется при начале загрузки.
//! * Загрузка частями по WebSocket строго по порядку; незаконченные загрузки удаляются через сутки,
//!   файлы удалённых аккаунтов — фоновой уборкой.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rand::RngCore;
use rusqlite::{OptionalExtension, params};

use crate::auth::Clock;
use crate::db::{Db, DbError};

/// Сколько байт данных в одной части (кадр протокола — 64 КиБ с заголовками).
pub const CHUNK: usize = 48 * 1024;
/// Незаконченная загрузка живёт сутки.
pub const UPLOAD_TTL_S: i64 = 86_400;

#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    #[error("файл больше допустимого")]
    TooLarge,
    #[error("квота пользователя исчерпана")]
    UserQuota,
    #[error("на сервере закончилось место для вложений")]
    ServerFull,
    #[error("вложение не найдено")]
    NotFound,
    #[error("неверная часть загрузки")]
    BadChunk,
    #[error("загрузка не завершена")]
    Incomplete,
    #[error("ошибка диска")]
    Io(#[from] std::io::Error),
    #[error("внутренняя ошибка")]
    Db(#[from] DbError),
}

pub type BlobResult<T> = Result<T, BlobError>;

pub struct BlobLimits {
    /// Наибольший файл (открытый текст), байт.
    pub max_file: u64,
    pub user_quota: u64,
    pub total: u64,
}

impl BlobLimits {
    pub fn from_config(s: &crate::config::Storage) -> Self {
        const MB: u64 = 1024 * 1024;
        Self {
            max_file: s.max_file_mb as u64 * MB,
            user_quota: s.user_quota_mb as u64 * MB,
            total: s.blobs_max_gb as u64 * 1024 * MB,
        }
    }

    /// Шифртекст чуть больше файла: заголовок и тег 16 байт на каждые 64 КБ.
    fn max_ciphertext(&self) -> u64 {
        self.max_file + (self.max_file / 65_536 + 1) * 16 + 1024
    }
}

struct Upload {
    owner: i64,
    size: u64,
    received: u64,
    file: std::fs::File,
}

pub struct Blobs {
    db: Db,
    dir: PathBuf,
    clock: Arc<dyn Clock>,
    limits: BlobLimits,
    uploads: Mutex<HashMap<String, Upload>>,
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Blobs {
    pub fn new(
        db: Db,
        dir: &Path,
        clock: Arc<dyn Clock>,
        limits: BlobLimits,
    ) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        Ok(Self {
            db,
            dir: dir.to_path_buf(),
            clock,
            limits,
            uploads: Mutex::new(HashMap::new()),
        })
    }

    fn path(&self, id: &str, part: bool) -> PathBuf {
        self.dir.join(if part {
            format!("{id}.part")
        } else {
            id.to_string()
        })
    }

    /// Начать загрузку шифртекста размером `size`. Место резервируется сразу.
    pub async fn begin(&self, owner: i64, size: u64) -> BlobResult<String> {
        if size == 0 || size > self.limits.max_ciphertext() {
            return Err(BlobError::TooLarge);
        }
        let mut b = [0u8; 16];
        rand::rng().fill_bytes(&mut b);
        let id = hex::encode(b);
        let now = self.clock.now();
        let (uq, total) = (self.limits.user_quota as i64, self.limits.total as i64);
        let id2 = id.clone();
        self.db
            .write(move |tx| {
                let used_user: i64 = tx.query_row("SELECT coalesce(sum(size), 0) FROM blobs WHERE owner = ?1", [owner], |r| r.get(0))?;
                if used_user + size as i64 > uq {
                    return Ok(Err(BlobError::UserQuota));
                }
                let used_all: i64 = tx.query_row("SELECT coalesce(sum(size), 0) FROM blobs", [], |r| r.get(0))?;
                if used_all + size as i64 > total {
                    return Ok(Err(BlobError::ServerFull));
                }
                tx.execute(
                    "INSERT INTO blobs(id, owner, size, complete, created_at) VALUES (?1, ?2, ?3, 0, ?4)",
                    params![id2, owner, size as i64, now],
                )?;
                Ok(Ok(()))
            })
            .await??;
        let file = std::fs::File::create(self.path(&id, true))?;
        self.uploads.lock().unwrap().insert(
            id.clone(),
            Upload {
                owner,
                size,
                received: 0,
                file,
            },
        );
        Ok(id)
    }

    /// Следующая часть (строго по порядку: `offset` = уже принятое).
    pub fn chunk(&self, owner: i64, id: &str, offset: u64, data: &[u8]) -> BlobResult<u64> {
        let mut ups = self.uploads.lock().unwrap();
        let u = ups.get_mut(id).ok_or(BlobError::NotFound)?;
        if u.owner != owner {
            return Err(BlobError::NotFound);
        }
        if offset != u.received
            || data.is_empty()
            || data.len() > CHUNK
            || u.received + data.len() as u64 > u.size
        {
            return Err(BlobError::BadChunk);
        }
        u.file.write_all(data)?;
        u.received += data.len() as u64;
        Ok(u.received)
    }

    /// Завершить загрузку: файл становится доступным по номеру.
    pub async fn finish(&self, owner: i64, id: &str) -> BlobResult<()> {
        let up = {
            let mut ups = self.uploads.lock().unwrap();
            match ups.get(id) {
                Some(u) if u.owner == owner => {}
                _ => return Err(BlobError::NotFound),
            }
            let u = ups.remove(id).unwrap();
            if u.received != u.size {
                ups.insert(id.to_string(), u);
                return Err(BlobError::Incomplete);
            }
            u
        };
        up.file.sync_all()?;
        drop(up.file);
        std::fs::rename(self.path(id, true), self.path(id, false))?;
        let id2 = id.to_string();
        self.db
            .write(move |tx| {
                tx.execute("UPDATE blobs SET complete = 1 WHERE id = ?1", [id2])?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Размер готового вложения.
    pub async fn size(&self, id: &str) -> BlobResult<u64> {
        if !valid_id(id) {
            return Err(BlobError::NotFound);
        }
        let id2 = id.to_string();
        let s: Option<i64> = self
            .db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT size FROM blobs WHERE id = ?1 AND complete = 1",
                    [id2],
                    |r| r.get(0),
                )
                .optional()?)
            })
            .await?;
        s.map(|s| s as u64).ok_or(BlobError::NotFound)
    }

    /// Часть готового вложения (до [`CHUNK`] байт).
    pub async fn read(&self, id: &str, offset: u64, len: u32) -> BlobResult<Vec<u8>> {
        let size = self.size(id).await?;
        if offset > size {
            return Err(BlobError::BadChunk);
        }
        let n = (len as u64).min(CHUNK as u64).min(size - offset) as usize;
        let mut f = std::fs::File::open(self.path(id, false))?;
        f.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; n];
        f.read_exact(&mut buf)?;
        Ok(buf)
    }

    /// Удалить своё вложение (например, при «удалить у всех»).
    pub async fn delete(&self, owner: i64, id: &str) -> BlobResult<()> {
        if !valid_id(id) {
            return Err(BlobError::NotFound);
        }
        let id2 = id.to_string();
        let n = self
            .db
            .write(move |tx| {
                Ok(tx.execute(
                    "DELETE FROM blobs WHERE id = ?1 AND owner = ?2",
                    params![id2, owner],
                )?)
            })
            .await?;
        if n == 0 {
            return Err(BlobError::NotFound);
        }
        self.uploads.lock().unwrap().remove(id);
        let _ = std::fs::remove_file(self.path(id, false));
        let _ = std::fs::remove_file(self.path(id, true));
        Ok(())
    }

    /// Занято пользователем и всего, байт.
    pub async fn usage(&self, owner: i64) -> BlobResult<(u64, u64)> {
        Ok(self
            .db
            .read(move |c| {
                let u: i64 = c.query_row(
                    "SELECT coalesce(sum(size), 0) FROM blobs WHERE owner = ?1",
                    [owner],
                    |r| r.get(0),
                )?;
                let t: i64 =
                    c.query_row("SELECT coalesce(sum(size), 0) FROM blobs", [], |r| r.get(0))?;
                Ok((u as u64, t as u64))
            })
            .await?)
    }

    /// Раз в час: брошенные загрузки старше суток и файлы без записи (удалённые аккаунты).
    pub async fn cleanup(&self) -> BlobResult<usize> {
        let cut = self.clock.now() - UPLOAD_TTL_S;
        let stale: Vec<String> = self
            .db
            .write(move |tx| {
                let mut st =
                    tx.prepare("SELECT id FROM blobs WHERE complete = 0 AND created_at < ?1")?;
                let v: Vec<String> = st
                    .query_map([cut], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                tx.execute(
                    "DELETE FROM blobs WHERE complete = 0 AND created_at < ?1",
                    [cut],
                )?;
                Ok(v)
            })
            .await?;
        let mut removed = 0;
        for id in &stale {
            self.uploads.lock().unwrap().remove(id);
            if std::fs::remove_file(self.path(id, true)).is_ok() {
                removed += 1;
            }
        }
        let known: std::collections::HashSet<String> = self
            .db
            .read(|c| {
                let mut st = c.prepare("SELECT id FROM blobs")?;
                let v = st.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
                Ok(v)
            })
            .await?;
        for e in std::fs::read_dir(&self.dir)?.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let id = name.trim_end_matches(".part");
            if valid_id(id) && !known.contains(id) && std::fs::remove_file(e.path()).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::SystemClock;

    async fn env() -> (Blobs, Db, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("b.db"), 2).unwrap();
        for n in ["ann", "bob"] {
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
        let b = Blobs::new(
            db.clone(),
            &dir.path().join("blobs"),
            Arc::new(SystemClock),
            BlobLimits {
                max_file: 200_000,
                user_quota: 300_000,
                total: 400_000,
            },
        )
        .unwrap();
        (b, db, dir)
    }

    #[tokio::test]
    async fn upload_download_quotas_and_cleanup() {
        let (b, db, _d) = env().await;
        let data: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
        let id = b.begin(1, data.len() as u64).await.unwrap();
        // Части строго по порядку и не больше CHUNK.
        assert!(matches!(
            b.chunk(1, &id, 10, &data[..10]),
            Err(BlobError::BadChunk)
        ));
        assert!(matches!(
            b.chunk(2, &id, 0, &data[..10]),
            Err(BlobError::NotFound)
        ));
        let mut off = 0;
        for c in data.chunks(CHUNK) {
            off = b.chunk(1, &id, off, c).unwrap();
        }
        // Пока не завершено — недоступно.
        assert!(matches!(b.size(&id).await, Err(BlobError::NotFound)));
        b.finish(1, &id).await.unwrap();
        let mut got = Vec::new();
        while got.len() < data.len() {
            got.extend(b.read(&id, got.len() as u64, CHUNK as u32).await.unwrap());
        }
        assert_eq!(got, data);

        // Квоты: файл, пользователь, сервер.
        assert!(matches!(
            b.begin(1, 300_000).await,
            Err(BlobError::TooLarge)
        ));
        assert!(matches!(
            b.begin(1, 160_000).await,
            Err(BlobError::UserQuota)
        ));
        let id2 = b.begin(2, 190_000).await.unwrap();
        assert!(matches!(
            b.begin(2, 100_000).await,
            Err(BlobError::ServerFull)
        ));
        assert_eq!(b.usage(1).await.unwrap(), (150_000, 340_000));

        // Удаляет только владелец; место освобождается.
        assert!(matches!(b.delete(2, &id).await, Err(BlobError::NotFound)));
        b.delete(1, &id).await.unwrap();
        assert!(matches!(b.read(&id, 0, 10).await, Err(BlobError::NotFound)));
        assert!(b.begin(2, 100_000).await.is_ok());

        // Удалённый аккаунт: записи исчезают каскадом, файлы — уборкой.
        b.chunk(2, &id2, 0, &[1; 100]).unwrap();
        db.write(|tx| Ok(tx.execute("DELETE FROM accounts WHERE id = 2", [])?))
            .await
            .unwrap();
        assert!(b.cleanup().await.unwrap() >= 1);
        assert!(!b.path(&id2, true).exists());
        assert!(!valid_id("../../etc/passwd"));
    }
}
