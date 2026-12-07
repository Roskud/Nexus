//! SQLite (WAL): один поток-писатель с пакетной записью и пул соединений только для чтения.
//!
//! * Запись: задания идут в поток-писатель; он забирает до 100 заданий (или всё, что накопилось
//!   за 10 мс) и выполняет их в одной транзакции, каждое — в своей точке сохранения (SAVEPOINT):
//!   ошибка одного задания откатывает только его. Это даёт десятки тысяч записей в секунду
//!   на 1 vCPU без гонок «database is locked».
//! * Чтение: несколько соединений `query_only`, конкурентно с записью (WAL).
//! * Миграции встроены в бинарник, версия — `PRAGMA user_version`.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, Transaction};
use tokio::sync::oneshot;

pub type DbResult<T> = Result<T, DbError>;

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database writer stopped")]
    Closed,
    #[error("{0}")]
    App(String),
}

/// Задание писателя: выполняется в транзакции и возвращает «ответ», который будет отправлен
/// только после COMMIT (`true`) или при его неудаче (`false`) — иначе читатели могли бы не увидеть
/// записанное сразу после ответа.
type Reply = Box<dyn FnOnce(bool) + Send>;
type Job = Box<dyn FnOnce(&Transaction<'_>) -> Reply + Send>;

/// Миграции схемы. Только добавлять в конец, никогда не менять уже выпущенные.
pub const MIGRATIONS: &[&str] = &[
    // v1: аккаунты, устройства, сессии, черновики регистрации, журналы.
    r#"
    CREATE TABLE accounts (
        id              INTEGER PRIMARY KEY,
        username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_hash   TEXT NOT NULL,
        telegram_id     INTEGER UNIQUE,
        account_key     BLOB NOT NULL,          -- публичный ключ аккаунта (AIK), Ed25519
        recovery_key    BLOB NOT NULL,          -- публичный ключ восстановления (ARK), Ed25519
        role            TEXT NOT NULL DEFAULT 'member',
        approved        INTEGER NOT NULL DEFAULT 1,
        created_at      INTEGER NOT NULL
    );
    CREATE TABLE devices (
        id              INTEGER PRIMARY KEY,
        account_id      INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        device_key      BLOB NOT NULL UNIQUE,   -- Device Lock: ключ устройства принадлежит одному аккаунту
        key_alg         TEXT NOT NULL,          -- 'ed25519' | 'p256-tpm'
        hw_fingerprint  BLOB,                   -- HMAC(pepper, отпечаток оборудования)
        name            TEXT NOT NULL,
        trusted         INTEGER NOT NULL DEFAULT 0,  -- подтверждено для E2EE (фраза или старое устройство)
        created_at      INTEGER NOT NULL,
        last_seen       INTEGER
    );
    CREATE INDEX devices_by_hw ON devices(hw_fingerprint);
    CREATE INDEX devices_by_account ON devices(account_id);
    CREATE TABLE sessions (
        id              INTEGER PRIMARY KEY,
        account_id      INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        device_id       INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        token_hash      BLOB NOT NULL UNIQUE,   -- SHA-256 токена; сам токен на сервере не хранится
        created_at      INTEGER NOT NULL,
        last_used       INTEGER NOT NULL
    );
    CREATE INDEX sessions_by_account ON sessions(account_id);
    CREATE TABLE registration_drafts (
        id              INTEGER PRIMARY KEY,
        username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
        password_hash   TEXT NOT NULL,
        start_token_hash BLOB NOT NULL UNIQUE,  -- токен ссылки t.me/<бот>?start=<токен>
        telegram_id     INTEGER,
        code_hash       BLOB,
        code_sent_at    INTEGER,
        code_expires    INTEGER,
        code_attempts   INTEGER NOT NULL DEFAULT 0,
        verified        INTEGER NOT NULL DEFAULT 0,
        ip              TEXT NOT NULL,
        created_at      INTEGER NOT NULL,
        expires_at      INTEGER NOT NULL
    );
    CREATE TABLE login_log (
        id              INTEGER PRIMARY KEY,
        account_id      INTEGER,
        device_id       INTEGER,
        ip              TEXT NOT NULL,
        event           TEXT NOT NULL,
        at              INTEGER NOT NULL
    );
    CREATE INDEX login_log_at ON login_log(at);
    CREATE TABLE audit_log (
        id              INTEGER PRIMARY KEY,
        actor           TEXT NOT NULL,          -- 'account:<id>' | 'admin-cli' | 'system'
        action          TEXT NOT NULL,
        target          TEXT,
        details         TEXT,
        at              INTEGER NOT NULL
    );
    CREATE INDEX audit_log_at ON audit_log(at);
    "#,
    // v2: сертификаты устройств (подпись ключом аккаунта) и подключение новых устройств.
    r#"
    ALTER TABLE devices ADD COLUMN cert BLOB;   -- DeviceCert (nexus-crypto), проверен сервером
    CREATE TABLE device_links (
        device_id       INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,  -- новое устройство
        account_id      INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        request         BLOB NOT NULL,          -- запрос нового устройства (открытые ключи, без секретов)
        approval        BLOB,                   -- ответ старого устройства: ключи под HPKE, сервер не читает
        created_at      INTEGER NOT NULL,
        expires_at      INTEGER NOT NULL
    );
    CREATE INDEX device_links_by_account ON device_links(account_id);
    "#,
    // v3: голосовые комнаты (этап 5).
    r#"
    CREATE TABLE rooms (
        id              INTEGER PRIMARY KEY,
        name            TEXT NOT NULL,
        owner_id        INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,  -- удаление аккаунта удаляет его комнату
        private         INTEGER NOT NULL DEFAULT 0,
        password_hash   TEXT,                   -- Argon2id; только пропуск на сервере, к ключам E2EE отношения не имеет
        persistent      INTEGER NOT NULL DEFAULT 0,
        created_at      INTEGER NOT NULL,
        last_active_at  INTEGER NOT NULL
    );
    CREATE INDEX rooms_by_owner ON rooms(owner_id);
    "#,
    // v4: разделы, порядок и лимит участников (как в привычном списке каналов).
    r#"
    ALTER TABLE rooms ADD COLUMN category TEXT NOT NULL DEFAULT '';      -- раздел («Общение», «Counter-Strike»...); '' — пользовательские
    ALTER TABLE rooms ADD COLUMN position INTEGER NOT NULL DEFAULT 0;    -- порядок внутри раздела и разделов между собой
    ALTER TABLE rooms ADD COLUMN max_members INTEGER NOT NULL DEFAULT 0; -- 0 — без лимита
    "#,
    // v5: модерация (этап 6b) — баны, mute, предупреждения, запрет демонстрации.
    r#"
    CREATE TABLE sanctions (
        id          INTEGER PRIMARY KEY,
        -- При удалении аккаунта санкция остаётся (бан по устройствам продолжает действовать).
        account_id  INTEGER REFERENCES accounts(id) ON DELETE SET NULL,
        kind        TEXT NOT NULL,              -- 'ban' | 'mute' | 'warn' | 'noscreen'
        device_ban  INTEGER NOT NULL DEFAULT 0, -- бан также по устройствам и оборудованию аккаунта
        reason      TEXT NOT NULL DEFAULT '',
        issued_by   INTEGER,                    -- NULL — nexus-admin (по SSH)
        created_at  INTEGER NOT NULL,
        expires_at  INTEGER,                    -- NULL — бессрочно
        revoked_at  INTEGER
    );
    CREATE INDEX sanctions_by_account ON sanctions(account_id, kind);
    -- Ключи устройств и HMAC оборудования забаненного аккаунта: не дают войти и зарегистрироваться
    -- с этого компьютера, пока бан действует (в том числе после удаления аккаунта).
    -- Номера аккаунтов и устройств не переиспользуются после удаления (иначе новый пользователь
    -- унаследовал бы чужие записи журнала, сообщения чата и т. п.): запоминаем наибольший удалённый.
    CREATE TABLE id_floor (t TEXT PRIMARY KEY, v INTEGER NOT NULL);
    CREATE TRIGGER accounts_id_floor AFTER DELETE ON accounts BEGIN
        INSERT INTO id_floor(t, v) VALUES ('accounts', old.id)
        ON CONFLICT(t) DO UPDATE SET v = max(v, excluded.v);
    END;
    CREATE TRIGGER devices_id_floor AFTER DELETE ON devices BEGIN
        INSERT INTO id_floor(t, v) VALUES ('devices', old.id)
        ON CONFLICT(t) DO UPDATE SET v = max(v, excluded.v);
    END;
    CREATE TABLE banned_hardware (
        value       BLOB PRIMARY KEY,
        sanction_id INTEGER NOT NULL,
        expires_at  INTEGER
    );
    "#,
    // v6: друзья, заявки, блокировки, статусы, приватность ЛС (этап 7a).
    r#"
    CREATE TABLE friend_requests (
        from_id     INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        to_id       INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        created_at  INTEGER NOT NULL,
        PRIMARY KEY (from_id, to_id)
    );
    CREATE INDEX friend_requests_to ON friend_requests(to_id);
    CREATE TABLE friends (
        a           INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,  -- a < b
        b           INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        since       INTEGER NOT NULL,
        PRIMARY KEY (a, b)
    );
    CREATE INDEX friends_b ON friends(b);
    CREATE TABLE blocks (
        blocker     INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        blocked     INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        created_at  INTEGER NOT NULL,
        PRIMARY KEY (blocker, blocked)
    );
    CREATE INDEX blocks_blocked ON blocks(blocked);
    ALTER TABLE accounts ADD COLUMN status TEXT NOT NULL DEFAULT 'online';      -- online | away | dnd | invisible
    ALTER TABLE accounts ADD COLUMN status_text TEXT NOT NULL DEFAULT '';       -- свой статус (Custom)
    ALTER TABLE accounts ADD COLUMN dm_friends_only INTEGER NOT NULL DEFAULT 0; -- ЛС: 0 — от всех, 1 — только от друзей
    "#,
    // v7: личные сообщения (этап 7b) — KeyPackage, очередь доставки MLS, архив AAK.
    r#"
    CREATE TABLE key_packages (
        id          INTEGER PRIMARY KEY,
        device_id   INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        data        BLOB NOT NULL,
        last_resort INTEGER NOT NULL DEFAULT 0,  -- не расходуется (выдаётся, когда обычные кончились)
        created_at  INTEGER NOT NULL
    );
    CREATE INDEX key_packages_by_device ON key_packages(device_id, last_resort);
    -- Пара собеседников: эпоха их MLS-группы (Commit принимается только для текущей эпохи).
    CREATE TABLE dm_pairs (
        a           INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,  -- a < b
        b           INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        epoch       INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (a, b)
    );
    -- Транспортные сообщения MLS (шифртекст). `data` стирается, когда все получатели забрали.
    CREATE TABLE dm_messages (
        id           INTEGER PRIMARY KEY,
        a            INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        b            INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        from_account INTEGER NOT NULL,
        from_device  INTEGER NOT NULL,
        kind         INTEGER NOT NULL,           -- 1 app, 2 commit, 3 welcome
        epoch        INTEGER NOT NULL,
        data         BLOB,
        created_at   INTEGER NOT NULL,
        delivered_at INTEGER                     -- все устройства собеседника забрали
    );
    CREATE INDEX dm_messages_pair ON dm_messages(a, b, id);
    CREATE TABLE dm_queue (
        message_id  INTEGER NOT NULL REFERENCES dm_messages(id) ON DELETE CASCADE,
        device_id   INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        PRIMARY KEY (device_id, message_id)
    );
    CREATE INDEX dm_queue_by_message ON dm_queue(message_id);
    -- Архив: копия сообщения, зашифрованная ключом AAK владельца архива (бессрочно).
    CREATE TABLE dm_archive (
        account_id  INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        message_id  INTEGER NOT NULL,
        peer        INTEGER NOT NULL,
        data        BLOB NOT NULL,
        created_at  INTEGER NOT NULL,
        PRIMARY KEY (account_id, message_id)
    );
    CREATE INDEX dm_archive_by_peer ON dm_archive(account_id, peer, message_id);
    "#,
    // v8: вложения (зашифрованные файлы) и квоты.
    r#"
    CREATE TABLE blobs (
        id          TEXT PRIMARY KEY,           -- 128 случайных бит, hex
        owner       INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
        size        INTEGER NOT NULL,           -- шифртекст, байт (резервируется при начале загрузки)
        complete    INTEGER NOT NULL DEFAULT 0,
        created_at  INTEGER NOT NULL
    );
    CREATE INDEX blobs_by_owner ON blobs(owner);
    "#,
];

fn configure(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA cache_size = -8000;",
    )
}

/// Следующий номер для `accounts` или `devices` (без переиспользования удалённых), для INSERT.
pub const NEXT_ACCOUNT_ID: &str = "(SELECT max(coalesce((SELECT max(id) FROM accounts), 0), coalesce((SELECT v FROM id_floor WHERE t = 'accounts'), 0)) + 1)";
pub const NEXT_DEVICE_ID: &str = "(SELECT max(coalesce((SELECT max(id) FROM devices), 0), coalesce((SELECT v FROM id_floor WHERE t = 'devices'), 0)) + 1)";

pub fn migrate(conn: &mut Connection) -> rusqlite::Result<u32> {
    migrate_with(conn, MIGRATIONS)
}

/// Отдельная БД чатов комнат (`rooms_ephemeral.db`): сообщения живут 24 ч и не попадают
/// в резервные копии (01-requirements A-12).
pub const EPHEMERAL_MIGRATIONS: &[&str] = &[r#"
    CREATE TABLE room_messages (
        id              INTEGER PRIMARY KEY,
        room_id         INTEGER NOT NULL,
        sender_account  INTEGER NOT NULL,
        sender_device   INTEGER NOT NULL,
        epoch           INTEGER NOT NULL,       -- эпоха MLS, ключом которой зашифровано
        ciphertext      BLOB NOT NULL,          -- сервер не может прочитать
        created_at      INTEGER NOT NULL,
        edited_at       INTEGER
    );
    CREATE INDEX room_messages_by_room ON room_messages(room_id, id);
    CREATE INDEX room_messages_by_time ON room_messages(created_at);
    "#];

pub fn migrate_with(conn: &mut Connection, migrations: &[&str]) -> rusqlite::Result<u32> {
    let current: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    for (i, sql) in migrations.iter().enumerate().skip(current as usize) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", (i + 1) as u32)?;
        tx.commit()?;
    }
    Ok(migrations.len() as u32)
}

#[derive(Clone)]
pub struct Db {
    tx: mpsc::Sender<Job>,
    readers: Arc<Mutex<Vec<Connection>>>,
    path: PathBuf,
}

impl Db {
    pub fn open(path: &Path, readers: usize) -> DbResult<Db> {
        Self::open_with(path, readers, MIGRATIONS)
    }

    /// БД со своим набором миграций (чаты комнат).
    pub fn open_with(path: &Path, readers: usize, migrations: &[&str]) -> DbResult<Db> {
        let mut conn = Connection::open(path)?;
        configure(&conn)?;
        migrate_with(&mut conn, migrations)?;
        let (tx, rx) = mpsc::channel::<Job>();
        thread::Builder::new()
            .name("db-writer".into())
            .spawn(move || writer_loop(conn, rx))
            .map_err(|e| DbError::App(e.to_string()))?;
        let mut pool = Vec::new();
        for _ in 0..readers.max(1) {
            let c = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            c.execute_batch(
                "PRAGMA query_only = ON; PRAGMA busy_timeout = 5000; PRAGMA cache_size = -4000;",
            )?;
            pool.push(c);
        }
        Ok(Db {
            tx,
            readers: Arc::new(Mutex::new(pool)),
            path: path.into(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Запись через единственный поток-писатель. Ошибка в `f` откатывает только это задание.
    pub async fn write<T, F>(&self, f: F) -> DbResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>) -> DbResult<T> + Send + 'static,
    {
        let (otx, orx) = oneshot::channel();
        let job: Job = Box::new(move |tx: &Transaction<'_>| {
            let r = run_in_savepoint(tx, f);
            Box::new(move |committed: bool| {
                let _ = otx.send(if committed || r.is_err() {
                    r
                } else {
                    Err(DbError::App("commit failed".into()))
                });
            })
        });
        self.tx.send(job).map_err(|_| DbError::Closed)?;
        orx.await.map_err(|_| DbError::Closed)?
    }

    /// Чтение на соединении из пула (в blocking-потоке tokio).
    pub async fn read<T, F>(&self, f: F) -> DbResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> DbResult<T> + Send + 'static,
    {
        let pool = self.readers.clone();
        tokio::task::spawn_blocking(move || {
            let conn = loop {
                if let Some(c) = pool.lock().unwrap().pop() {
                    break c;
                }
                thread::sleep(Duration::from_millis(1));
            };
            let r = f(&conn);
            pool.lock().unwrap().push(conn);
            r
        })
        .await
        .map_err(|e| DbError::App(e.to_string()))?
    }
}

fn run_in_savepoint<T>(
    tx: &Transaction<'_>,
    f: impl FnOnce(&Transaction<'_>) -> DbResult<T>,
) -> DbResult<T> {
    tx.execute_batch("SAVEPOINT job")?;
    match f(tx) {
        Ok(v) => {
            tx.execute_batch("RELEASE job")?;
            Ok(v)
        }
        Err(e) => {
            tx.execute_batch("ROLLBACK TO job; RELEASE job")?;
            Err(e)
        }
    }
}

fn writer_loop(mut conn: Connection, rx: mpsc::Receiver<Job>) {
    while let Ok(first) = rx.recv() {
        let mut batch = vec![first];
        let deadline = std::time::Instant::now() + Duration::from_millis(10);
        while batch.len() < 100 {
            match rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
                Ok(j) => batch.push(j),
                Err(_) => break,
            }
        }
        let tx = match conn.transaction() {
            Ok(t) => t,
            Err(e) => {
                tracing::error!("db: cannot begin transaction: {e}");
                continue; // задания отбрасываются: получатели увидят DbError::Closed
            }
        };
        let replies: Vec<Reply> = batch.into_iter().map(|job| job(&tx)).collect();
        let committed = match tx.commit() {
            Ok(()) => true,
            Err(e) => {
                tracing::error!("db: commit failed: {e}");
                false
            }
        };
        for r in replies {
            r(committed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn writer_batches_and_isolates_failures() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db"), 2).unwrap();
        let mut handles = Vec::new();
        for i in 0..200i64 {
            let db = db.clone();
            handles.push(tokio::spawn(async move {
                db.write(move |tx| {
                    if i == 7 {
                        tx.execute(
                            "INSERT INTO audit_log(actor, action, at) VALUES ('t', 'x', 0)",
                            [],
                        )?;
                        return Err(DbError::App("fail on purpose".into()));
                    }
                    tx.execute(
                        "INSERT INTO audit_log(actor, action, at) VALUES ('t', 'ok', ?1)",
                        [i],
                    )?;
                    Ok(())
                })
                .await
            }));
        }
        let mut errors = 0;
        for h in handles {
            if h.await.unwrap().is_err() {
                errors += 1;
            }
        }
        assert_eq!(errors, 1);
        let n: i64 = db
            .read(|c| Ok(c.query_row("SELECT count(*) FROM audit_log", [], |r| r.get(0))?))
            .await
            .unwrap();
        assert_eq!(n, 199, "failed job must be rolled back alone");
    }

    #[tokio::test]
    async fn read_after_write_is_visible() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db"), 2).unwrap();
        for i in 0..50i64 {
            db.write(move |tx| {
                tx.execute(
                    "INSERT INTO audit_log(actor, action, at) VALUES ('t', 'x', ?1)",
                    [i],
                )?;
                Ok(())
            })
            .await
            .unwrap();
            let n: i64 = db
                .read(|c| Ok(c.query_row("SELECT count(*) FROM audit_log", [], |r| r.get(0))?))
                .await
                .unwrap();
            assert_eq!(
                n,
                i + 1,
                "a write must be visible to readers as soon as write() returns"
            );
        }
    }

    /// Пропускная способность писателя (пакеты + SAVEPOINT): выводится, не проверяется.
    #[tokio::test]
    async fn writer_throughput() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("t.db"), 2).unwrap();
        let n = 20_000i64;
        let t = std::time::Instant::now();
        let mut hs = Vec::new();
        for i in 0..n {
            let db = db.clone();
            hs.push(tokio::spawn(async move {
                db.write(move |tx| {
                    tx.execute(
                        "INSERT INTO audit_log(actor, action, at) VALUES ('t', 'x', ?1)",
                        [i],
                    )?;
                    Ok(())
                })
                .await
            }));
        }
        for h in hs {
            h.await.unwrap().unwrap();
        }
        eprintln!(
            "db writer: {:.0} writes/s",
            n as f64 / t.elapsed().as_secs_f64()
        );
    }

    #[test]
    fn migrations_are_idempotent() {
        let mut c = Connection::open_in_memory().unwrap();
        assert_eq!(migrate(&mut c).unwrap(), MIGRATIONS.len() as u32);
        assert_eq!(migrate(&mut c).unwrap(), MIGRATIONS.len() as u32);
    }
}
