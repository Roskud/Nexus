//! Голосовые комнаты (ТЗ п. 13, решения 08: постоянные создают администраторы).
//!
//! * Открытые и приватные; приватная видна остальным только по названию, вход — по паролю,
//!   владелец комнаты и администраторы входят без пароля. Пароль — только пропуск на сервере
//!   (Argon2id), к ключам E2EE отношения не имеет.
//! * Один пользователь — одна своя комната (у администраторов ограничения нет).
//! * Временные комнаты удаляются через 4 дня без посетителей; при удалении аккаунта владельца
//!   его комната удаляется (каскад в БД).
//! * Кто в какой комнате — в памяти сервера (служебные метаданные).
//! * Разделы («Общение», «Counter-Strike»...) и порядок комнат задают администраторы; лимит
//!   участников — владелец комнаты или администратор (администраторы и владелец входят сверх лимита).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rusqlite::{OptionalExtension, params};

use crate::auth::password::PasswordHasherPool;
use crate::auth::{Authed, Clock};
use crate::db::{Db, DbError};

#[derive(Debug, thiserror::Error)]
pub enum RoomError {
    #[error("название комнаты: от 1 до 48 символов")]
    BadName,
    #[error("пароль комнаты: от 4 до 128 символов")]
    BadPassword,
    #[error("у вас уже есть своя комната")]
    AlreadyOwnsRoom,
    #[error("постоянные комнаты создают только администраторы")]
    PersistentNotAllowed,
    #[error("комната не найдена")]
    NotFound,
    #[error("недостаточно прав")]
    Forbidden,
    #[error("неверный пароль комнаты")]
    WrongPassword,
    #[error("у этого пользователя уже есть комната")]
    TargetOwnsRoom,
    #[error("комната заполнена")]
    Full,
    #[error("лимит участников: от 0 (без лимита) до {MAX_MEMBERS_LIMIT}")]
    BadLimit,
    #[error("название раздела: до 48 символов")]
    BadCategory,
    #[error("внутренняя ошибка")]
    Db(#[from] DbError),
}

pub type RoomResult<T> = Result<T, RoomError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Member,
    Moderator,
    Admin,
    Owner,
}

impl Role {
    pub fn parse(s: &str) -> Role {
        match s {
            "owner" => Role::Owner,
            "admin" => Role::Admin,
            "moderator" => Role::Moderator,
            _ => Role::Member,
        }
    }
    pub fn is_admin(self) -> bool {
        matches!(self, Role::Admin | Role::Owner)
    }
}

/// Комната глазами конкретного пользователя.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomView {
    pub id: i64,
    pub name: String,
    pub private: bool,
    pub persistent: bool,
    /// Скрыто для приватной комнаты, если пользователь не внутри и не администратор.
    pub owner_id: Option<i64>,
    pub members: Option<Vec<i64>>,
    pub category: String,
    pub position: i32,
    pub max_members: u32,
    /// Сколько человек внутри (разных аккаунтов).
    pub member_count: u32,
}

/// Раздел, порядок и лимит участников комнаты.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layout {
    pub category: String,
    pub position: i32,
    pub max_members: u32,
}

#[derive(Default)]
struct Presence {
    /// комната → (устройство → аккаунт)
    rooms: HashMap<i64, HashMap<i64, i64>>,
    /// устройство → комната
    device_room: HashMap<i64, i64>,
}

pub struct RoomService {
    db: Db,
    hasher: PasswordHasherPool,
    clock: Arc<dyn Clock>,
    presence: Mutex<Presence>,
}

const TEMP_ROOM_TTL_S: i64 = 4 * 86_400;
pub const MAX_MEMBERS_LIMIT: u32 = 99;

fn valid_category(c: &str) -> Option<String> {
    let c = c.trim();
    (c.chars().count() <= 48 && !c.chars().any(char::is_control)).then(|| c.to_string())
}

fn valid_name(n: &str) -> Option<String> {
    let n = n.trim();
    let len = n.chars().count();
    ((1..=48).contains(&len) && !n.chars().any(char::is_control)).then(|| n.to_string())
}

fn valid_password(p: &str) -> bool {
    (4..=128).contains(&p.chars().count())
}

struct RoomRow {
    owner_id: i64,
    private: bool,
    password_hash: Option<String>,
    max_members: u32,
}

/// Число разных аккаунтов в комнате.
fn distinct_accounts(m: &HashMap<i64, i64>) -> u32 {
    let mut v: Vec<i64> = m.values().copied().collect();
    v.sort_unstable();
    v.dedup();
    v.len() as u32
}

impl RoomService {
    pub fn new(db: Db, hasher: PasswordHasherPool, clock: Arc<dyn Clock>) -> Self {
        Self {
            db,
            hasher,
            clock,
            presence: Mutex::new(Presence::default()),
        }
    }

    /// Может ли пользователь модерировать комнату (удалять чужие сообщения и т. п.):
    /// владелец комнаты, модератор, администратор, владелец сервера.
    pub async fn can_moderate(&self, account_id: i64, room_id: i64) -> RoomResult<bool> {
        if self.role(account_id).await? >= Role::Moderator {
            return Ok(true);
        }
        Ok(self.row(room_id).await?.owner_id == account_id)
    }

    pub async fn role(&self, account_id: i64) -> RoomResult<Role> {
        let r: Option<String> = self
            .db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT role FROM accounts WHERE id = ?1",
                    [account_id],
                    |r| r.get(0),
                )
                .optional()?)
            })
            .await?;
        Ok(Role::parse(r.as_deref().unwrap_or("member")))
    }

    async fn row(&self, room_id: i64) -> RoomResult<RoomRow> {
        self.db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT owner_id, private, password_hash, max_members FROM rooms WHERE id = ?1",
                    [room_id],
                    |r| {
                        Ok(RoomRow {
                            owner_id: r.get(0)?,
                            private: r.get(1)?,
                            password_hash: r.get(2)?,
                            max_members: r.get(3)?,
                        })
                    },
                )
                .optional()?)
            })
            .await?
            .ok_or(RoomError::NotFound)
    }

    async fn audit(&self, actor: i64, action: &'static str, room_id: i64) -> RoomResult<()> {
        self.audit_action(actor, action, format!("room:{room_id}"))
            .await
    }

    /// Запись в журнал аудита (действия модерации).
    pub async fn audit_action(
        &self,
        actor: i64,
        action: &'static str,
        target: String,
    ) -> RoomResult<()> {
        let now = self.clock.now();
        self.db
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO audit_log(actor, action, target, at) VALUES (?1, ?2, ?3, ?4)",
                    params![format!("account:{actor}"), action, target, now],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub async fn create(
        &self,
        a: Authed,
        name: &str,
        private: bool,
        password: Option<&str>,
        persistent: bool,
    ) -> RoomResult<i64> {
        self.create_with(a, name, private, password, persistent, Layout::default())
            .await
    }

    /// Создать комнату с разделом, порядком и лимитом. Раздел и порядок от обычного
    /// пользователя игнорируются: его комната попадает в пользовательские.
    pub async fn create_with(
        &self,
        a: Authed,
        name: &str,
        private: bool,
        password: Option<&str>,
        persistent: bool,
        layout: Layout,
    ) -> RoomResult<i64> {
        let name = valid_name(name).ok_or(RoomError::BadName)?;
        let role = self.role(a.account_id).await?;
        if persistent && !role.is_admin() {
            return Err(RoomError::PersistentNotAllowed);
        }
        if layout.max_members > MAX_MEMBERS_LIMIT {
            return Err(RoomError::BadLimit);
        }
        let (category, position) = if role.is_admin() {
            (
                valid_category(&layout.category).ok_or(RoomError::BadCategory)?,
                layout.position,
            )
        } else {
            (String::new(), 0)
        };
        let max_members = layout.max_members;
        let hash = match (private, password) {
            (true, Some(p)) if valid_password(p) => Some(self.hasher.hash(p.to_string()).await),
            (true, Some(_)) | (true, None) => return Err(RoomError::BadPassword),
            (false, _) => None,
        };
        let now = self.clock.now();
        let limit_one = !role.is_admin();
        let acc = a.account_id;
        self.db
            .write(move |tx| {
                if limit_one {
                    let owned: i64 = tx.query_row("SELECT count(*) FROM rooms WHERE owner_id = ?1", [acc], |r| r.get(0))?;
                    if owned > 0 {
                        return Ok(Err(RoomError::AlreadyOwnsRoom));
                    }
                }
                tx.execute(
                    "INSERT INTO rooms(name, owner_id, private, password_hash, persistent, created_at, last_active_at, category, position, max_members) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7, ?8, ?9)",
                    params![name, acc, private, hash, persistent, now, category, position, max_members],
                )?;
                Ok(Ok(tx.last_insert_rowid()))
            })
            .await?
    }

    /// Список комнат: у приватной, где пользователь не находится, видно только название.
    pub async fn list(&self, a: Authed) -> RoomResult<Vec<RoomView>> {
        let role = self.role(a.account_id).await?;
        type Row = (i64, String, bool, bool, i64, String, i32, u32);
        let rows: Vec<Row> = self
            .db
            .read(|c| {
                let mut st = c.prepare("SELECT id, name, private, persistent, owner_id, category, position, max_members FROM rooms ORDER BY persistent DESC, position, id")?;
                let v = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)))?.collect::<Result<Vec<_>, _>>()?;
                Ok(v)
            })
            .await?;
        let p = self.presence.lock().unwrap();
        let mine = p.device_room.get(&a.device_id).copied();
        Ok(rows
            .into_iter()
            .map(
                |(id, name, private, persistent, owner, category, position, max_members)| {
                    let visible =
                        !private || role.is_admin() || mine == Some(id) || owner == a.account_id;
                    let members = p.rooms.get(&id).map(|m| {
                        let mut v: Vec<i64> = m.values().copied().collect();
                        v.sort_unstable();
                        v.dedup();
                        v
                    });
                    RoomView {
                        id,
                        name,
                        private,
                        persistent,
                        owner_id: visible.then_some(owner),
                        member_count: p.rooms.get(&id).map_or(0, distinct_accounts),
                        members: visible.then(|| members.unwrap_or_default()),
                        category,
                        position,
                        max_members,
                    }
                },
            )
            .collect())
    }

    /// Изменить название, тип и пароль (владелец комнаты или администратор).
    pub async fn update(
        &self,
        a: Authed,
        room_id: i64,
        name: Option<&str>,
        private: Option<bool>,
        password: Option<&str>,
    ) -> RoomResult<()> {
        let row = self.row(room_id).await?;
        let role = self.role(a.account_id).await?;
        if row.owner_id != a.account_id && !role.is_admin() {
            return Err(RoomError::Forbidden);
        }
        let name = match name {
            Some(n) => Some(valid_name(n).ok_or(RoomError::BadName)?),
            None => None,
        };
        let new_private = private.unwrap_or(row.private);
        let hash = match (new_private, password) {
            (true, Some(p)) if valid_password(p) => {
                Some(Some(self.hasher.hash(p.to_string()).await))
            }
            (true, Some(_)) => return Err(RoomError::BadPassword),
            (true, None) if row.password_hash.is_none() => return Err(RoomError::BadPassword),
            (true, None) => None,     // пароль не меняется
            (false, _) => Some(None), // открытая комната — пароль снимается
        };
        self.db
            .write(move |tx| {
                if let Some(n) = name {
                    tx.execute(
                        "UPDATE rooms SET name = ?1 WHERE id = ?2",
                        params![n, room_id],
                    )?;
                }
                tx.execute(
                    "UPDATE rooms SET private = ?1 WHERE id = ?2",
                    params![new_private, room_id],
                )?;
                if let Some(h) = hash {
                    tx.execute(
                        "UPDATE rooms SET password_hash = ?1 WHERE id = ?2",
                        params![h, room_id],
                    )?;
                }
                Ok(())
            })
            .await?;
        if row.owner_id != a.account_id {
            self.audit(a.account_id, "room.update", room_id).await?;
        }
        Ok(())
    }

    /// Раздел и порядок (только администраторы), лимит участников (владелец или администратор).
    pub async fn update_layout(
        &self,
        a: Authed,
        room_id: i64,
        category: Option<&str>,
        position: Option<i32>,
        max_members: Option<u32>,
    ) -> RoomResult<()> {
        if category.is_none() && position.is_none() && max_members.is_none() {
            return Ok(());
        }
        let row = self.row(room_id).await?;
        let role = self.role(a.account_id).await?;
        let owner = row.owner_id == a.account_id;
        if (category.is_some() || position.is_some()) && !role.is_admin() {
            return Err(RoomError::Forbidden);
        }
        if !owner && !role.is_admin() {
            return Err(RoomError::Forbidden);
        }
        if max_members.is_some_and(|m| m > MAX_MEMBERS_LIMIT) {
            return Err(RoomError::BadLimit);
        }
        let category = match category {
            Some(c) => Some(valid_category(c).ok_or(RoomError::BadCategory)?),
            None => None,
        };
        self.db
            .write(move |tx| {
                if let Some(c) = category {
                    tx.execute(
                        "UPDATE rooms SET category = ?1 WHERE id = ?2",
                        params![c, room_id],
                    )?;
                }
                if let Some(p) = position {
                    tx.execute(
                        "UPDATE rooms SET position = ?1 WHERE id = ?2",
                        params![p, room_id],
                    )?;
                }
                if let Some(m) = max_members {
                    tx.execute(
                        "UPDATE rooms SET max_members = ?1 WHERE id = ?2",
                        params![m, room_id],
                    )?;
                }
                Ok(())
            })
            .await?;
        if !owner {
            self.audit(a.account_id, "room.update", room_id).await?;
        }
        Ok(())
    }

    /// Число зарегистрированных аккаунтов (для счётчика «в сети / всего»).
    pub async fn account_count(&self) -> RoomResult<u32> {
        Ok(self
            .db
            .read(|c| Ok(c.query_row("SELECT count(*) FROM accounts", [], |r| r.get(0))?))
            .await?)
    }

    /// Передать комнату другому пользователю (владелец комнаты или администратор).
    pub async fn transfer(&self, a: Authed, room_id: i64, new_owner: i64) -> RoomResult<()> {
        let row = self.row(room_id).await?;
        let role = self.role(a.account_id).await?;
        if row.owner_id != a.account_id && !role.is_admin() {
            return Err(RoomError::Forbidden);
        }
        let target_admin = self.role(new_owner).await?.is_admin();
        self.db
            .write(move |tx| {
                let exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM accounts WHERE id = ?1)",
                    [new_owner],
                    |r| r.get(0),
                )?;
                if !exists {
                    return Ok(Err(RoomError::NotFound));
                }
                if !target_admin {
                    let owned: i64 = tx.query_row(
                        "SELECT count(*) FROM rooms WHERE owner_id = ?1",
                        [new_owner],
                        |r| r.get(0),
                    )?;
                    if owned > 0 {
                        return Ok(Err(RoomError::TargetOwnsRoom));
                    }
                }
                tx.execute(
                    "UPDATE rooms SET owner_id = ?1 WHERE id = ?2",
                    params![new_owner, room_id],
                )?;
                Ok(Ok(()))
            })
            .await??;
        self.audit(a.account_id, "room.transfer", room_id).await
    }

    /// Удалить комнату (её владелец или администратор). Находящиеся внутри выходят.
    pub async fn delete(&self, a: Authed, room_id: i64) -> RoomResult<Vec<i64>> {
        let row = self.row(room_id).await?;
        let role = self.role(a.account_id).await?;
        if row.owner_id != a.account_id && !role.is_admin() {
            return Err(RoomError::Forbidden);
        }
        self.db
            .write(move |tx| Ok(tx.execute("DELETE FROM rooms WHERE id = ?1", [room_id])?))
            .await?;
        let evicted = self.evict_room(room_id);
        if row.owner_id != a.account_id {
            self.audit(a.account_id, "room.delete", room_id).await?;
        }
        Ok(evicted)
    }

    /// Войти в комнату (устройство выходит из прежней). Возвращает прежнюю комнату, если была.
    pub async fn join(
        &self,
        a: Authed,
        room_id: i64,
        password: Option<&str>,
    ) -> RoomResult<Option<i64>> {
        self.join_inner(a, room_id, password, false).await
    }

    /// Перемещение модератором: без пароля и сверх лимита.
    pub async fn force_join(&self, a: Authed, room_id: i64) -> RoomResult<Option<i64>> {
        self.join_inner(a, room_id, None, true).await
    }

    async fn join_inner(
        &self,
        a: Authed,
        room_id: i64,
        password: Option<&str>,
        forced: bool,
    ) -> RoomResult<Option<i64>> {
        let row = self.row(room_id).await?;
        let owner = row.owner_id == a.account_id;
        let admin = forced || (!owner && self.role(a.account_id).await?.is_admin());
        if row.max_members > 0 && !owner && !admin {
            let p = self.presence.lock().unwrap();
            let full = p.rooms.get(&room_id).is_some_and(|m| {
                !m.values().any(|&acc| acc == a.account_id)
                    && distinct_accounts(m) >= row.max_members
            });
            if full {
                return Err(RoomError::Full);
            }
        }
        if row.private && !owner && !admin {
            let ok = match (password, row.password_hash) {
                (Some(p), Some(h)) => self.hasher.verify(p.to_string(), h).await,
                _ => false,
            };
            if !ok {
                return Err(RoomError::WrongPassword);
            }
        }
        let now = self.clock.now();
        self.db
            .write(move |tx| {
                Ok(tx.execute(
                    "UPDATE rooms SET last_active_at = ?1 WHERE id = ?2",
                    params![now, room_id],
                )?)
            })
            .await?;
        let mut p = self.presence.lock().unwrap();
        let prev = p.device_room.insert(a.device_id, room_id);
        if let Some(old) = prev
            && let Some(m) = p.rooms.get_mut(&old)
        {
            m.remove(&a.device_id);
        }
        p.rooms
            .entry(room_id)
            .or_default()
            .insert(a.device_id, a.account_id);
        Ok(prev.filter(|&o| o != room_id))
    }

    /// Выход (или обрыв соединения). Возвращает комнату, из которой вышли.
    pub fn leave(&self, device_id: i64) -> Option<i64> {
        let mut p = self.presence.lock().unwrap();
        let room = p.device_room.remove(&device_id)?;
        if let Some(m) = p.rooms.get_mut(&room) {
            m.remove(&device_id);
            if m.is_empty() {
                p.rooms.remove(&room);
            }
        }
        Some(room)
    }

    /// Устройства в комнате: (устройство, аккаунт).
    pub fn members(&self, room_id: i64) -> Vec<(i64, i64)> {
        let p = self.presence.lock().unwrap();
        let mut v: Vec<(i64, i64)> = p
            .rooms
            .get(&room_id)
            .map(|m| m.iter().map(|(d, a)| (*d, *a)).collect())
            .unwrap_or_default();
        v.sort_unstable();
        v
    }

    /// Устройства аккаунта, находящиеся в комнатах: (устройство, комната).
    pub fn devices_of(&self, account_id: i64) -> Vec<(i64, i64)> {
        let p = self.presence.lock().unwrap();
        let mut v: Vec<(i64, i64)> = p
            .rooms
            .iter()
            .flat_map(|(&room, m)| {
                m.iter()
                    .filter(move |(_, acc)| **acc == account_id)
                    .map(move |(&d, _)| (d, room))
            })
            .collect();
        v.sort_unstable();
        v
    }

    /// Аккаунт устройства, находящегося в какой-либо комнате.
    pub fn account_of(&self, device_id: i64) -> Option<i64> {
        let p = self.presence.lock().unwrap();
        let room = p.device_room.get(&device_id)?;
        p.rooms.get(room)?.get(&device_id).copied()
    }

    pub fn room_of(&self, device_id: i64) -> Option<i64> {
        self.presence
            .lock()
            .unwrap()
            .device_room
            .get(&device_id)
            .copied()
    }

    fn evict_room(&self, room_id: i64) -> Vec<i64> {
        let mut p = self.presence.lock().unwrap();
        let devices: Vec<i64> = p
            .rooms
            .remove(&room_id)
            .map(|m| m.into_keys().collect())
            .unwrap_or_default();
        for d in &devices {
            p.device_room.remove(d);
        }
        devices
    }

    /// Удалить временные комнаты без посетителей дольше 4 дней. Возвращает число удалённых.
    pub async fn cleanup(&self) -> RoomResult<usize> {
        let now = self.clock.now();
        // Занятые комнаты считаются активными: обновляем им время.
        let occupied: Vec<i64> = self
            .presence
            .lock()
            .unwrap()
            .rooms
            .keys()
            .copied()
            .collect();
        Ok(self
            .db
            .write(move |tx| {
                for id in &occupied {
                    tx.execute(
                        "UPDATE rooms SET last_active_at = ?1 WHERE id = ?2",
                        params![now, id],
                    )?;
                }
                Ok(tx.execute(
                    "DELETE FROM rooms WHERE persistent = 0 AND last_active_at < ?1",
                    [now - TEMP_ROOM_TTL_S],
                )?)
            })
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicI64, Ordering};

    use super::*;
    use crate::config::Auth;

    struct ManualClock(AtomicI64);
    impl Clock for ManualClock {
        fn now(&self) -> i64 {
            self.0.load(Ordering::Relaxed)
        }
    }

    struct Env {
        svc: RoomService,
        db: Db,
        clock: Arc<ManualClock>,
        _dir: tempfile::TempDir,
    }

    fn env() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("r.db"), 2).unwrap();
        let clock = Arc::new(ManualClock(AtomicI64::new(1_800_000_000)));
        let hasher = PasswordHasherPool::new(&Auth {
            argon2_m_kib: 15_360,
            argon2_t: 1,
            ..Auth::default()
        });
        Env {
            svc: RoomService::new(db.clone(), hasher, clock.clone()),
            db,
            clock,
            _dir: dir,
        }
    }

    async fn user(e: &Env, name: &str, role: &str) -> Authed {
        let (n, r) = (name.to_string(), role.to_string());
        let id = e
            .db
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO accounts(username, password_hash, account_key, recovery_key, role, created_at) VALUES (?1, 'x', x'00', x'00', ?2, 0)",
                    params![n, r],
                )?;
                Ok(tx.last_insert_rowid())
            })
            .await
            .unwrap();
        Authed {
            account_id: id,
            device_id: id * 100,
        }
    }

    #[tokio::test]
    async fn create_rules() {
        let e = env();
        let (alice, admin) = (
            user(&e, "alice", "member").await,
            user(&e, "root", "admin").await,
        );
        assert!(matches!(
            e.svc.create(alice, "  ", false, None, false).await,
            Err(RoomError::BadName)
        ));
        assert!(matches!(
            e.svc.create(alice, "Лобби", false, None, true).await,
            Err(RoomError::PersistentNotAllowed)
        ));
        assert!(matches!(
            e.svc.create(alice, "Секрет", true, None, false).await,
            Err(RoomError::BadPassword)
        ));
        e.svc
            .create(alice, "Комната Алисы", false, None, false)
            .await
            .unwrap();
        // Одна своя комната.
        assert!(matches!(
            e.svc.create(alice, "Вторая", false, None, false).await,
            Err(RoomError::AlreadyOwnsRoom)
        ));
        // Администратор — без лимита и может постоянные.
        e.svc
            .create(admin, "Лобби", false, None, true)
            .await
            .unwrap();
        e.svc
            .create(admin, "Штаб", true, Some("pass1234"), true)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn private_room_visibility_and_password() {
        let e = env();
        let (alice, bob, admin) = (
            user(&e, "alice", "member").await,
            user(&e, "bob", "member").await,
            user(&e, "root", "admin").await,
        );
        let id = e
            .svc
            .create(alice, "Секрет", true, Some("pass1234"), false)
            .await
            .unwrap();
        e.svc.join(alice, id, None).await.unwrap(); // владелец — без пароля
        // Боб снаружи видит только название.
        let v = e.svc.list(bob).await.unwrap();
        assert_eq!(v[0].name, "Секрет");
        assert_eq!((v[0].owner_id, v[0].members.clone()), (None, None));
        // Без пароля и с неверным — нельзя, с верным — можно.
        assert!(matches!(
            e.svc.join(bob, id, None).await,
            Err(RoomError::WrongPassword)
        ));
        assert!(matches!(
            e.svc.join(bob, id, Some("nope")).await,
            Err(RoomError::WrongPassword)
        ));
        e.svc.join(bob, id, Some("pass1234")).await.unwrap();
        let v = e.svc.list(bob).await.unwrap();
        assert_eq!(
            v[0].members.clone().unwrap(),
            vec![alice.account_id, bob.account_id]
        );
        // Администратор входит без пароля и видит состав.
        e.svc.join(admin, id, None).await.unwrap();
        assert_eq!(e.svc.members(id).len(), 3);
    }

    #[tokio::test]
    async fn presence_moves_between_rooms() {
        let e = env();
        let (alice, admin) = (
            user(&e, "alice", "member").await,
            user(&e, "root", "admin").await,
        );
        let a = e.svc.create(admin, "A", false, None, true).await.unwrap();
        let b = e.svc.create(admin, "B", false, None, true).await.unwrap();
        assert_eq!(e.svc.join(alice, a, None).await.unwrap(), None);
        assert_eq!(e.svc.join(alice, b, None).await.unwrap(), Some(a));
        assert!(e.svc.members(a).is_empty());
        assert_eq!(e.svc.room_of(alice.device_id), Some(b));
        assert_eq!(e.svc.leave(alice.device_id), Some(b));
        assert_eq!(e.svc.room_of(alice.device_id), None);
    }

    #[tokio::test]
    async fn owner_and_admin_management() {
        let e = env();
        let (alice, bob, carol, admin) = (
            user(&e, "alice", "member").await,
            user(&e, "bob", "member").await,
            user(&e, "carol", "member").await,
            user(&e, "root", "admin").await,
        );
        let id = e
            .svc
            .create(alice, "Алиса", false, None, false)
            .await
            .unwrap();
        e.svc
            .create(carol, "Кэрол", false, None, false)
            .await
            .unwrap();
        // Чужой не может редактировать и удалять.
        assert!(matches!(
            e.svc.update(bob, id, Some("x"), None, None).await,
            Err(RoomError::Forbidden)
        ));
        assert!(matches!(
            e.svc.delete(bob, id).await,
            Err(RoomError::Forbidden)
        ));
        // Владелец делает комнату приватной с паролем, затем снимает пароль.
        e.svc
            .update(alice, id, Some("Тихая"), Some(true), Some("pass1234"))
            .await
            .unwrap();
        e.svc
            .update(alice, id, None, Some(false), None)
            .await
            .unwrap();
        // Передача: Кэрол уже владеет комнатой — нельзя; Бобу — можно.
        assert!(matches!(
            e.svc.transfer(alice, id, carol.account_id).await,
            Err(RoomError::TargetOwnsRoom)
        ));
        e.svc.transfer(alice, id, bob.account_id).await.unwrap();
        assert!(matches!(
            e.svc.delete(alice, id).await,
            Err(RoomError::Forbidden)
        ));
        // Администратор удаляет любую комнату, находившиеся внутри выходят; действие в audit log.
        e.svc.join(bob, id, None).await.unwrap();
        assert_eq!(e.svc.delete(admin, id).await.unwrap(), vec![bob.device_id]);
        assert_eq!(e.svc.room_of(bob.device_id), None);
        let n: i64 =
            e.db.read(|c| {
                Ok(c.query_row(
                    "SELECT count(*) FROM audit_log WHERE action = 'room.delete'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(n, 1);
    }

    #[tokio::test]
    async fn sections_order_and_member_limit() {
        let e = env();
        let (alice, bob, carol, admin) = (
            user(&e, "alice", "member").await,
            user(&e, "bob", "member").await,
            user(&e, "carol", "member").await,
            user(&e, "root", "admin").await,
        );
        let layout = |c: &str, p, m| Layout {
            category: c.into(),
            position: p,
            max_members: m,
        };
        let cs = e
            .svc
            .create_with(
                admin,
                "CS [2]",
                false,
                None,
                true,
                layout("Counter-Strike", 20, 2),
            )
            .await
            .unwrap();
        e.svc
            .create_with(admin, "Общая", false, None, true, layout("Общение", 10, 0))
            .await
            .unwrap();
        // Обычный пользователь не выбирает раздел: его комната — в пользовательских.
        let own = e
            .svc
            .create_with(alice, "Моя", false, None, false, layout("Общение", -5, 3))
            .await
            .unwrap();
        let v = e.svc.list(bob).await.unwrap();
        let order: Vec<(&str, &str)> = v
            .iter()
            .map(|r| (r.category.as_str(), r.name.as_str()))
            .collect();
        assert_eq!(
            order,
            vec![
                ("Общение", "Общая"),
                ("Counter-Strike", "CS [2]"),
                ("", "Моя")
            ]
        );
        assert_eq!(v[2].max_members, 3);
        // Владелец меняет лимит, но не раздел.
        assert!(matches!(
            e.svc
                .update_layout(alice, own, Some("VIP"), None, None)
                .await,
            Err(RoomError::Forbidden)
        ));
        e.svc
            .update_layout(alice, own, None, None, Some(5))
            .await
            .unwrap();
        assert!(matches!(
            e.svc
                .update_layout(alice, own, None, None, Some(1000))
                .await,
            Err(RoomError::BadLimit)
        ));
        // Лимит 2: третий не входит, повторный вход того же — можно, администратор — сверх лимита.
        e.svc.join(alice, cs, None).await.unwrap();
        e.svc.join(bob, cs, None).await.unwrap();
        assert!(matches!(
            e.svc.join(carol, cs, None).await,
            Err(RoomError::Full)
        ));
        e.svc.join(bob, cs, None).await.unwrap();
        e.svc.join(admin, cs, None).await.unwrap();
        let v = e.svc.list(carol).await.unwrap();
        assert_eq!(v.iter().find(|r| r.id == cs).unwrap().member_count, 3);
        e.svc.leave(bob.device_id);
        e.svc.leave(admin.device_id);
        e.svc.join(carol, cs, None).await.unwrap();
        assert_eq!(e.svc.account_count().await.unwrap(), 4);
    }

    #[tokio::test]
    async fn temporary_rooms_expire_and_owner_deletion_cascades() {
        let e = env();
        let (alice, bob, admin) = (
            user(&e, "alice", "member").await,
            user(&e, "bob", "member").await,
            user(&e, "root", "admin").await,
        );
        e.svc
            .create(alice, "Временная", false, None, false)
            .await
            .unwrap();
        let busy = e
            .svc
            .create(bob, "Занятая", false, None, false)
            .await
            .unwrap();
        e.svc
            .create(admin, "Постоянная", false, None, true)
            .await
            .unwrap();
        e.svc.join(bob, busy, None).await.unwrap();
        e.clock.0.fetch_add(4 * 86_400 + 1, Ordering::Relaxed);
        // Пустая временная удаляется; занятая и постоянная остаются.
        assert_eq!(e.svc.cleanup().await.unwrap(), 1);
        let names: Vec<String> = e
            .svc
            .list(admin)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(names, vec!["Постоянная", "Занятая"]);
        // Удаление аккаунта владельца удаляет его комнату.
        let bob_id = bob.account_id;
        e.db.write(move |tx| Ok(tx.execute("DELETE FROM accounts WHERE id = ?1", [bob_id])?))
            .await
            .unwrap();
        let names: Vec<String> = e
            .svc
            .list(admin)
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.name)
            .collect();
        assert_eq!(names, vec!["Постоянная"]);
    }
}
