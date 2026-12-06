//! Модерация (этап 6b): роли, серверный mute, перемещение, исключение из комнаты,
//! предупреждения, баны (временные и бессрочные, по аккаунту и по устройствам),
//! запрет демонстрации экрана. Все действия — в журнал аудита.
//!
//! Матрица прав (01-requirements B-2):
//! * действовать можно только над тем, чья роль **ниже** своей;
//! * модератор: mute, перемещение, исключение, предупреждение, бан до 24 ч, удаление сообщений;
//! * администратор: дополнительно бессрочный бан, бан по устройствам, запрет демонстрации,
//!   назначение модераторов;
//! * владелец сервера: всё, включая назначение администраторов. Владельца назначает только
//!   `nexus-admin` по SSH.
//!
//! Кто наказал, пострадавший не видит (A-9): событие без автора; автор — в журнале аудита.

use std::sync::Arc;

use rusqlite::{Connection, OptionalExtension, params};

use crate::auth::{AuthError, Clock};
use crate::db::{Db, DbError};
use crate::rooms::Role;

/// Модератору — баны не дольше суток.
pub const MODERATOR_MAX_BAN_S: i64 = 24 * 3600;
pub const MAX_REASON_CHARS: usize = 500;

#[derive(Debug, thiserror::Error)]
pub enum ModError {
    #[error("недостаточно прав")]
    Forbidden,
    #[error("пользователь не найден")]
    NotFound,
    #[error("модератор может банить не дольше чем на 24 ч")]
    TooLong,
    #[error("причина: до 500 символов")]
    BadReason,
    #[error("внутренняя ошибка")]
    Db(#[from] DbError),
}

pub type ModResult<T> = Result<T, ModError>;

/// Действие модерации (для проверки прав).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Mute,
    Move,
    Kick,
    Warn,
    /// `None` — бессрочно.
    Ban {
        duration_s: Option<i64>,
        devices: bool,
    },
    Unban,
    NoScreen,
    SetRole(Role),
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Owner => "owner",
            Role::Admin => "admin",
            Role::Moderator => "moderator",
            Role::Member => "member",
        }
    }
}

/// Проверка прав без обращения к БД (роли уже известны). `actor = None` — `nexus-admin`.
pub fn allowed(actor: Option<Role>, target: Role, action: Action) -> ModResult<()> {
    let Some(actor) = actor else {
        return Ok(()); // доступ по SSH = владелец VPS
    };
    if actor < Role::Moderator || actor <= target {
        return Err(ModError::Forbidden);
    }
    match action {
        Action::Mute | Action::Move | Action::Kick | Action::Warn => Ok(()),
        Action::Ban {
            duration_s,
            devices,
        } => {
            if actor >= Role::Admin {
                Ok(())
            } else if devices {
                Err(ModError::Forbidden)
            } else if duration_s.is_none_or(|d| d > MODERATOR_MAX_BAN_S) {
                Err(ModError::TooLong)
            } else {
                Ok(())
            }
        }
        Action::Unban | Action::NoScreen => {
            if actor >= Role::Admin {
                Ok(())
            } else {
                Err(ModError::Forbidden)
            }
        }
        Action::SetRole(new) => match new {
            Role::Owner => Err(ModError::Forbidden),
            Role::Admin if actor == Role::Owner => Ok(()),
            Role::Moderator | Role::Member if actor >= Role::Admin => Ok(()),
            _ => Err(ModError::Forbidden),
        },
    }
}

/// Действующий бан аккаунта: (до какого времени, причина). Для проверок при входе.
pub fn active_ban(
    c: &Connection,
    account_id: i64,
    now: i64,
) -> rusqlite::Result<Option<(Option<i64>, String)>> {
    c.query_row(
        "SELECT expires_at, reason FROM sanctions WHERE account_id = ?1 AND kind = 'ban' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?2) ORDER BY expires_at IS NULL DESC, expires_at DESC LIMIT 1",
        params![account_id, now],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

/// Забанено ли это устройство или оборудование (бан по устройствам).
pub fn hardware_banned(
    c: &Connection,
    device_key: &[u8],
    hw: Option<&[u8]>,
    now: i64,
) -> rusqlite::Result<Option<AuthError>> {
    let mut st = c.prepare_cached(
        "SELECT b.expires_at, s.reason FROM banned_hardware b JOIN sanctions s ON s.id = b.sanction_id WHERE b.value = ?1 AND s.revoked_at IS NULL AND (b.expires_at IS NULL OR b.expires_at > ?2)",
    )?;
    for v in std::iter::once(device_key).chain(hw) {
        if let Some((until, reason)) = st
            .query_row(params![v, now], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?
        {
            return Ok(Some(AuthError::Banned { until, reason }));
        }
    }
    Ok(None)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sanction {
    pub id: i64,
    pub kind: String,
    pub reason: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

pub struct Moderation {
    db: Db,
    clock: Arc<dyn Clock>,
}

fn reason_ok(r: &str) -> ModResult<String> {
    let r = r.trim();
    if r.chars().count() > MAX_REASON_CHARS || r.chars().any(|c| c.is_control() && c != '\n') {
        return Err(ModError::BadReason);
    }
    Ok(r.to_string())
}

impl Moderation {
    pub fn new(db: Db, clock: Arc<dyn Clock>) -> Self {
        Self { db, clock }
    }

    pub fn now(&self) -> i64 {
        self.clock.now()
    }

    pub async fn role(&self, account_id: i64) -> ModResult<Role> {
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
        r.map(|s| Role::parse(&s)).ok_or(ModError::NotFound)
    }

    /// Проверить права `actor` (None — nexus-admin) на действие над `target`.
    pub async fn check(&self, actor: Option<i64>, target: i64, action: Action) -> ModResult<()> {
        let target_role = self.role(target).await?;
        let actor_role = match actor {
            Some(a) => Some(self.role(a).await?),
            None => None,
        };
        allowed(actor_role, target_role, action)
    }

    pub async fn account_by_name(&self, username: &str) -> ModResult<i64> {
        let u = username.to_string();
        self.db
            .read(move |c| {
                Ok(
                    c.query_row("SELECT id FROM accounts WHERE username = ?1", [u], |r| {
                        r.get(0)
                    })
                    .optional()?,
                )
            })
            .await?
            .ok_or(ModError::NotFound)
    }

    async fn audit(
        &self,
        actor: Option<i64>,
        action: String,
        target: i64,
        details: String,
    ) -> ModResult<()> {
        let now = self.now();
        let actor = actor.map_or("nexus-admin".to_string(), |a| format!("account:{a}"));
        self.db
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO audit_log(actor, action, target, details, at) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![actor, action, format!("account:{target}"), details, now],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Записать санкцию. Возвращает её срок окончания.
    async fn add(
        &self,
        actor: Option<i64>,
        target: i64,
        kind: &'static str,
        duration_s: Option<i64>,
        devices: bool,
        reason: &str,
    ) -> ModResult<Option<i64>> {
        let reason = reason_ok(reason)?;
        let now = self.now();
        let until = duration_s.map(|d| now + d.max(1));
        let r2 = reason.clone();
        self.db
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO sanctions(account_id, kind, device_ban, reason, issued_by, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![target, kind, devices, r2, actor, now, until],
                )?;
                let sid = tx.last_insert_rowid();
                if devices {
                    // Все ключи устройств и отпечатки оборудования аккаунта.
                    let mut st = tx.prepare(
                        "SELECT device_key, hw_fingerprint FROM devices WHERE account_id = ?1",
                    )?;
                    let vals: Vec<(Vec<u8>, Option<Vec<u8>>)> = st
                        .query_map([target], |r| Ok((r.get(0)?, r.get(1)?)))?
                        .collect::<Result<_, _>>()?;
                    for (k, hw) in vals {
                        for v in std::iter::once(k).chain(hw) {
                            tx.execute(
                                "INSERT OR REPLACE INTO banned_hardware(value, sanction_id, expires_at) VALUES (?1, ?2, ?3)",
                                params![v, sid, until],
                            )?;
                        }
                    }
                }
                if kind == "ban" {
                    // Бан закрывает все сессии.
                    tx.execute("DELETE FROM sessions WHERE account_id = ?1", [target])?;
                }
                Ok(())
            })
            .await?;
        let details = format!(
            "{}{}{}",
            until.map_or("бессрочно".into(), |u| format!("до {u}")),
            if devices {
                ", по устройствам"
            } else {
                ""
            },
            if reason.is_empty() {
                String::new()
            } else {
                format!(": {reason}")
            }
        );
        self.audit(actor, format!("mod.{kind}"), target, details)
            .await?;
        Ok(until)
    }

    /// Снять действующие санкции вида `kind`.
    async fn revoke(&self, actor: Option<i64>, target: i64, kind: &'static str) -> ModResult<bool> {
        let now = self.now();
        let n = self
            .db
            .write(move |tx| {
                Ok(tx.execute(
                    "UPDATE sanctions SET revoked_at = ?1 WHERE account_id = ?2 AND kind = ?3 AND revoked_at IS NULL",
                    params![now, target, kind],
                )?)
            })
            .await?;
        if n > 0 {
            self.audit(actor, format!("mod.un{kind}"), target, String::new())
                .await?;
        }
        Ok(n > 0)
    }

    pub async fn ban(
        &self,
        actor: Option<i64>,
        target: i64,
        duration_s: Option<i64>,
        devices: bool,
        reason: &str,
    ) -> ModResult<Option<i64>> {
        self.check(
            actor,
            target,
            Action::Ban {
                duration_s,
                devices,
            },
        )
        .await?;
        self.add(actor, target, "ban", duration_s, devices, reason)
            .await
    }

    pub async fn unban(&self, actor: Option<i64>, target: i64) -> ModResult<bool> {
        self.check(actor, target, Action::Unban).await?;
        self.revoke(actor, target, "ban").await
    }

    pub async fn mute(
        &self,
        actor: Option<i64>,
        target: i64,
        duration_s: Option<i64>,
        reason: &str,
    ) -> ModResult<Option<i64>> {
        self.check(actor, target, Action::Mute).await?;
        self.revoke(None, target, "mute").await.ok();
        self.add(actor, target, "mute", duration_s, false, reason)
            .await
    }

    pub async fn unmute(&self, actor: Option<i64>, target: i64) -> ModResult<bool> {
        self.check(actor, target, Action::Mute).await?;
        self.revoke(actor, target, "mute").await
    }

    pub async fn warn(&self, actor: Option<i64>, target: i64, reason: &str) -> ModResult<()> {
        self.check(actor, target, Action::Warn).await?;
        self.add(actor, target, "warn", None, false, reason).await?;
        Ok(())
    }

    pub async fn set_noscreen(&self, actor: Option<i64>, target: i64, on: bool) -> ModResult<()> {
        self.check(actor, target, Action::NoScreen).await?;
        if on {
            self.add(actor, target, "noscreen", None, false, "").await?;
        } else {
            self.revoke(actor, target, "noscreen").await?;
        }
        Ok(())
    }

    /// Записать в журнал действие без санкции (перемещение, исключение из комнаты).
    pub async fn log_action(
        &self,
        actor: i64,
        target: i64,
        action: &'static str,
        details: String,
    ) -> ModResult<()> {
        self.audit(Some(actor), action.to_string(), target, details)
            .await
    }

    pub async fn set_role(&self, actor: Option<i64>, target: i64, role: Role) -> ModResult<()> {
        self.check(actor, target, Action::SetRole(role)).await?;
        let r = role.as_str();
        self.db
            .write(move |tx| {
                tx.execute(
                    "UPDATE accounts SET role = ?1 WHERE id = ?2",
                    params![r, target],
                )?;
                Ok(())
            })
            .await?;
        self.audit(actor, "mod.role".into(), target, r.into()).await
    }

    /// Действующий mute: `Some(срок)` (срок `None` — бессрочно).
    pub async fn muted(&self, account_id: i64) -> ModResult<Option<Option<i64>>> {
        let now = self.now();
        Ok(self
            .db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT expires_at FROM sanctions WHERE account_id = ?1 AND kind = 'mute' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?2) ORDER BY id DESC LIMIT 1",
                    params![account_id, now],
                    |r| r.get::<_, Option<i64>>(0),
                )
                .optional()?)
            })
            .await?)
    }

    pub async fn screen_forbidden(&self, account_id: i64) -> ModResult<bool> {
        Ok(self
            .db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sanctions WHERE account_id = ?1 AND kind = 'noscreen' AND revoked_at IS NULL)",
                    [account_id],
                    |r| r.get(0),
                )?)
            })
            .await?)
    }

    /// Санкции пользователя (для администрации), новые сверху.
    pub async fn list(&self, account_id: i64, active_only: bool) -> ModResult<Vec<Sanction>> {
        let now = self.now();
        Ok(self
            .db
            .read(move |c| {
                let mut st = c.prepare(
                    "SELECT id, kind, reason, created_at, expires_at FROM sanctions WHERE account_id = ?1 AND (?2 = 0 OR (revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?3))) ORDER BY id DESC LIMIT 100",
                )?;
                let v = st
                    .query_map(params![account_id, active_only, now], |r| {
                        Ok(Sanction {
                            id: r.get(0)?,
                            kind: r.get(1)?,
                            reason: r.get(2)?,
                            created_at: r.get(3)?,
                            expires_at: r.get(4)?,
                        })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(v)
            })
            .await?)
    }

    /// Истёкшие mute: аккаунты, у которых mute закончился с `since` по сейчас (для снятия в SFU).
    pub async fn mutes_expired_between(&self, since: i64, now: i64) -> ModResult<Vec<i64>> {
        Ok(self
            .db
            .read(move |c| {
                let mut st = c.prepare(
                    "SELECT DISTINCT account_id FROM sanctions WHERE kind = 'mute' AND revoked_at IS NULL AND expires_at > ?1 AND expires_at <= ?2",
                )?;
                let v = st
                    .query_map(params![since, now], |r| r.get(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(v)
            })
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Role::*;

    #[test]
    fn permission_matrix() {
        let ban = |d, dev| Action::Ban {
            duration_s: d,
            devices: dev,
        };
        // Нельзя трогать равного или старшего.
        assert!(allowed(Some(Moderator), Moderator, Action::Kick).is_err());
        assert!(allowed(Some(Admin), Owner, Action::Mute).is_err());
        assert!(allowed(Some(Member), Member, Action::Warn).is_err());
        // Модератор: обычные меры и бан до суток.
        for a in [Action::Mute, Action::Move, Action::Kick, Action::Warn] {
            assert!(allowed(Some(Moderator), Member, a).is_ok());
        }
        assert!(allowed(Some(Moderator), Member, ban(Some(3600), false)).is_ok());
        assert!(matches!(
            allowed(
                Some(Moderator),
                Member,
                ban(Some(MODERATOR_MAX_BAN_S + 1), false)
            ),
            Err(ModError::TooLong)
        ));
        assert!(matches!(
            allowed(Some(Moderator), Member, ban(None, false)),
            Err(ModError::TooLong)
        ));
        assert!(allowed(Some(Moderator), Member, ban(Some(60), true)).is_err());
        assert!(allowed(Some(Moderator), Member, Action::Unban).is_err());
        assert!(allowed(Some(Moderator), Member, Action::SetRole(Moderator)).is_err());
        // Администратор: бессрочно, по устройствам, назначает модераторов, но не администраторов.
        assert!(allowed(Some(Admin), Moderator, ban(None, true)).is_ok());
        assert!(allowed(Some(Admin), Member, Action::SetRole(Moderator)).is_ok());
        assert!(allowed(Some(Admin), Member, Action::SetRole(Admin)).is_err());
        // Владелец назначает администраторов; владельца — только nexus-admin.
        assert!(allowed(Some(Owner), Member, Action::SetRole(Admin)).is_ok());
        assert!(allowed(Some(Owner), Member, Action::SetRole(Owner)).is_err());
        assert!(allowed(None, Admin, Action::SetRole(Owner)).is_ok());
    }
}
