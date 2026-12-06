//! Сертификаты устройств и подключение нового устройства (03-e2ee-identity.md §4, этап 4d).
//!
//! Сервер — только почтальон: хранит запрос нового устройства (открытые ключи) и ответ старого
//! (ключи аккаунта под HPKE нового устройства — прочитать их сервер не может). Сам сервер проверяет
//! лишь подпись сертификата: он подписан ключом этого аккаунта и выдан именно этому устройству.

use rusqlite::{OptionalExtension, params};

use super::{AuthError, AuthResult, AuthService, Authed};
use crate::db::DbError;
use nexus_crypto::device::DeviceCert;

/// Сколько живёт запрос на подключение.
pub const LINK_TTL_S: i64 = 600;
const MAX_BLOB: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingLink {
    pub device_id: i64,
    pub device_name: String,
    pub request: Vec<u8>,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCertEntry {
    pub device_id: i64,
    pub cert: Vec<u8>,
}

/// Сертификат подписан ключом аккаунта и выдан этому ключу устройства.
fn check_cert(cert_bytes: &[u8], account_key: &[u8], device_key: &[u8]) -> Result<(), AuthError> {
    if cert_bytes.len() > MAX_BLOB {
        return Err(AuthError::BadCertificate);
    }
    let cert = DeviceCert::from_bytes(cert_bytes).map_err(|_| AuthError::BadCertificate)?;
    let ak: [u8; 32] = account_key
        .try_into()
        .map_err(|_| AuthError::BadCertificate)?;
    cert.verify(&ak).map_err(|_| AuthError::BadCertificate)?;
    if cert.device_key.as_slice() != device_key {
        return Err(AuthError::BadCertificate);
    }
    Ok(())
}

impl AuthService {
    async fn device_state(&self, a: Authed) -> AuthResult<(Vec<u8>, Vec<u8>, bool)> {
        let (acc, dev) = (a.account_id, a.device_id);
        self.db
            .read(move |c| {
                Ok(c.query_row(
                    "SELECT a.account_key, d.device_key, d.trusted FROM devices d JOIN accounts a ON a.id = d.account_id WHERE d.id = ?1 AND a.id = ?2",
                    params![dev, acc],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?)
            })
            .await?
            .ok_or(AuthError::SessionInvalid)
    }

    /// Первое устройство после регистрации (или после ввода фразы) публикует свой сертификат,
    /// выпущенный ключом аккаунта, выведенным из фразы.
    pub async fn publish_own_cert(&self, a: Authed, cert: Vec<u8>) -> AuthResult<()> {
        let (account_key, device_key, _) = self.device_state(a).await?;
        check_cert(&cert, &account_key, &device_key)?;
        let dev = a.device_id;
        self.db
            .write(move |tx| {
                tx.execute(
                    "UPDATE devices SET cert = ?1, trusted = 1 WHERE id = ?2",
                    params![cert, dev],
                )?;
                tx.execute("DELETE FROM device_links WHERE device_id = ?1", [dev])?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Новое (неподтверждённое) устройство просит подключения. Повторный запрос заменяет прежний.
    pub async fn submit_link_request(&self, a: Authed, request: Vec<u8>) -> AuthResult<()> {
        if request.is_empty() || request.len() > MAX_BLOB {
            return Err(AuthError::BadKey);
        }
        let (_, _, trusted) = self.device_state(a).await?;
        if trusted {
            return Err(AuthError::AlreadyTrusted);
        }
        let now = self.clock.now();
        self.db
            .write(move |tx| {
                tx.execute(
                    "INSERT INTO device_links(device_id, account_id, request, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(device_id) DO UPDATE SET request = excluded.request, approval = NULL, created_at = excluded.created_at, expires_at = excluded.expires_at",
                    params![a.device_id, a.account_id, request, now, now + LINK_TTL_S],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Подтверждённое устройство видит запросы своего аккаунта.
    pub async fn pending_links(&self, a: Authed) -> AuthResult<Vec<PendingLink>> {
        let (_, _, trusted) = self.device_state(a).await?;
        if !trusted {
            return Err(AuthError::NotTrusted);
        }
        let now = self.clock.now();
        Ok(self
            .db
            .read(move |c| {
                let mut st = c.prepare(
                    "SELECT l.device_id, d.name, l.request, l.created_at FROM device_links l JOIN devices d ON d.id = l.device_id
                     WHERE l.account_id = ?1 AND l.approval IS NULL AND l.expires_at > ?2 ORDER BY l.created_at",
                )?;
                let rows = st
                    .query_map(params![a.account_id, now], |r| {
                        Ok(PendingLink { device_id: r.get(0)?, device_name: r.get(1)?, request: r.get(2)?, created_at: r.get(3)? })
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?)
    }

    /// Старое устройство одобряет: сертификат нового (проверяется) и пакет ключей под HPKE (не читается).
    pub async fn approve_link(
        &self,
        a: Authed,
        new_device_id: i64,
        cert: Vec<u8>,
        approval: Vec<u8>,
    ) -> AuthResult<()> {
        if approval.is_empty() || approval.len() > MAX_BLOB {
            return Err(AuthError::BadKey);
        }
        let (account_key, _, trusted) = self.device_state(a).await?;
        if !trusted {
            return Err(AuthError::NotTrusted);
        }
        let now = self.clock.now();
        let acc = a.account_id;
        let actor = format!("account:{acc}");
        self.db
            .write(move |tx| {
                let target: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT d.device_key FROM device_links l JOIN devices d ON d.id = l.device_id
                         WHERE l.device_id = ?1 AND l.account_id = ?2 AND l.expires_at > ?3",
                        params![new_device_id, acc, now],
                        |r| r.get(0),
                    )
                    .optional()?;
                let Some(device_key) = target else { return Ok(Err(AuthError::LinkNotFound)) };
                if let Err(e) = check_cert(&cert, &account_key, &device_key) {
                    return Ok(Err(e));
                }
                tx.execute("UPDATE devices SET cert = ?1, trusted = 1 WHERE id = ?2", params![cert, new_device_id])?;
                tx.execute("UPDATE device_links SET approval = ?1 WHERE device_id = ?2", params![approval, new_device_id])?;
                tx.execute(
                    "INSERT INTO audit_log(actor, action, target, at) VALUES (?1, 'device.link_approve', ?2, ?3)",
                    params![actor, new_device_id.to_string(), now],
                )?;
                Ok(Ok(()))
            })
            .await?
    }

    /// Старое устройство отклоняет запрос («это не я»): новое устройство и его сессии удаляются.
    pub async fn reject_link(&self, a: Authed, new_device_id: i64) -> AuthResult<()> {
        let (_, _, trusted) = self.device_state(a).await?;
        if !trusted {
            return Err(AuthError::NotTrusted);
        }
        let now = self.clock.now();
        let acc = a.account_id;
        self.db
            .write(move |tx| {
                let n = tx.execute(
                    "DELETE FROM devices WHERE id = ?1 AND account_id = ?2 AND trusted = 0 AND id IN (SELECT device_id FROM device_links)",
                    params![new_device_id, acc],
                )?;
                if n == 0 {
                    return Ok(Err(AuthError::LinkNotFound));
                }
                tx.execute(
                    "INSERT INTO audit_log(actor, action, target, at) VALUES (?1, 'device.link_reject', ?2, ?3)",
                    params![format!("account:{acc}"), new_device_id.to_string(), now],
                )?;
                Ok(Ok(()))
            })
            .await?
    }

    /// Новое устройство забирает ответ (один раз — после выдачи он удаляется с сервера).
    pub async fn take_link_approval(&self, a: Authed) -> AuthResult<Option<Vec<u8>>> {
        let dev = a.device_id;
        Ok(self
            .db
            .write(move |tx| {
                let ap: Option<Option<Vec<u8>>> = tx
                    .query_row(
                        "SELECT approval FROM device_links WHERE device_id = ?1",
                        [dev],
                        |r| r.get(0),
                    )
                    .optional()?;
                match ap {
                    Some(Some(bytes)) => {
                        tx.execute("DELETE FROM device_links WHERE device_id = ?1", [dev])?;
                        Ok(Some(bytes))
                    }
                    _ => Ok(None),
                }
            })
            .await?)
    }

    /// Сертификаты подтверждённых устройств аккаунта — для собеседников (проверяют подпись сами).
    pub async fn account_certs(&self, account_id: i64) -> AuthResult<Vec<DeviceCertEntry>> {
        Ok(self
            .db
            .read(move |c| {
                let mut st = c.prepare("SELECT id, cert FROM devices WHERE account_id = ?1 AND trusted = 1 AND cert IS NOT NULL ORDER BY id")?;
                let rows = st
                    .query_map([account_id], |r| Ok(DeviceCertEntry { device_id: r.get(0)?, cert: r.get(1)? }))?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .await?)
    }

    pub(super) async fn cleanup_links(&self, now: i64) -> Result<(), DbError> {
        self.db
            .write(move |tx| {
                // Просроченные неотвеченные запросы удаляются; неподтверждённое устройство остаётся
                // (может попросить снова или ввести фразу).
                tx.execute("DELETE FROM device_links WHERE expires_at <= ?1", [now])?;
                Ok(())
            })
            .await
    }
}
