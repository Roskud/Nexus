//! Администрирование через unix-сокет (только локально, то есть по SSH).
//! Протокол: одна JSON-строка запроса → одна JSON-строка ответа. Сетевого админ-API нет.

use std::sync::Arc;

use rusqlite::params;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::auth::AuthService;
use crate::gateway::Gateway;
use crate::metrics::Metrics;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    UserDelete {
        username: String,
    },
    UserUnbindTelegram {
        username: String,
    },
    UserApprove {
        username: String,
    },
    UserList {
        limit: u32,
    },
    DeviceList {
        username: String,
    },
    DeviceUnbind {
        id: i64,
    },
    AuditTail {
        limit: u32,
    },
    LoginLog {
        username: Option<String>,
        limit: u32,
    },
    /// Роль: member | moderator | admin | owner (владельца назначают только здесь).
    UserRole {
        username: String,
        role: String,
    },
    /// Бан; `duration_s` не задан — бессрочно; `devices` — и по устройствам.
    UserBan {
        username: String,
        duration_s: Option<i64>,
        devices: bool,
        reason: String,
    },
    UserUnban {
        username: String,
    },
    UserSanctions {
        username: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default)]
    pub data: Value,
    #[serde(default)]
    pub error: String,
}

impl Response {
    fn ok(data: Value) -> Self {
        Self {
            ok: true,
            data,
            error: String::new(),
        }
    }
    fn err(e: impl ToString) -> Self {
        Self {
            ok: false,
            data: Value::Null,
            error: e.to_string(),
        }
    }
}

pub struct AdminCtx {
    pub auth: Arc<AuthService>,
    pub gateway: Arc<Gateway>,
    pub metrics: Arc<Metrics>,
}

const ACTOR: &str = "admin-cli";

#[cfg(unix)]
pub async fn serve(path: &std::path::Path, ctx: Arc<AdminCtx>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let _ = std::fs::remove_file(path);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    loop {
        let (stream, _) = listener.accept().await?;
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.len() > 64 * 1024 {
                    break;
                }
                let resp = match serde_json::from_str::<Request>(&line) {
                    Ok(req) => handle(&ctx, req).await,
                    Err(e) => Response::err(format!("bad request: {e}")),
                };
                let mut out = serde_json::to_string(&resp).unwrap();
                out.push('\n');
                if w.write_all(out.as_bytes()).await.is_err() {
                    break;
                }
            }
        });
    }
}

pub async fn handle(ctx: &AdminCtx, req: Request) -> Response {
    let db = ctx.auth.db().clone();
    let r: Result<Value, String> = match req {
        Request::Status => {
            let snap = ctx.metrics.sample(ctx.gateway.active_connections());
            let counts = db
                .read(|c| {
                    let q = |sql: &str| c.query_row(sql, [], |r| r.get::<_, i64>(0));
                    Ok(json!({
                        "accounts": q("SELECT count(*) FROM accounts")?,
                        "pending_approval": q("SELECT count(*) FROM accounts WHERE approved = 0")?,
                        "devices": q("SELECT count(*) FROM devices")?,
                        "sessions": q("SELECT count(*) FROM sessions")?,
                        "registration_drafts": q("SELECT count(*) FROM registration_drafts")?,
                    }))
                })
                .await;
            counts
                .map(|c| json!({ "version": env!("CARGO_PKG_VERSION"), "metrics": snap, "db": c }))
                .map_err(|e| e.to_string())
        }
        Request::UserDelete { username } => {
            ctx.auth.admin_delete_account(&username, ACTOR).await.map(|ok| json!({ "deleted": ok })).map_err(|e| e.to_string())
        }
        Request::UserUnbindTelegram { username } => {
            ctx.auth.admin_unbind_telegram(&username, ACTOR).await.map(|ok| json!({ "unbound": ok })).map_err(|e| e.to_string())
        }
        Request::UserRole { username, role } => {
            let md = ctx.gateway.moderation();
            let role = match role.as_str() {
                "member" => Some(crate::rooms::Role::Member),
                "moderator" => Some(crate::rooms::Role::Moderator),
                "admin" => Some(crate::rooms::Role::Admin),
                "owner" => Some(crate::rooms::Role::Owner),
                _ => None,
            };
            match (role, md.account_by_name(&username).await) {
                (None, _) => Err("роль: member, moderator, admin или owner".to_string()),
                (_, Err(e)) => Err(e.to_string()),
                (Some(role), Ok(id)) => md
                    .set_role(None, id, role)
                    .await
                    .map(|_| json!({ "username": username, "role": role.as_str() }))
                    .map_err(|e| e.to_string()),
            }
        }
        Request::UserBan { username, duration_s, devices, reason } => {
            let md = ctx.gateway.moderation();
            match md.account_by_name(&username).await {
                Err(e) => Err(e.to_string()),
                Ok(id) => match md.ban(None, id, duration_s, devices, &reason).await {
                    Ok(until) => {
                        ctx.gateway.disconnect_banned(id, until, &reason);
                        Ok(json!({ "banned": username, "until": until, "devices": devices }))
                    }
                    Err(e) => Err(e.to_string()),
                },
            }
        }
        Request::UserUnban { username } => {
            let md = ctx.gateway.moderation();
            match md.account_by_name(&username).await {
                Err(e) => Err(e.to_string()),
                Ok(id) => md.unban(None, id).await.map(|ok| json!({ "unbanned": ok })).map_err(|e| e.to_string()),
            }
        }
        Request::UserSanctions { username } => {
            let md = ctx.gateway.moderation();
            match md.account_by_name(&username).await {
                Err(e) => Err(e.to_string()),
                Ok(id) => md
                    .list(id, false)
                    .await
                    .map(|v| {
                        Value::Array(
                            v.into_iter()
                                .map(|s| json!({ "id": s.id, "kind": s.kind, "reason": s.reason, "created_at": s.created_at, "expires_at": s.expires_at }))
                                .collect(),
                        )
                    })
                    .map_err(|e| e.to_string()),
            }
        }
        Request::UserApprove { username } => ctx.auth.admin_approve(&username, ACTOR).await.map(|ok| json!({ "approved": ok })).map_err(|e| e.to_string()),
        Request::DeviceUnbind { id } => ctx.auth.admin_unbind_device(id, ACTOR).await.map(|ok| json!({ "unbound": ok })).map_err(|e| e.to_string()),
        Request::UserList { limit } => db
            .read(move |c| {
                let mut st = c.prepare(
                    "SELECT a.id, a.username, a.role, a.approved, a.telegram_id IS NOT NULL, a.created_at, (SELECT count(*) FROM devices d WHERE d.account_id = a.id)
                     FROM accounts a ORDER BY a.id LIMIT ?1",
                )?;
                let rows = st
                    .query_map([limit.min(1000)], |r| {
                        Ok(json!({ "id": r.get::<_, i64>(0)?, "username": r.get::<_, String>(1)?, "role": r.get::<_, String>(2)?,
                            "approved": r.get::<_, bool>(3)?, "telegram": r.get::<_, bool>(4)?, "created_at": r.get::<_, i64>(5)?, "devices": r.get::<_, i64>(6)? }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Value::Array(rows))
            })
            .await
            .map_err(|e| e.to_string()),
        Request::DeviceList { username } => db
            .read(move |c| {
                let mut st = c.prepare(
                    "SELECT d.id, d.name, d.key_alg, d.trusted, d.created_at, d.last_seen FROM devices d JOIN accounts a ON a.id = d.account_id WHERE a.username = ?1 ORDER BY d.id",
                )?;
                let rows = st
                    .query_map([username], |r| {
                        Ok(json!({ "id": r.get::<_, i64>(0)?, "name": r.get::<_, String>(1)?, "alg": r.get::<_, String>(2)?,
                            "trusted": r.get::<_, bool>(3)?, "created_at": r.get::<_, i64>(4)?, "last_seen": r.get::<_, Option<i64>>(5)? }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Value::Array(rows))
            })
            .await
            .map_err(|e| e.to_string()),
        Request::AuditTail { limit } => db
            .read(move |c| {
                let mut st = c.prepare("SELECT at, actor, action, target, details FROM audit_log ORDER BY id DESC LIMIT ?1")?;
                let rows = st
                    .query_map([limit.min(1000)], |r| {
                        Ok(json!({ "at": r.get::<_, i64>(0)?, "actor": r.get::<_, String>(1)?, "action": r.get::<_, String>(2)?,
                            "target": r.get::<_, Option<String>>(3)?, "details": r.get::<_, Option<String>>(4)? }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Value::Array(rows))
            })
            .await
            .map_err(|e| e.to_string()),
        Request::LoginLog { username, limit } => db
            .read(move |c| {
                let mut st = c.prepare(
                    "SELECT l.at, a.username, l.ip, l.event, l.device_id FROM login_log l LEFT JOIN accounts a ON a.id = l.account_id
                     WHERE ?1 IS NULL OR a.username = ?1 ORDER BY l.id DESC LIMIT ?2",
                )?;
                let rows = st
                    .query_map(params![username, limit.min(1000)], |r| {
                        Ok(json!({ "at": r.get::<_, i64>(0)?, "username": r.get::<_, Option<String>>(1)?, "ip": r.get::<_, String>(2)?,
                            "event": r.get::<_, String>(3)?, "device_id": r.get::<_, Option<i64>>(4)? }))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(Value::Array(rows))
            })
            .await
            .map_err(|e| e.to_string()),
    };
    match r {
        Ok(v) => Response::ok(v),
        Err(e) => Response::err(e),
    }
}

/// Клиент для `nexus-admin` (синхронный, без tokio).
#[cfg(unix)]
pub fn request(socket: &std::path::Path, req: &Request) -> std::io::Result<Response> {
    use std::io::{BufRead, Write};
    let mut s = std::os::unix::net::UnixStream::connect(socket)?;
    s.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    let mut line = serde_json::to_string(req).map_err(std::io::Error::other)?;
    line.push('\n');
    s.write_all(line.as_bytes())?;
    let mut resp = String::new();
    std::io::BufReader::new(s).read_line(&mut resp)?;
    serde_json::from_str(&resp).map_err(std::io::Error::other)
}
