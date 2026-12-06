//! Конфигурация сервера (`/etc/nexus/server.toml`), см. deploy/config/server.example.toml.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub network: Network,
    pub tls: Tls,
    pub database: Database,
    #[serde(default)]
    pub media: Media,
    #[serde(default)]
    pub storage: Storage,
    #[serde(default)]
    pub retention: Retention,
    pub telegram: Telegram,
    pub backup: Backup,
    #[serde(default)]
    pub auth: Auth,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub admin: Admin,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Admin {
    /// Unix-сокет для `nexus-admin` (доступ — только по SSH: права 0660, группа nexus-admin).
    pub socket: PathBuf,
    /// Пороги предупреждений.
    pub warn_rss_mb: u64,
    pub warn_mem_available_pct: u64,
    pub warn_disk_used_pct: u64,
}

impl Default for Admin {
    fn default() -> Self {
        Self {
            socket: "/run/nexus/admin.sock".into(),
            warn_rss_mb: 120,
            warn_mem_available_pct: 10,
            warn_disk_used_pct: 85,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub signaling_listen: SocketAddr,
    pub media_listen: SocketAddr,
    pub public_ip: std::net::IpAddr,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub key: PathBuf,
    pub cert: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Database {
    pub path: PathBuf,
    pub ephemeral_path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Media {
    pub video_egress_cap_mbps: u32,
    pub max_concurrent_streams: u32,
    pub voice_top_n: u32,
    pub p2p_enabled: bool,
    pub p2p_max_viewers: u32,
    pub p2p_connect_timeout_s: u32,
}

impl Default for Media {
    fn default() -> Self {
        Self {
            video_egress_cap_mbps: 40,
            max_concurrent_streams: 6,
            voice_top_n: 6,
            p2p_enabled: true,
            p2p_max_viewers: 4,
            p2p_connect_timeout_s: 5,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Storage {
    pub blobs_dir: PathBuf,
    pub blobs_max_gb: u32,
    pub user_quota_mb: u32,
    pub max_file_mb: u32,
}

impl Default for Storage {
    fn default() -> Self {
        Self {
            blobs_dir: "/var/lib/nexus/blobs".into(),
            blobs_max_gb: 4,
            user_quota_mb: 500,
            max_file_mb: 50,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Retention {
    pub room_chat_hours: u32,
    pub temp_room_inactive_days: u32,
    pub ip_log_days: u32,
    pub audit_days: u32,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            room_chat_hours: 24,
            temp_room_inactive_days: 4,
            ip_log_days: 90,
            audit_days: 90,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Telegram {
    pub bot_username: String,
    pub token_file: PathBuf,
    #[serde(default = "default_tg_api")]
    pub api_base: String,
    #[serde(default = "d10")]
    pub code_ttl_minutes: u32,
    #[serde(default = "d5")]
    pub code_attempts: u32,
    #[serde(default = "dtrue")]
    pub one_account_per_telegram: bool,
    #[serde(default = "dtrue")]
    pub notify_new_device: bool,
}

fn default_tg_api() -> String {
    "https://api.telegram.org".into()
}
fn d10() -> u32 {
    10
}
fn d5() -> u32 {
    5
}
fn dtrue() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Backup {
    #[serde(default = "d60")]
    pub interval_minutes: u32,
    #[serde(default = "d3")]
    pub keep: u32,
    pub age_recipient: String,
    pub target: String,
    pub github_repo: Option<String>,
    pub github_release_tag: Option<String>,
    pub github_token_file: Option<PathBuf>,
}

fn d60() -> u32 {
    60
}
fn d3() -> u32 {
    3
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Auth {
    pub registration_draft_minutes: u32,
    pub require_admin_approval: bool,
    pub argon2_m_kib: u32,
    pub argon2_t: u32,
    pub argon2_p: u32,
    pub argon2_concurrency: usize,
    /// Секрет для HMAC отпечатков оборудования и кодов (32+ байта, создаёт `nexus-admin init`).
    pub pepper_file: PathBuf,
}

impl Default for Auth {
    fn default() -> Self {
        Self {
            registration_draft_minutes: 15,
            require_admin_approval: false,
            argon2_m_kib: 19_456,
            argon2_t: 2,
            argon2_p: 1,
            argon2_concurrency: 2,
            pepper_file: "/etc/nexus/secrets/pepper".into(),
        }
    }
}

/// Лимиты частоты (окно — час, если не сказано иное).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Начатых регистраций с одного IP в час (мягкий: CGNAT).
    pub registrations_per_ip_hour: u32,
    /// С одной подсети /24 в час.
    pub registrations_per_subnet_hour: u32,
    /// Всего новых регистраций в час на сервер.
    pub registrations_global_hour: u32,
    /// Неудачных входов на аккаунт до блокировки с растущей задержкой.
    pub login_failures_per_account: u32,
    /// Попыток входа с IP в минуту.
    pub logins_per_ip_minute: u32,
    /// Одновременных подключений с одного IP (офис или CGNAT провайдера — много людей за одним адресом).
    pub max_conns_per_ip: u32,
    /// Одновременных подключений всего.
    pub max_conns_total: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            registrations_per_ip_hour: 10,
            registrations_per_subnet_hour: 30,
            registrations_global_hour: 60,
            login_failures_per_account: 5,
            logins_per_ip_minute: 30,
            max_conns_per_ip: 64,
            max_conns_total: 512,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {0}: {1}")]
    Read(PathBuf, std::io::Error),
    #[error("invalid config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid value: {0}")]
    Invalid(String),
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|e| ConfigError::Read(path.into(), e))?;
        let cfg: Config = toml::from_str(&text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let a = &self.auth;
        if a.argon2_m_kib < 15_360 || a.argon2_t < 1 || a.argon2_p < 1 {
            return Err(ConfigError::Invalid(
                "Argon2id ниже минимума OWASP (m >= 15 МиБ, t >= 1)".into(),
            ));
        }
        if a.argon2_concurrency == 0 || a.argon2_concurrency > 8 {
            return Err(ConfigError::Invalid(
                "auth.argon2_concurrency должен быть 1..=8".into(),
            ));
        }
        if self.network.signaling_listen.port() == self.network.media_listen.port()
            && self.network.signaling_listen.ip() == self.network.media_listen.ip()
        {
            // TCP signaling и UDP-медиа на одном порту допустимы, но ICE-TCP тоже использует медиапорт.
            return Err(ConfigError::Invalid(
                "signaling_listen и media_listen должны различаться".into(),
            ));
        }
        if self.backup.keep == 0 {
            return Err(ConfigError::Invalid("backup.keep должен быть >= 1".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let text = include_str!("../../../deploy/config/server.example.toml");
        let cfg: Config = toml::from_str(text).expect("example config must parse");
        cfg.validate().unwrap();
        assert_eq!(cfg.retention.audit_days, 90);
        assert!(cfg.telegram.one_account_per_telegram);
    }
}
