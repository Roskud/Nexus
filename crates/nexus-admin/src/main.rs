//! `nexus-admin` — администрирование сервера NEXUS. Работает только локально на сервере
//! (то есть по SSH): команды идут через unix-сокет `/run/nexus/admin.sock`.

use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use nexus_server::admin::Request;
use nexus_server::config::Config;

#[derive(Parser)]
#[command(
    name = "nexus-admin",
    version,
    about = "Администрирование сервера NEXUS (только по SSH)"
)]
struct Cli {
    /// Конфигурация сервера.
    #[arg(long, default_value = "/etc/nexus/server.toml")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Первичная настройка: TLS-ключ сервера, pepper, проверка портов. Печатает отпечаток для клиента.
    Init {
        /// Перезаписать существующие ключи (клиенты с прежним отпечатком перестанут подключаться!).
        #[arg(long)]
        force: bool,
    },
    /// Отпечаток SPKI ключа сервера (закрепляется в клиенте).
    Pin,
    /// Состояние сервера: ресурсы, подключения, счётчики, предупреждения.
    Status,
    /// Пользователи.
    #[command(subcommand)]
    User(UserCmd),
    /// Устройства.
    #[command(subcommand)]
    Device(DeviceCmd),
    /// Журнал действий администрации.
    Audit {
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Журнал входов (IP). Хранится 90 дней.
    Logins {
        #[arg(long)]
        user: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
}

#[derive(Subcommand)]
enum UserCmd {
    List {
        #[arg(long, default_value_t = 200)]
        limit: u32,
    },
    /// Полностью удалить аккаунт (освобождает Telegram и компьютер для новой регистрации).
    Delete {
        username: String,
        /// Не спрашивать подтверждение.
        #[arg(long)]
        yes: bool,
    },
    UnbindTelegram {
        username: String,
    },
    /// Одобрить аккаунт (если включено auth.require_admin_approval).
    Approve {
        username: String,
    },
    /// Назначить роль: member, moderator, admin, owner (владельца — только здесь).
    Role {
        username: String,
        role: String,
    },
    /// Забанить. Без --hours — бессрочно.
    Ban {
        username: String,
        /// Срок в часах.
        #[arg(long)]
        hours: Option<f64>,
        /// Также по устройствам и оборудованию (не войдёт и не зарегистрируется с этих ПК).
        #[arg(long)]
        devices: bool,
        #[arg(long, default_value = "")]
        reason: String,
    },
    Unban {
        username: String,
    },
    /// Баны, mute, предупреждения пользователя.
    Sanctions {
        username: String,
    },
}

#[derive(Subcommand)]
enum DeviceCmd {
    List { username: String },
    Unbind { id: i64 },
}

fn die(msg: &str) -> ! {
    eprintln!("nexus-admin: {msg}");
    std::process::exit(1);
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Init { force } => init(&cli.config, force),
        Cmd::Pin => {
            let cfg = load(&cli.config);
            let pem = std::fs::read(&cfg.tls.cert)
                .unwrap_or_else(|e| die(&format!("{}: {e}", cfg.tls.cert.display())));
            println!("sha256:{}", pin_from_pem(&pem));
        }
        Cmd::Status => call(&cli.config, Request::Status),
        Cmd::User(UserCmd::List { limit }) => call(&cli.config, Request::UserList { limit }),
        Cmd::User(UserCmd::Delete { username, yes }) => {
            if !yes {
                print!(
                    "Удалить аккаунт «{username}» безвозвратно? Старую зашифрованную переписку восстановить будет нельзя.\nВведите имя ещё раз: "
                );
                std::io::stdout().flush().ok();
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).ok();
                if line.trim() != username {
                    die("имя не совпало — отменено");
                }
            }
            call(&cli.config, Request::UserDelete { username })
        }
        Cmd::User(UserCmd::UnbindTelegram { username }) => {
            call(&cli.config, Request::UserUnbindTelegram { username })
        }
        Cmd::User(UserCmd::Approve { username }) => {
            call(&cli.config, Request::UserApprove { username })
        }
        Cmd::User(UserCmd::Role { username, role }) => {
            call(&cli.config, Request::UserRole { username, role })
        }
        Cmd::User(UserCmd::Ban {
            username,
            hours,
            devices,
            reason,
        }) => call(
            &cli.config,
            Request::UserBan {
                username,
                duration_s: hours.map(|h| (h * 3600.0).round().max(60.0) as i64),
                devices,
                reason,
            },
        ),
        Cmd::User(UserCmd::Unban { username }) => {
            call(&cli.config, Request::UserUnban { username })
        }
        Cmd::User(UserCmd::Sanctions { username }) => {
            call(&cli.config, Request::UserSanctions { username })
        }
        Cmd::Device(DeviceCmd::List { username }) => {
            call(&cli.config, Request::DeviceList { username })
        }
        Cmd::Device(DeviceCmd::Unbind { id }) => call(&cli.config, Request::DeviceUnbind { id }),
        Cmd::Audit { limit } => call(&cli.config, Request::AuditTail { limit }),
        Cmd::Logins { user, limit } => call(
            &cli.config,
            Request::LoginLog {
                username: user,
                limit,
            },
        ),
    }
}

fn load(path: &Path) -> Config {
    Config::load(path).unwrap_or_else(|e| die(&e.to_string()))
}

fn pin_from_pem(pem: &[u8]) -> String {
    hex::encode(
        nexus_server::tls::pin_from_pem(pem).unwrap_or_else(|e| die(&format!("сертификат: {e}"))),
    )
}

#[cfg(unix)]
fn call(config: &Path, req: Request) {
    let cfg = load(config);
    let resp = nexus_server::admin::request(&cfg.admin.socket, &req).unwrap_or_else(|e| {
        die(&format!(
            "нет связи с сервером через {} ({e}). Сервер запущен? Нужны права группы nexus-admin (или root).",
            cfg.admin.socket.display()
        ))
    });
    if resp.ok {
        println!("{}", serde_json::to_string_pretty(&resp.data).unwrap());
    } else {
        die(&resp.error);
    }
}

#[cfg(not(unix))]
fn call(_: &Path, _: Request) {
    die("nexus-admin работает только на сервере Linux");
}

fn write_secret(path: &Path, data: &[u8], mode: u32, force: bool) -> bool {
    if path.exists() && !force {
        println!("  {} — уже есть, оставлен без изменений", path.display());
        return false;
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).unwrap_or_else(|e| die(&format!("{}: {e}", dir.display())));
    }
    std::fs::write(path, data).unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|e| die(&format!("chmod {}: {e}", path.display())));
    }
    let _ = mode;
    println!("  {} — создан", path.display());
    true
}

fn init(config: &Path, force: bool) {
    let cfg = load(config);
    println!("NEXUS: первичная настройка по {}", config.display());

    // Порты: свободны ли (TeamSpeak и другие службы не должны пострадать).
    println!("Проверка портов:");
    let tcp = std::net::TcpListener::bind(cfg.network.signaling_listen);
    let udp = std::net::UdpSocket::bind(cfg.network.media_listen);
    let tcp_media = std::net::TcpListener::bind(cfg.network.media_listen);
    for (name, ok, addr) in [
        ("signaling TCP", tcp.is_ok(), cfg.network.signaling_listen),
        ("медиа UDP", udp.is_ok(), cfg.network.media_listen),
        (
            "медиа TCP (ICE-TCP)",
            tcp_media.is_ok(),
            cfg.network.media_listen,
        ),
    ] {
        println!(
            "  {name} {addr}: {}",
            if ok {
                "свободен"
            } else {
                "ЗАНЯТ — укажите другой порт в конфиге"
            }
        );
    }
    drop((tcp, udp, tcp_media));

    println!("Ключи и секреты:");
    let created = if !cfg.tls.cert.exists() || force {
        let g = nexus_server::tls::generate_self_signed().unwrap_or_else(|e| die(&e.to_string()));
        write_secret(&cfg.tls.key, g.key_pem.as_bytes(), 0o640, true);
        write_secret(&cfg.tls.cert, g.cert_pem.as_bytes(), 0o644, true);
        true
    } else {
        println!(
            "  {} — уже есть, оставлен без изменений",
            cfg.tls.cert.display()
        );
        false
    };
    let mut pepper = [0u8; 32];
    rand::fill(&mut pepper);
    write_secret(&cfg.auth.pepper_file, &pepper, 0o640, force);
    if !cfg.telegram.token_file.exists() {
        println!(
            "  {} — НЕТ. Создайте бота в @BotFather и запишите токен в этот файл (права 0640, владелец root:nexus). Без него регистрация отключена.",
            cfg.telegram.token_file.display()
        );
    }
    let pem = std::fs::read(&cfg.tls.cert).unwrap_or_else(|e| die(&e.to_string()));
    println!();
    println!(
        "Отпечаток ключа сервера для сборки клиента: sha256:{}",
        pin_from_pem(&pem)
    );
    if created {
        println!("Сохраните его: клиент подключается только к серверу с этим ключом.");
    }
    println!("Владелец файлов секретов должен быть root:nexus (chown root:nexus <файл>).");
    println!(
        "Если у провайдера VPS есть внешний firewall — откройте в его панели {}/tcp и {}/udp+tcp.",
        cfg.network.signaling_listen.port(),
        cfg.network.media_listen.port()
    );
}
