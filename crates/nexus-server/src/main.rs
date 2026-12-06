//! Сервер NEXUS (этап 3b): шлюз signaling TLS 1.3 + WebSocket, аккаунты, сессии.
//! Telegram-бот, admin-сокет, SFU и systemd notify подключаются на этапе 3c и далее.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nexus_server::auth::{AuthService, Notifier, SystemClock};
use nexus_server::config::Config;
use nexus_server::db::Db;
use nexus_server::gateway::{Gateway, GatewayLimits};

/// До подключения бота (этап 3c) уведомления только пишутся в журнал.
struct LogNotifier;
impl Notifier for LogNotifier {
    fn telegram(&self, chat_id: i64, text: String) {
        tracing::info!(
            chat_id,
            "telegram notification (bot not connected yet): {text}"
        );
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_target(false)
        .init();
    let mut args = std::env::args().skip(1);
    let mut config = PathBuf::from("/etc/nexus/server.toml");
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" => config = args.next().map(PathBuf::from).unwrap_or(config),
            "--version" => {
                println!("nexus-server {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    let cfg = Config::load(&config).unwrap_or_else(|e| fatal(78, &format!("config: {e}")));
    // Один поток tokio: на 1 vCPU многопоточный планировщик не даёт выигрыша (00-architecture §3.1).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    rt.block_on(run(cfg));
}

fn fatal(code: i32, msg: &str) -> ! {
    tracing::error!("{msg}");
    eprintln!("nexus-server: {msg}");
    std::process::exit(code);
}

async fn run(cfg: Config) {
    let pepper = std::fs::read(&cfg.auth.pepper_file).unwrap_or_else(|e| {
        fatal(
            78,
            &format!("pepper {}: {e}", cfg.auth.pepper_file.display()),
        )
    });
    if pepper.len() < 32 {
        fatal(78, "pepper must be at least 32 bytes");
    }
    let (acceptor, pin) = nexus_server::tls::load_acceptor(&cfg.tls.cert, &cfg.tls.key)
        .unwrap_or_else(|e| fatal(78, &format!("tls: {e}")));
    let db =
        Db::open(&cfg.database.path, 2).unwrap_or_else(|e| fatal(1, &format!("database: {e}")));
    let listener = tokio::net::TcpListener::bind(cfg.network.signaling_listen)
        .await
        .unwrap_or_else(|e| {
            fatal(
                1,
                &format!(
                    "cannot listen on {} (port busy?): {e}",
                    cfg.network.signaling_listen
                ),
            )
        });
    let clock = Arc::new(SystemClock);
    let auth = Arc::new(AuthService::new(
        db,
        cfg.clone(),
        clock.clone(),
        Arc::new(LogNotifier),
        pepper,
    ));
    let gw = Gateway::new(auth.clone(), clock, GatewayLimits::default());
    tracing::info!(
        "listening on {} (TLS 1.3), server key pin sha256:{}",
        cfg.network.signaling_listen,
        hex::encode(pin)
    );

    let jobs = {
        let auth = auth.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(3600));
            loop {
                t.tick().await;
                if let Err(e) = auth.cleanup().await {
                    tracing::warn!("cleanup: {e}");
                }
            }
        })
    };
    let server = tokio::spawn(gw.serve(listener, acceptor));
    shutdown_signal().await;
    tracing::info!("shutting down");
    server.abort();
    jobs.abort();
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("sigterm");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
