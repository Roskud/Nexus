//! Сервер NEXUS (этап 3c): шлюз signaling TLS 1.3 + WebSocket, аккаунты, сессии, Telegram-бот,
//! admin-сокет для `nexus-admin`, метрики с предупреждениями, systemd notify/watchdog.
//! SFU, комнаты и сообщения подключаются на этапах 5–7.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_server::admin::AdminCtx;
use nexus_server::auth::{AuthService, DeferredNotifier, SystemClock};
use nexus_server::config::Config;
use nexus_server::db::Db;
use nexus_server::gateway::{Gateway, GatewayLimits};
use nexus_server::metrics::Metrics;
use nexus_server::systemd;

/// glibc malloc для маленького VPS: Argon2id выделяет 19 МиБ на хеш в потоках пула tokio; без этого
/// glibc поднимает порог mmap и оставляет эту память в аренах потоков (замер: RSS 8 → 128 МБ после
/// 32 входов подряд). Фиксированный порог mmap возвращает крупные блоки ОС сразу, 2 арены
/// ограничивают фрагментацию.
fn tune_malloc() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: mallopt вызывается до создания потоков и не трогает существующие блоки.
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 1024 * 1024);
        libc::mallopt(libc::M_ARENA_MAX, 2);
    }
}

fn main() {
    tune_malloc();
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
    let notifier = Arc::new(DeferredNotifier::default());
    let auth = Arc::new(AuthService::new(
        db,
        cfg.clone(),
        clock.clone(),
        notifier.clone(),
        pepper,
    ));
    let clock_for_chat: Arc<dyn nexus_server::auth::Clock> = clock.clone();
    let gw = Gateway::with_defaults(auth.clone(), clock, GatewayLimits::from_config(&cfg.limits));
    let rooms = gw.rooms().clone();
    let ephemeral = Db::open_with(
        &cfg.database.ephemeral_path,
        1,
        nexus_server::db::EPHEMERAL_MIGRATIONS,
    )
    .unwrap_or_else(|e| fatal(1, &format!("room chat database: {e}")));
    let chat = Arc::new(nexus_server::chat::RoomChat::new(
        ephemeral,
        clock_for_chat.clone(),
    ));
    gw.attach_chat(chat.clone());
    let dm = Arc::new(nexus_server::dm::Dm::new(
        auth.db().clone(),
        clock_for_chat.clone(),
        cfg.storage.user_quota_mb as i64 * 1024 * 1024,
    ));
    gw.attach_dm(dm.clone());
    let blobs = Arc::new(
        nexus_server::blobs::Blobs::new(
            auth.db().clone(),
            &cfg.storage.blobs_dir,
            clock_for_chat.clone(),
            nexus_server::blobs::BlobLimits::from_config(&cfg.storage),
        )
        .unwrap_or_else(|e| {
            fatal(
                1,
                &format!("blobs dir {}: {e}", cfg.storage.blobs_dir.display()),
            )
        }),
    );
    gw.attach_blobs(blobs.clone());
    // SFU: отдельный поток медиа на UDP-порту (00-architecture §3.1).
    let (sfu_tx, sfu_rx) = tokio::sync::mpsc::channel(4096);
    let media_public =
        std::net::SocketAddr::new(cfg.network.public_ip, cfg.network.media_listen.port());
    let (sfu, _sfu_thread) = nexus_sfu::SfuHandle::start(
        nexus_sfu::SfuConfig {
            bind: cfg.network.media_listen,
            public: media_public,
            voice_top_n: cfg.media.voice_top_n as usize,
        },
        sfu_tx,
    )
    .unwrap_or_else(|e| {
        fatal(
            1,
            &format!(
                "cannot listen on UDP {} (port busy?): {e}",
                cfg.network.media_listen
            ),
        )
    });
    let sfu_events = gw.attach_sfu(sfu.clone(), sfu_rx);
    tracing::info!(
        "media (UDP) on {}, ICE candidate {media_public}",
        cfg.network.media_listen
    );
    tracing::info!(
        "listening on {} (TLS 1.3), server key pin sha256:{}",
        cfg.network.signaling_listen,
        hex::encode(pin)
    );

    // Telegram-бот: без токена сервер работает, но регистрация невозможна (громкое предупреждение).
    match std::fs::read_to_string(&cfg.telegram.token_file) {
        Ok(token) if !token.trim().is_empty() => {
            let api = Arc::new(nexus_server::telegram::HttpTelegram::new(
                &cfg.telegram.api_base,
                &token,
            ));
            notifier.set(nexus_server::telegram::spawn(
                api,
                auth.clone(),
                tokio::runtime::Handle::current(),
            ));
            tracing::info!("telegram bot @{} started", cfg.telegram.bot_username);
        }
        _ => tracing::warn!(
            "telegram bot token {} not found: REGISTRATION IS DISABLED until the token is configured",
            cfg.telegram.token_file.display()
        ),
    }

    let data_dir = cfg
        .database
        .path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| ".".into());
    let metrics = Arc::new(Metrics::new(&data_dir, cfg.admin.clone()));
    let ctx = Arc::new(AdminCtx {
        auth: auth.clone(),
        gateway: gw.clone(),
        metrics: metrics.clone(),
    });
    #[cfg(unix)]
    let admin = {
        let path = cfg.admin.socket.clone();
        tokio::spawn(async move {
            if let Err(e) = nexus_server::admin::serve(&path, ctx).await {
                tracing::error!("admin socket {}: {e}", path.display());
            }
        })
    };
    #[cfg(not(unix))]
    drop(ctx);

    let jobs = {
        let auth = auth.clone();
        let rooms = rooms.clone();
        let chat = chat.clone();
        let dm = dm.clone();
        let blobs = blobs.clone();
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(3600));
            loop {
                t.tick().await;
                if let Err(e) = auth.cleanup().await {
                    tracing::warn!("cleanup: {e}");
                }
                match rooms.cleanup().await {
                    Ok(n) if n > 0 => tracing::info!("removed {n} inactive temporary rooms"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!("room cleanup: {e}"),
                }
                match blobs.cleanup().await {
                    Ok(n) if n > 0 => {
                        tracing::info!("removed {n} abandoned or orphaned attachment files")
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!("blob cleanup: {e}"),
                }
                match dm.cleanup().await {
                    Ok(n) if n > 0 => {
                        tracing::info!("dropped {n} direct-message deliveries older than 30 days")
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!("dm cleanup: {e}"),
                }
                match chat.cleanup().await {
                    Ok(n) if n > 0 => {
                        tracing::info!("removed {n} room chat messages older than 24 h")
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!("chat cleanup: {e}"),
                }
            }
        })
    };

    // Метрики раз в минуту: предупреждения в журнал (одно и то же — не чаще раза в 10 минут) и STATUS для systemd.
    let monitor = {
        let (gw, metrics) = (gw.clone(), metrics.clone());
        tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(60));
            let mut last_warn: HashMap<String, Instant> = HashMap::new();
            loop {
                t.tick().await;
                let s = metrics.sample(gw.active_connections());
                for w in &s.warnings {
                    let key: String = w.chars().take(24).collect();
                    if last_warn
                        .get(&key)
                        .is_none_or(|t| t.elapsed() > Duration::from_secs(600))
                    {
                        tracing::warn!("resource warning: {w}");
                        last_warn.insert(key, Instant::now());
                    }
                }
                let status = format!(
                    "{} connections, RSS {:.0} MB, CPU {:.1} %",
                    s.connections, s.rss_mb, s.cpu_pct
                );
                systemd::status(&status);
            }
        })
    };

    let server = tokio::spawn(gw.serve(listener, acceptor));

    // systemd: готовность и сторожевой таймер (Type=notify, WatchdogSec в unit-файле).
    systemd::ready();
    let watchdog = systemd::watchdog_period().map(|period| {
        tokio::spawn(async move {
            let mut t = tokio::time::interval(period / 2);
            loop {
                t.tick().await;
                systemd::watchdog_ping();
            }
        })
    });

    shutdown_signal().await;
    systemd::stopping();
    tracing::info!("shutting down");
    server.abort();
    sfu.stop();
    sfu_events.abort();
    jobs.abort();
    monitor.abort();
    #[cfg(unix)]
    {
        admin.abort();
        let _ = std::fs::remove_file(&cfg.admin.socket);
    }
    if let Some(w) = watchdog {
        w.abort();
    }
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
