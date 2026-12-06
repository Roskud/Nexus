//! Telegram-бот (на поддельном Bot API) и admin-сокет.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::SigningKey;
#[cfg(unix)]
use nexus_server::admin::{AdminCtx, Request};
use nexus_server::auth::{AuthService, DeferredNotifier, DeviceInfo, KeyAlg, SystemClock};
use nexus_server::config::Config;
use nexus_server::db::Db;
#[cfg(unix)]
use nexus_server::gateway::{Gateway, GatewayLimits};
#[cfg(unix)]
use nexus_server::metrics::Metrics;
use nexus_server::telegram::{Chat, TelegramApi, TgMessage, Update, User, handle_update};
use rand::RngCore;

fn cfg() -> Config {
    let mut c: Config =
        toml::from_str(include_str!("../../../deploy/config/server.example.toml")).unwrap();
    c.auth.argon2_m_kib = 15_360;
    c.auth.argon2_t = 1;
    c
}

fn svc(dir: &tempfile::TempDir, notifier: Arc<DeferredNotifier>) -> Arc<AuthService> {
    let db = Db::open(&dir.path().join("n.db"), 2).unwrap();
    Arc::new(AuthService::new(
        db,
        cfg(),
        Arc::new(SystemClock),
        notifier,
        b"pepper".to_vec(),
    ))
}

fn msg(id: i64, from: i64, chat_kind: &str, text: &str) -> Update {
    Update {
        update_id: id,
        message: Some(TgMessage {
            chat: Chat {
                id: from,
                kind: chat_kind.into(),
            },
            from: Some(User {
                id: from,
                is_bot: false,
            }),
            text: Some(text.into()),
        }),
    }
}

fn ip() -> IpAddr {
    "203.0.113.9".parse().unwrap()
}

fn key() -> SigningKey {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    SigningKey::from_bytes(&b)
}

#[tokio::test]
async fn bot_start_command_issues_code() {
    let dir = tempfile::tempdir().unwrap();
    let auth = svc(&dir, Arc::new(DeferredNotifier::default()));
    let d = auth
        .start_registration("petr", "correct horse battery", ip())
        .await
        .unwrap();

    // Без токена — справка.
    let (chat, text) = handle_update(&auth, &msg(1, 42, "private", "/start"))
        .await
        .unwrap();
    assert_eq!(chat, 42);
    assert!(text.contains("бот подтверждения"));
    // Групповые чаты игнорируются.
    assert!(
        handle_update(
            &auth,
            &msg(2, 42, "group", &format!("/start {}", d.start_token))
        )
        .await
        .is_none()
    );
    // Мусорный токен — справка, а не ошибка сервера.
    let (_, text) = handle_update(&auth, &msg(3, 42, "private", "/start ../../etc/passwd"))
        .await
        .unwrap();
    assert!(text.contains("бот подтверждения"));
    // Настоящий токен — код из 6 цифр, который принимает сервис.
    let (_, text) = handle_update(
        &auth,
        &msg(4, 42, "private", &format!("/start {}", d.start_token)),
    )
    .await
    .unwrap();
    let code: String = text
        .chars()
        .filter(|c| c.is_ascii_digit())
        .take(6)
        .collect();
    assert_eq!(code.len(), 6, "{text}");
    auth.verify_code(d.draft_id, &d.start_token, &code)
        .await
        .unwrap();
    // Повтор раньше минуты — понятный отказ.
    let (_, text) = handle_update(
        &auth,
        &msg(5, 42, "private", &format!("/start {}", d.start_token)),
    )
    .await
    .unwrap();
    assert!(text.starts_with("Не получилось"), "{text}");
}

/// Поддельный Bot API: выдаёт заданные обновления один раз, записывает отправленное.
struct FakeApi {
    updates: Mutex<VecDeque<Update>>,
    sent: Mutex<Vec<(i64, String)>>,
}

impl TelegramApi for FakeApi {
    fn get_updates(&self, offset: i64, _timeout: u64) -> Result<Vec<Update>, String> {
        let mut q = self.updates.lock().unwrap();
        let out: Vec<Update> = q.drain(..).filter(|u| u.update_id >= offset).collect();
        drop(q);
        if out.is_empty() {
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(out)
    }
    fn send_message(&self, chat_id: i64, text: &str) -> Result<(), String> {
        self.sent.lock().unwrap().push((chat_id, text.to_string()));
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_threads_reply_and_deliver_new_device_notice() {
    let dir = tempfile::tempdir().unwrap();
    let notifier = Arc::new(DeferredNotifier::default());
    let auth = svc(&dir, notifier.clone());
    let d = auth
        .start_registration("vera", "correct horse battery", ip())
        .await
        .unwrap();
    let api = Arc::new(FakeApi {
        updates: Mutex::new(VecDeque::from([msg(
            10,
            77,
            "private",
            &format!("/start {}", d.start_token),
        )])),
        sent: Mutex::new(vec![]),
    });
    notifier.set(nexus_server::telegram::spawn(
        api.clone(),
        auth.clone(),
        tokio::runtime::Handle::current(),
    ));

    // Бот ответил кодом.
    let mut code = String::new();
    for _ in 0..200 {
        if let Some((chat, t)) = api.sent.lock().unwrap().first().cloned() {
            assert_eq!(chat, 77);
            code = t.chars().filter(|c| c.is_ascii_digit()).take(6).collect();
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(code.len(), 6);
    auth.verify_code(d.draft_id, &d.start_token, &code)
        .await
        .unwrap();
    let (dk, k) = (key(), key());
    let pk = k.verifying_key().to_bytes();
    let dev = |s: &SigningKey| DeviceInfo {
        key: s.verifying_key().to_bytes().to_vec(),
        alg: KeyAlg::Ed25519,
        hw_fingerprint: Some(b"hw".to_vec()),
        name: "Ноутбук".into(),
    };
    auth.complete_registration(d.draft_id, &d.start_token, &pk, &pk, dev(&dk), ip())
        .await
        .unwrap();
    // Вход с нового устройства → уведомление в тот же Telegram.
    auth.login("vera", "correct horse battery", dev(&key()), ip())
        .await
        .unwrap();
    for _ in 0..200 {
        if api.sent.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let sent = api.sent.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].0, 77);
    assert!(
        sent[1].1.contains("Ноутбук") && sent[1].1.contains("203.0.113.9"),
        "{}",
        sent[1].1
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_socket_commands() {
    let dir = tempfile::tempdir().unwrap();
    let auth = svc(&dir, Arc::new(DeferredNotifier::default()));
    let gw = Gateway::with_defaults(
        auth.clone(),
        Arc::new(SystemClock),
        GatewayLimits::default(),
    );
    let metrics = Arc::new(Metrics::new(dir.path(), cfg().admin));
    let sock = dir.path().join("admin.sock");
    let ctx = Arc::new(AdminCtx {
        auth: auth.clone(),
        gateway: gw,
        metrics,
    });
    let path = sock.clone();
    tokio::spawn(async move { nexus_server::admin::serve(&path, ctx).await });
    for _ in 0..100 {
        if sock.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Права на сокет — только владелец и группа.
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
        0o660
    );

    let call = |req: Request| {
        let s = sock.clone();
        async move {
            tokio::task::spawn_blocking(move || nexus_server::admin::request(&s, &req).unwrap())
                .await
                .unwrap()
        }
    };
    let r = call(Request::Status).await;
    assert!(r.ok, "{}", r.error);
    assert_eq!(r.data["db"]["accounts"], 0);
    assert!(r.data["metrics"]["rss_mb"].as_f64().unwrap() > 0.0);

    let r = call(Request::UserDelete {
        username: "ghost".into(),
    })
    .await;
    assert!(r.ok);
    assert_eq!(r.data["deleted"], false);
    let r = call(Request::AuditTail { limit: 10 }).await;
    assert!(r.ok && r.data.as_array().unwrap().is_empty());
    let r = call(Request::LoginLog {
        username: None,
        limit: 10,
    })
    .await;
    assert!(r.ok);
}
