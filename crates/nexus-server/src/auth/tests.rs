use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use ed25519_dalek::{Signer, SigningKey};

use super::*;

struct ManualClock(AtomicI64);
impl Clock for ManualClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
struct Recorder(Mutex<Vec<(i64, String)>>);
impl Notifier for Recorder {
    fn telegram(&self, chat_id: i64, text: String) {
        self.0.lock().unwrap().push((chat_id, text));
    }
}

struct Env {
    svc: AuthService,
    clock: Arc<ManualClock>,
    notes: Arc<Recorder>,
    _dir: tempfile::TempDir,
}

fn config() -> Config {
    let mut c: Config = toml::from_str(include_str!(
        "../../../../deploy/config/server.example.toml"
    ))
    .unwrap();
    // Быстрый Argon2id в тестах (минимум, разрешённый проверкой конфига).
    c.auth.argon2_m_kib = 15_360;
    c.auth.argon2_t = 1;
    c
}

fn env_with(cfg: Config) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(&dir.path().join("n.db"), 2).unwrap();
    let clock = Arc::new(ManualClock(AtomicI64::new(1_800_000_000)));
    let notes = Arc::new(Recorder::default());
    let svc = AuthService::new(
        db,
        cfg,
        clock.clone(),
        notes.clone(),
        b"test-pepper".to_vec(),
    );
    Env {
        svc,
        clock,
        notes,
        _dir: dir,
    }
}

fn env() -> Env {
    env_with(config())
}

fn key() -> SigningKey {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    SigningKey::from_bytes(&b)
}

fn device(k: &SigningKey, hw: &[u8]) -> DeviceInfo {
    DeviceInfo {
        key: k.verifying_key().to_bytes().to_vec(),
        alg: KeyAlg::Ed25519,
        hw_fingerprint: Some(hw.to_vec()),
        name: "PC".into(),
    }
}

const IP: &str = "203.0.113.5";

fn ip() -> IpAddr {
    IP.parse().unwrap()
}

/// Полная регистрация; возвращает (ключ устройства, ключ восстановления, сессия).
async fn register(
    e: &Env,
    user: &str,
    tg: i64,
    hw: &[u8],
) -> AuthResult<(SigningKey, SigningKey, NewSession)> {
    let d = e
        .svc
        .start_registration(user, "correct horse battery", ip())
        .await?;
    assert!(d.deep_link.starts_with("https://t.me/NexusBot?start="));
    let BotReply::Code(code) = e.svc.telegram_start(&d.start_token, tg).await? else {
        return Err(AuthError::TelegramAlreadyUsed);
    };
    e.svc.verify_code(d.draft_id, &d.start_token, &code).await?;
    let (dk, ak, rk) = (key(), key(), key());
    let s = e
        .svc
        .complete_registration(
            d.draft_id,
            &d.start_token,
            &ak.verifying_key().to_bytes(),
            &rk.verifying_key().to_bytes(),
            device(&dk, hw),
            ip(),
        )
        .await?;
    Ok((dk, rk, s))
}

fn sign_auth(k: &SigningKey, nonce: &[u8; 32]) -> Vec<u8> {
    let mut m = AUTH_CONTEXT.to_vec();
    m.extend_from_slice(nonce);
    k.sign(&m).to_bytes().to_vec()
}

#[tokio::test]
async fn full_registration_and_device_bound_session() {
    let e = env();
    let (dk, _rk, s) = register(&e, "alice", 111, b"hw-a").await.unwrap();
    let nonce = AuthService::challenge();
    let a = e
        .svc
        .authenticate(&s.token, &nonce, &sign_auth(&dk, &nonce))
        .await
        .unwrap();
    assert_eq!(a.account_id, s.account_id);
    // Украденный токен без ключа устройства бесполезен.
    let thief = key();
    assert!(matches!(
        e.svc
            .authenticate(&s.token, &nonce, &sign_auth(&thief, &nonce))
            .await,
        Err(AuthError::BadSignature)
    ));
    // Подпись другого nonce не подходит.
    let other = AuthService::challenge();
    assert!(
        e.svc
            .authenticate(&s.token, &other, &sign_auth(&dk, &nonce))
            .await
            .is_err()
    );
    e.svc.logout(&s.token).await.unwrap();
    assert!(matches!(
        e.svc
            .authenticate(&s.token, &nonce, &sign_auth(&dk, &nonce))
            .await,
        Err(AuthError::SessionInvalid)
    ));
}

#[tokio::test]
async fn username_rules_and_conflicts() {
    let e = env();
    assert!(matches!(
        e.svc.start_registration("ab", "correct horse", ip()).await,
        Err(AuthError::InvalidUsername)
    ));
    assert!(matches!(
        e.svc.start_registration("имя", "correct horse", ip()).await,
        Err(AuthError::InvalidUsername)
    ));
    assert!(matches!(
        e.svc.start_registration("bob", "12345678", ip()).await,
        Err(AuthError::Password(_))
    ));
    e.svc
        .start_registration("bob", "correct horse", ip())
        .await
        .unwrap();
    // Имя забронировано черновиком (регистр не важен).
    assert!(matches!(
        e.svc.start_registration("BOB", "correct horse", ip()).await,
        Err(AuthError::UsernameTaken)
    ));
    // После истечения черновика имя освобождается.
    e.clock.0.fetch_add(16 * 60, Ordering::Relaxed);
    e.svc
        .start_registration("bob", "correct horse", ip())
        .await
        .unwrap();
}

#[tokio::test]
async fn telegram_code_rules() {
    let e = env();
    let d = e
        .svc
        .start_registration("carol", "correct horse", ip())
        .await
        .unwrap();
    assert!(matches!(
        e.svc
            .verify_code(d.draft_id, &d.start_token, "000000")
            .await,
        Err(AuthError::CodeNotSent)
    ));
    let BotReply::Code(code) = e.svc.telegram_start(&d.start_token, 222).await.unwrap() else {
        panic!()
    };
    assert_eq!(code.len(), 6);
    // Повторный запрос раньше минуты — отказ.
    assert!(matches!(
        e.svc.telegram_start(&d.start_token, 222).await.unwrap(),
        BotReply::Error(_)
    ));
    let wrong = if code == "123456" { "654321" } else { "123456" };
    assert!(matches!(
        e.svc.verify_code(d.draft_id, &d.start_token, wrong).await,
        Err(AuthError::CodeInvalid { left: 4 })
    ));
    // Чужой токен не подходит к черновику.
    assert!(matches!(
        e.svc.verify_code(d.draft_id, "deadbeef", &code).await,
        Err(AuthError::DraftNotFound)
    ));
    for left in (0..4).rev() {
        assert!(
            matches!(e.svc.verify_code(d.draft_id, &d.start_token, wrong).await, Err(AuthError::CodeInvalid { left: l }) if l == left)
        );
    }
    // Попытки исчерпаны: даже верный код не принимается до нового кода.
    assert!(matches!(
        e.svc.verify_code(d.draft_id, &d.start_token, &code).await,
        Err(AuthError::CodeInvalid { left: 0 })
    ));
    e.clock.0.fetch_add(61, Ordering::Relaxed);
    let BotReply::Code(code2) = e.svc.telegram_start(&d.start_token, 222).await.unwrap() else {
        panic!()
    };
    e.svc
        .verify_code(d.draft_id, &d.start_token, &code2)
        .await
        .unwrap();
    // Неподтверждённая регистрация не завершается.
    let d2 = e
        .svc
        .start_registration("dave", "correct horse", ip())
        .await
        .unwrap();
    let k = key();
    let pk = k.verifying_key().to_bytes();
    assert!(matches!(
        e.svc
            .complete_registration(
                d2.draft_id,
                &d2.start_token,
                &pk,
                &pk,
                device(&k, b"x"),
                ip()
            )
            .await,
        Err(AuthError::NotVerified)
    ));
}

#[tokio::test]
async fn code_expires() {
    let e = env();
    let d = e
        .svc
        .start_registration("erin", "correct horse", ip())
        .await
        .unwrap();
    let BotReply::Code(code) = e.svc.telegram_start(&d.start_token, 333).await.unwrap() else {
        panic!()
    };
    e.clock.0.fetch_add(11 * 60, Ordering::Relaxed);
    assert!(matches!(
        e.svc.verify_code(d.draft_id, &d.start_token, &code).await,
        Err(AuthError::CodeExpired)
    ));
}

#[tokio::test]
async fn one_account_per_telegram() {
    let e = env();
    register(&e, "frank", 444, b"hw-f").await.unwrap();
    let d = e
        .svc
        .start_registration("frank2", "correct horse", ip())
        .await
        .unwrap();
    assert!(
        matches!(e.svc.telegram_start(&d.start_token, 444).await.unwrap(), BotReply::Error(m) if m.contains("Telegram"))
    );
}

#[tokio::test]
async fn device_lock() {
    let e = env();
    let (dk, _, _) = register(&e, "gina", 501, b"hw-1").await.unwrap();
    // Тот же ключ устройства для другого аккаунта — отказ.
    let d = e
        .svc
        .start_registration("gina2", "correct horse", ip())
        .await
        .unwrap();
    let BotReply::Code(c) = e.svc.telegram_start(&d.start_token, 502).await.unwrap() else {
        panic!()
    };
    e.svc
        .verify_code(d.draft_id, &d.start_token, &c)
        .await
        .unwrap();
    let pk = key().verifying_key().to_bytes();
    let r = e
        .svc
        .complete_registration(
            d.draft_id,
            &d.start_token,
            &pk,
            &pk,
            device(&dk, b"hw-2"),
            ip(),
        )
        .await;
    assert!(matches!(r, Err(AuthError::DeviceBoundToOtherAccount)));
    // Новый ключ, но то же оборудование (переустановка Windows) для другого аккаунта — отказ.
    let r = e
        .svc
        .complete_registration(
            d.draft_id,
            &d.start_token,
            &pk,
            &pk,
            device(&key(), b"hw-1"),
            ip(),
        )
        .await;
    assert!(matches!(r, Err(AuthError::HardwareBoundToOtherAccount)));
    // Тот же аккаунт после переустановки (новый ключ, то же оборудование) — разрешено, новое устройство.
    let s = e
        .svc
        .login(
            "gina",
            "correct horse battery",
            device(&key(), b"hw-1"),
            ip(),
        )
        .await
        .unwrap();
    assert!(s.new_device);
    let notes = e.notes.0.lock().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].0, 501);
    assert!(notes[0].1.contains("нового устройства"));
}

#[tokio::test]
async fn same_ip_does_not_block_other_users() {
    let e = env();
    for (i, u) in ["hank", "ivy", "jack"].iter().enumerate() {
        register(&e, u, 600 + i as i64, format!("hw-{u}").as_bytes())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn login_bruteforce_lockout() {
    let e = env();
    let (dk, _, _) = register(&e, "kate", 701, b"hw-k").await.unwrap();
    for _ in 0..5 {
        assert!(matches!(
            e.svc
                .login("kate", "wrong password", device(&dk, b"hw-k"), ip())
                .await,
            Err(AuthError::InvalidCredentials)
        ));
    }
    assert!(matches!(
        e.svc
            .login("kate", "correct horse battery", device(&dk, b"hw-k"), ip())
            .await,
        Err(AuthError::AccountLocked { .. })
    ));
    // Несуществующий пользователь — та же ошибка, что и неверный пароль.
    assert!(matches!(
        e.svc
            .login("nobody", "whatever1", device(&dk, b"hw-k"), ip())
            .await,
        Err(AuthError::InvalidCredentials)
    ));
    e.clock.0.fetch_add(3601, Ordering::Relaxed);
    let s = e
        .svc
        .login("kate", "correct horse battery", device(&dk, b"hw-k"), ip())
        .await
        .unwrap();
    assert!(!s.new_device);
}

#[tokio::test]
async fn password_reset_with_recovery_key() {
    let e = env();
    let (dk, rk, s) = register(&e, "liam", 801, b"hw-l").await.unwrap();
    let ts = e.clock.now();
    let new_pw = "new long passphrase";
    let sig = rk.sign(&reset_message("liam", ts, new_pw)).to_bytes();
    // Подпись другим ключом не принимается.
    let bad = dk.sign(&reset_message("liam", ts, new_pw)).to_bytes();
    assert!(matches!(
        e.svc.reset_password("liam", new_pw, ts, &bad, ip()).await,
        Err(AuthError::BadSignature)
    ));
    e.svc
        .reset_password("liam", new_pw, ts, &sig, ip())
        .await
        .unwrap();
    // Старые сессии завершены, новый пароль работает.
    let n = AuthService::challenge();
    assert!(
        e.svc
            .authenticate(&s.token, &n, &sign_auth(&dk, &n))
            .await
            .is_err()
    );
    e.svc
        .login("liam", new_pw, device(&dk, b"hw-l"), ip())
        .await
        .unwrap();
    // Просроченная подпись.
    e.clock.0.fetch_add(301, Ordering::Relaxed);
    assert!(matches!(
        e.svc
            .reset_password("liam", "another passphrase", ts, &sig, ip())
            .await,
        Err(AuthError::Password(_)) | Err(AuthError::BadSignature)
    ));
}

#[tokio::test]
async fn admin_delete_frees_telegram_and_hardware() {
    let e = env();
    register(&e, "mia", 901, b"hw-m").await.unwrap();
    assert!(
        e.svc
            .admin_delete_account("mia", "admin-cli")
            .await
            .unwrap()
    );
    // Тот же Telegram и тот же компьютер — снова можно зарегистрироваться.
    register(&e, "mia_new", 901, b"hw-m").await.unwrap();
    let n: i64 = e
        .svc
        .db
        .read(|c| {
            Ok(c.query_row(
                "SELECT count(*) FROM audit_log WHERE action = 'account.delete'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn admin_approval_mode() {
    let mut c = config();
    c.auth.require_admin_approval = true;
    let e = env_with(c);
    let (dk, _, _) = register(&e, "noah", 1001, b"hw-n").await.unwrap();
    assert!(matches!(
        e.svc
            .login("noah", "correct horse battery", device(&dk, b"hw-n"), ip())
            .await,
        Err(AuthError::PendingApproval)
    ));
}

#[tokio::test]
async fn retention_cleanup() {
    let e = env();
    register(&e, "olga", 1101, b"hw-o").await.unwrap();
    e.clock.0.fetch_add(91 * 86400, Ordering::Relaxed);
    e.svc.cleanup().await.unwrap();
    let n: i64 = e
        .svc
        .db
        .read(|c| Ok(c.query_row("SELECT count(*) FROM login_log", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(n, 0, "IP log older than 90 days must be deleted");
}

#[tokio::test]
async fn registration_rate_limit_per_ip() {
    let e = env();
    for i in 0..10 {
        e.svc
            .start_registration(&format!("user{i}"), "correct horse", ip())
            .await
            .unwrap();
    }
    assert!(matches!(
        e.svc
            .start_registration("user99", "correct horse", ip())
            .await,
        Err(AuthError::RateLimited)
    ));
    // Другой IP той же подсети ещё может (лимит подсети выше — CGNAT).
    e.svc
        .start_registration("user100", "correct horse", "203.0.113.6".parse().unwrap())
        .await
        .unwrap();
}
