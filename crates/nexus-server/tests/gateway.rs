//! Интеграционные тесты шлюза: настоящий TLS 1.3 + WebSocket + protobuf между клиентом
//! (nexus-client-core) и сервером на случайном порту.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use nexus_client_core::net::{NetError, ServerPin, connect};
use nexus_proto::{
    Device, Empty, Hello, Login, PROTOCOL_VERSION, Prove, RegisterComplete, RegisterStart,
    RegisterVerifyCode, Resume, client_msg::Body as C, server_msg::Body as S,
};
use nexus_server::auth::{AUTH_CONTEXT, AuthService, BotReply, Notifier, SystemClock};
use nexus_server::config::Config;
use nexus_server::db::Db;
use nexus_server::gateway::{Gateway, GatewayLimits};
use rand::RngCore;
use tokio::net::TcpListener;

struct NoNotify;
impl Notifier for NoNotify {
    fn telegram(&self, _: i64, _: String) {}
}

struct Server {
    pin: ServerPin,
    auth: Arc<AuthService>,
    _dir: tempfile::TempDir,
}

async fn start(limits: GatewayLimits) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg: Config =
        toml::from_str(include_str!("../../../deploy/config/server.example.toml")).unwrap();
    cfg.auth.argon2_m_kib = 15_360;
    cfg.auth.argon2_t = 1;
    let db = Db::open(&dir.path().join("n.db"), 2).unwrap();
    let clock = Arc::new(SystemClock);
    let auth = Arc::new(AuthService::new(
        db,
        cfg,
        clock.clone(),
        Arc::new(NoNotify),
        b"pepper".to_vec(),
    ));
    let g = nexus_server::tls::generate_self_signed().unwrap();
    let (acceptor, pin) =
        nexus_server::tls::acceptor_from_pem(g.cert_pem.as_bytes(), g.key_pem.as_bytes()).unwrap();
    assert_eq!(pin, g.spki_sha256);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let gw = Gateway::new(auth.clone(), clock, limits);
    tokio::spawn(gw.serve(listener, acceptor));
    Server {
        pin: ServerPin {
            addr,
            pins: vec![pin],
        },
        auth,
        _dir: dir,
    }
}

fn key() -> SigningKey {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    SigningKey::from_bytes(&b)
}

fn dev(k: &SigningKey, hw: &[u8]) -> Device {
    Device {
        key: k.verifying_key().to_bytes().to_vec(),
        alg: "ed25519".into(),
        hw_fingerprint: hw.to_vec(),
        name: "Тестовый ПК".into(),
    }
}

fn hello() -> C {
    C::Hello(Hello {
        protocol_version: PROTOCOL_VERSION,
        client_version: "test".into(),
    })
}

fn err_code(b: &S) -> &str {
    match b {
        S::Error(e) => &e.code,
        _ => "",
    }
}

/// Регистрация целиком по сети; бот имитируется прямым вызовом сервиса.
async fn register(s: &Server, user: &str, tg: i64, dk: &SigningKey) -> String {
    let mut c = connect(&s.pin).await.unwrap();
    assert_eq!(
        c.key_exchange_group().as_deref(),
        Some("X25519MLKEM768"),
        "post-quantum hybrid key exchange expected"
    );
    assert!(matches!(c.request(hello()).await.unwrap(), S::HelloOk(_)));
    let S::RegisterStarted(d) = c
        .request(C::RegisterStart(RegisterStart {
            username: user.into(),
            password: "correct horse battery".into(),
        }))
        .await
        .unwrap()
    else {
        panic!("register start failed")
    };
    assert!(d.deep_link.contains(&d.start_token));
    let BotReply::Code(code) = s.auth.telegram_start(&d.start_token, tg).await.unwrap() else {
        panic!()
    };
    let r = c
        .request(C::RegisterVerifyCode(RegisterVerifyCode {
            draft_id: d.draft_id,
            start_token: d.start_token.clone(),
            code,
        }))
        .await
        .unwrap();
    assert!(matches!(r, S::Ok(_)), "{r:?}");
    let (ak, rk) = (key(), key());
    let r = c
        .request(C::RegisterComplete(RegisterComplete {
            draft_id: d.draft_id,
            start_token: d.start_token,
            account_key: ak.verifying_key().to_bytes().to_vec(),
            recovery_key: rk.verifying_key().to_bytes().to_vec(),
            device: Some(dev(dk, format!("hw-{user}").as_bytes())),
        }))
        .await
        .unwrap();
    let S::Session(sess) = r else { panic!("{r:?}") };
    assert!(sess.new_device);
    sess.token
}

async fn resume(
    s: &Server,
    token: &str,
    signer: &SigningKey,
) -> (nexus_client_core::net::Connection, S) {
    let mut c = connect(&s.pin).await.unwrap();
    c.request(hello()).await.unwrap();
    let S::Challenge(ch) = c
        .request(C::Resume(Resume {
            token: token.into(),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(ch.nonce.len(), 32);
    let mut msg = AUTH_CONTEXT.to_vec();
    msg.extend_from_slice(&ch.nonce);
    let r = c
        .request(C::Prove(Prove {
            signature: signer.sign(&msg).to_bytes().to_vec(),
        }))
        .await
        .unwrap();
    (c, r)
}

#[tokio::test]
async fn full_flow_over_tls() {
    let s = start(GatewayLimits::default()).await;
    let dk = key();
    let token = register(&s, "alice", 1, &dk).await;

    let (mut c, r) = resume(&s, &token, &dk).await;
    assert!(matches!(r, S::Authenticated(_)), "{r:?}");
    assert!(matches!(
        c.request(C::Ping(Empty {})).await.unwrap(),
        S::Pong(_)
    ));
    // Вход паролем с того же устройства — та же учётка, не новое устройство.
    let mut c2 = connect(&s.pin).await.unwrap();
    c2.request(hello()).await.unwrap();
    let S::Session(s2) = c2
        .request(C::Login(Login {
            username: "alice".into(),
            password: "correct horse battery".into(),
            device: Some(dev(&dk, b"hw-alice")),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert!(!s2.new_device);
    // «Завершить все сессии» — после этого ни один токен не работает.
    assert!(matches!(
        c.request(C::RevokeAllSessions(Empty {})).await.unwrap(),
        S::Ok(_)
    ));
    let (_, r) = resume(&s, &token, &dk).await;
    assert_eq!(err_code(&r), "session_invalid");
    let (_, r) = resume(&s, &s2.token, &dk).await;
    assert_eq!(err_code(&r), "session_invalid");
}

#[tokio::test]
async fn wrong_server_key_is_rejected() {
    let s = start(GatewayLimits::default()).await;
    let fake = ServerPin {
        addr: s.pin.addr,
        pins: vec![[7u8; 32]],
    };
    assert!(matches!(connect(&fake).await, Err(NetError::Tls(_))));
}

#[tokio::test]
async fn stolen_token_without_device_key_is_useless() {
    let s = start(GatewayLimits::default()).await;
    let dk = key();
    let token = register(&s, "bob", 2, &dk).await;
    let (_, r) = resume(&s, &token, &key()).await;
    assert_eq!(err_code(&r), "bad_signature");
    // Prove без Resume.
    let mut c = connect(&s.pin).await.unwrap();
    c.request(hello()).await.unwrap();
    assert_eq!(
        err_code(
            &c.request(C::Prove(Prove {
                signature: vec![0; 64]
            }))
            .await
            .unwrap()
        ),
        "session_invalid"
    );
    // Защищённые операции без входа.
    assert_eq!(
        err_code(&c.request(C::RevokeAllSessions(Empty {})).await.unwrap()),
        "unauthenticated"
    );
}

#[tokio::test]
async fn hello_and_version_are_enforced() {
    let s = start(GatewayLimits::default()).await;
    let mut c = connect(&s.pin).await.unwrap();
    let r = c.request(C::Ping(Empty {})).await.unwrap();
    assert_eq!(err_code(&r), "hello_required");
    assert!(
        c.recv().await.is_err(),
        "server must close after a protocol violation"
    );

    let mut c = connect(&s.pin).await.unwrap();
    let r = c
        .request(C::Hello(Hello {
            protocol_version: 999,
            client_version: "future".into(),
        }))
        .await
        .unwrap();
    assert_eq!(err_code(&r), "protocol_version");
    assert!(c.recv().await.is_err());
}

#[tokio::test]
async fn garbage_and_oversized_frames_close_the_connection() {
    let s = start(GatewayLimits::default()).await;
    let mut c = connect(&s.pin).await.unwrap();
    c.request(hello()).await.unwrap();
    c.send_raw(vec![0xFF, 0xFF, 0xFF, 0xFF]).await.unwrap();
    let r = c.recv().await.unwrap();
    assert_eq!(err_code(r.body.as_ref().unwrap()), "bad_request");
    assert!(c.recv().await.is_err());

    let mut c = connect(&s.pin).await.unwrap();
    c.request(hello()).await.unwrap();
    let _ = c.send_raw(vec![0u8; 100 * 1024]).await;
    assert!(
        c.recv().await.is_err(),
        "frame over 64 KiB must close the connection"
    );
}

#[tokio::test]
async fn per_ip_connection_limit() {
    let s = start(GatewayLimits {
        max_conns_per_ip: 3,
        ..Default::default()
    })
    .await;
    let mut keep = Vec::new();
    for _ in 0..3 {
        let mut c = connect(&s.pin).await.unwrap();
        c.request(hello()).await.unwrap();
        keep.push(c);
    }
    // Четвёртое соединение закрывается до TLS.
    assert!(connect(&s.pin).await.is_err());
    drop(keep);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut c = connect(&s.pin).await.unwrap();
    assert!(matches!(c.request(hello()).await.unwrap(), S::HelloOk(_)));
}

#[tokio::test]
async fn message_rate_limit() {
    let s = start(GatewayLimits {
        msgs_per_sec: 5.0,
        msgs_burst: 10.0,
        ..Default::default()
    })
    .await;
    let mut c = connect(&s.pin).await.unwrap();
    c.request(hello()).await.unwrap();
    let mut limited = 0;
    for _ in 0..15 {
        if err_code(&c.request(C::Ping(Empty {})).await.unwrap()) == "rate_limited" {
            limited += 1;
        }
    }
    assert!(limited >= 4, "limited = {limited}");
    // Злоупотребление (20 нарушений) — разрыв.
    let mut closed = false;
    for _ in 0..40 {
        if c.request(C::Ping(Empty {})).await.is_err() {
            closed = true;
            break;
        }
    }
    assert!(closed);
}
