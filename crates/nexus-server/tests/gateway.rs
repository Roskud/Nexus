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
    gw: Arc<Gateway>,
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
    let gw = Gateway::with_defaults(auth.clone(), clock, limits);
    let (ev_tx, ev_rx) = tokio::sync::mpsc::channel(1024);
    let (sfu, _) = nexus_sfu::SfuHandle::start(
        nexus_sfu::SfuConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            public: "127.0.0.1:0".parse().unwrap(),
            voice_top_n: 6,
        },
        ev_tx,
    )
    .unwrap();
    gw.attach_sfu(sfu, ev_rx);
    let eph = Db::open_with(
        &dir.path().join("eph.db"),
        1,
        nexus_server::db::EPHEMERAL_MIGRATIONS,
    )
    .unwrap();
    gw.attach_chat(Arc::new(nexus_server::chat::RoomChat::new(
        eph,
        Arc::new(SystemClock),
    )));
    gw.attach_blobs(Arc::new(
        nexus_server::blobs::Blobs::new(
            auth.db().clone(),
            &dir.path().join("blobs"),
            Arc::new(SystemClock),
            nexus_server::blobs::BlobLimits {
                max_file: 1024 * 1024,
                user_quota: 3 * 1024 * 1024,
                total: 10 * 1024 * 1024,
            },
        )
        .unwrap(),
    ));
    gw.attach_dm(Arc::new(nexus_server::dm::Dm::new(
        auth.db().clone(),
        Arc::new(SystemClock),
        500 * 1024 * 1024,
    )));
    tokio::spawn(gw.clone().serve(listener, acceptor));
    Server {
        gw,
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
    let r = register_reply(s, user, tg, dk).await;
    let S::Session(sess) = r else { panic!("{r:?}") };
    assert!(sess.new_device);
    sess.token
}

/// То же, но возвращает ответ последнего шага (для проверки отказов).
async fn register_reply(s: &Server, user: &str, tg: i64, dk: &SigningKey) -> S {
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
    c.request(C::RegisterComplete(RegisterComplete {
        draft_id: d.draft_id,
        start_token: d.start_token,
        account_key: ak.verifying_key().to_bytes().to_vec(),
        recovery_key: rk.verifying_key().to_bytes().to_vec(),
        device: Some(dev(dk, format!("hw-{user}").as_bytes())),
    }))
    .await
    .unwrap()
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

/// Этап 4d по сети: регистрация с ключами из фразы → сертификат A → вход B паролем →
/// запрос подключения → A сверяет код и одобряет → B получает ключи аккаунта.
#[tokio::test]
async fn device_linking_over_network() {
    use nexus_crypto::device::DeviceCert;
    use nexus_crypto::identity::RecoveryPhrase;
    use nexus_crypto::link::{LinkApproval, LinkRequest, PendingDevice, approve};
    use nexus_proto::{AccountRef, ApproveLink, DeviceCertMsg, LinkRequestMsg};

    let s = start(GatewayLimits::default()).await;
    let keys = RecoveryPhrase::generate().derive();
    let dev_a = key();

    // Регистрация A с настоящими ключами аккаунта.
    let mut c = connect(&s.pin).await.unwrap();
    c.request(hello()).await.unwrap();
    let S::RegisterStarted(d) = c
        .request(C::RegisterStart(RegisterStart {
            username: "lena".into(),
            password: "correct horse battery".into(),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let BotReply::Code(code) = s.auth.telegram_start(&d.start_token, 77).await.unwrap() else {
        panic!()
    };
    c.request(C::RegisterVerifyCode(RegisterVerifyCode {
        draft_id: d.draft_id,
        start_token: d.start_token.clone(),
        code,
    }))
    .await
    .unwrap();
    let S::Session(sa) = c
        .request(C::RegisterComplete(RegisterComplete {
            draft_id: d.draft_id,
            start_token: d.start_token,
            account_key: keys.account_public().to_vec(),
            recovery_key: keys.recovery_public().to_vec(),
            device: Some(dev(&dev_a, b"hw-lena-a")),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let (mut a, r) = resume(&s, &sa.token, &dev_a).await;
    assert!(matches!(r, S::Authenticated(_)));
    let cert_a = DeviceCert::issue(
        &keys.account,
        dev_a.verifying_key().to_bytes(),
        vec![1; 32],
        "Тестовый ПК",
        1,
    );
    let r = a
        .request(C::PublishDeviceCert(DeviceCertMsg {
            cert: cert_a.to_bytes(),
        }))
        .await
        .unwrap();
    assert!(matches!(r, S::Ok(_)), "{r:?}");

    // B: вход паролем с другого ПК, запрос подключения.
    let dev_b = key();
    let mut cb = connect(&s.pin).await.unwrap();
    cb.request(hello()).await.unwrap();
    let S::Session(sb) = cb
        .request(C::Login(Login {
            username: "lena".into(),
            password: "correct horse battery".into(),
            device: Some(dev(&dev_b, b"hw-lena-b")),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let (mut b, r) = resume(&s, &sb.token, &dev_b).await;
    assert!(matches!(r, S::Authenticated(_)));
    let pending = PendingDevice::new(dev_b.clone(), vec![2; 32], "Ноутбук").unwrap();
    assert!(matches!(
        b.request(C::SubmitLinkRequest(LinkRequestMsg {
            request: pending.request().to_bytes()
        }))
        .await
        .unwrap(),
        S::Ok(_)
    ));
    // Неподтверждённое B не видит запросов.
    assert_eq!(
        err_code(&b.request(C::ListLinkRequests(Empty {})).await.unwrap()),
        "device_not_trusted"
    );

    // A: список, сверка кода, одобрение.
    let S::LinkRequests(list) = a.request(C::ListLinkRequests(Empty {})).await.unwrap() else {
        panic!()
    };
    assert_eq!(list.items.len(), 1);
    let req = LinkRequest::from_bytes(&list.items[0].request).unwrap();
    assert_eq!(
        req.code(),
        pending.code(),
        "codes on both screens must match"
    );
    let ap = approve(&keys.account, &keys.archive, &req, 2).unwrap();
    let r = a
        .request(C::ApproveLink(ApproveLink {
            device_id: list.items[0].device_id,
            cert: ap.cert.to_bytes(),
            approval: ap.to_bytes(),
        }))
        .await
        .unwrap();
    assert!(matches!(r, S::Ok(_)), "{r:?}");

    // B: забирает пакет и получает ключи аккаунта.
    let S::LinkApproval(m) = b.request(C::TakeLinkApproval(Empty {})).await.unwrap() else {
        panic!()
    };
    let linked = pending
        .accept(&LinkApproval::from_bytes(&m.approval).unwrap())
        .unwrap();
    assert_eq!(
        linked.account.verifying_key().to_bytes(),
        keys.account_public()
    );
    let S::LinkApproval(m) = b.request(C::TakeLinkApproval(Empty {})).await.unwrap() else {
        panic!()
    };
    assert!(m.approval.is_empty(), "approval is delivered only once");

    // Собеседник получает оба сертификата и проверяет их сам.
    let S::AccountCerts(certs) = a
        .request(C::GetAccountCerts(AccountRef {
            account_id: sa.account_id,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(certs.certs.len(), 2);
    for e in certs.certs {
        DeviceCert::from_bytes(&e.cert)
            .unwrap()
            .verify(&keys.account_public())
            .unwrap();
    }
}

/// Комнаты по сети: создание, вход/выход, события участникам, удаление.
#[tokio::test]
async fn rooms_and_events_over_network() {
    use nexus_proto::{CreateRoom, JoinRoom, RoomRef, event::Kind as Ev};
    let s = start(GatewayLimits::default()).await;
    let (ka, kb) = (key(), key());
    let ta = register(&s, "anna", 11, &ka).await;
    let tb = register(&s, "boris", 12, &kb).await;
    let (mut a, ra) = resume(&s, &ta, &ka).await;
    let (mut b, rb) = resume(&s, &tb, &kb).await;
    let (S::Authenticated(ida), S::Authenticated(idb)) = (ra, rb) else {
        panic!()
    };
    // События MLS здесь не проверяются (см. mls_room_through_delivery_service).
    let ev = async |c: &mut nexus_client_core::net::Connection| loop {
        let e = tokio::time::timeout(Duration::from_secs(5), c.next_event())
            .await
            .expect("event timeout")
            .unwrap();
        if !matches!(
            e,
            Ev::MlsCreate(_) | Ev::MlsJoin(_) | Ev::MlsRemove(_) | Ev::MlsCommitted(_)
        ) {
            break e;
        }
    };

    let S::RoomCreated(RoomRef { room_id }) = a
        .request(C::CreateRoom(CreateRoom {
            name: "🎮 Общение".into(),
            private: false,
            password: String::new(),
            persistent: false,
            max_members: 2,
            ..Default::default()
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    // Создание комнаты видят все в сети.
    assert!(matches!(ev(&mut b).await, Ev::RoomsChanged(_)));
    assert!(matches!(ev(&mut a).await, Ev::RoomsChanged(_)));
    // Обычный пользователь не может создать постоянную комнату.
    let r = b
        .request(C::CreateRoom(CreateRoom {
            name: "x".into(),
            private: false,
            password: String::new(),
            persistent: true,
            ..Default::default()
        }))
        .await
        .unwrap();
    assert_eq!(err_code(&r), "room_persistent_forbidden");

    let join = |id| {
        C::JoinRoom(JoinRoom {
            room_id: id,
            password: String::new(),
        })
    };
    assert!(matches!(a.request(join(room_id)).await.unwrap(), S::Ok(_)));
    assert!(matches!(b.request(join(room_id)).await.unwrap(), S::Ok(_)));
    let Ev::MemberJoined(m) = ev(&mut a).await else {
        panic!()
    };
    assert_eq!(
        (m.room_id, m.account_id, m.device_id),
        (room_id, idb.account_id, idb.device_id)
    );
    let S::Rooms(list) = b.request(C::ListRooms(Empty {})).await.unwrap() else {
        panic!()
    };
    assert_eq!(list.rooms.len(), 1);
    assert_eq!(list.rooms[0].members.len(), 2);
    assert_eq!(list.rooms[0].owner_id, ida.account_id);
    assert_eq!(
        (list.rooms[0].max_members, list.rooms[0].member_count),
        (2, 2)
    );
    // Счётчик «в сети / всего».
    assert_eq!((list.online, list.accounts), (2, 2));

    // Обрыв соединения = выход из комнаты.
    drop(b);
    let Ev::MemberLeft(m) = ev(&mut a).await else {
        panic!()
    };
    assert_eq!(m.account_id, idb.account_id);
    assert_eq!(
        err_code(&a.request(join(room_id + 100)).await.unwrap()),
        "room_not_found"
    );

    // Удаление: находящиеся в комнате получают RoomDeleted.
    assert!(matches!(
        a.request(C::DeleteRoom(RoomRef { room_id })).await.unwrap(),
        S::Ok(_)
    ));
    let mut deleted = false;
    for _ in 0..3 {
        if let Ev::RoomDeleted(r) = ev(&mut a).await {
            assert_eq!(r.room_id, room_id);
            deleted = true;
            break;
        }
    }
    assert!(deleted);
}

/// Клиент голосовой комнаты в тесте: соединение + участник MLS.
struct MlsClient {
    c: nexus_client_core::net::Connection,
    m: nexus_crypto::room::Member,
    /// Прочие события (чат, сигналы) — для проверок в тесте.
    other: Vec<nexus_proto::event::Kind>,
}

impl MlsClient {
    /// Обрабатывает события сервера, пока они идут (тишина 300 мс — конец).
    async fn pump(&mut self, now: u64) {
        use nexus_proto::{MlsCommit, MlsGroupCreated, event::Kind as Ev};
        loop {
            let ev =
                match tokio::time::timeout(Duration::from_millis(300), self.c.next_event()).await {
                    Err(_) => return,
                    Ok(e) => e.unwrap(),
                };
            match ev {
                Ev::MlsCreate(r) => {
                    let group_info = self.m.create_group(now).unwrap();
                    let rep = self
                        .c
                        .request(C::MlsGroupCreated(MlsGroupCreated {
                            room_id: r.room_id,
                            group_info,
                        }))
                        .await
                        .unwrap();
                    assert!(matches!(rep, S::Ok(_)), "{rep:?}");
                }
                Ev::MlsJoin(j) => {
                    let commit = self.m.join_external(&j.group_info, now).unwrap();
                    let group_info = self.m.group_info().unwrap();
                    let rep = self
                        .c
                        .request(C::MlsCommit(MlsCommit {
                            room_id: j.room_id,
                            epoch: j.epoch,
                            commit,
                            group_info,
                        }))
                        .await
                        .unwrap();
                    if !matches!(rep, S::Ok(_)) {
                        self.m.abort_join();
                    }
                }
                Ev::MlsRemove(rm) => {
                    let leaf = self.m.leaf_of_device(&rm.device_key).expect("leaf");
                    let (commit, group_info) = self.m.commit_remove(leaf).unwrap();
                    let rep = self
                        .c
                        .request(C::MlsCommit(MlsCommit {
                            room_id: rm.room_id,
                            epoch: rm.epoch,
                            commit,
                            group_info,
                        }))
                        .await
                        .unwrap();
                    if matches!(rep, S::Ok(_)) {
                        self.m.confirm_commit(now).unwrap();
                    } else {
                        self.m.reject_commit().unwrap();
                    }
                }
                Ev::MlsCommitted(c) => self.m.handle(&c.commit, now).unwrap(),
                e => self.other.push(e),
            }
        }
    }
}

/// E2EE комнаты через Delivery Service сервера: настоящие участники OpenMLS входят и выходят,
/// сервер упорядочивает Commit-ы и не участвует в группе.
#[tokio::test]
async fn mls_room_through_delivery_service() {
    use nexus_crypto::device::DeviceCert;
    use nexus_crypto::room::{KeyPolicy, Member, new_mls_signer};
    use nexus_proto::JoinRoom;
    let s = start(GatewayLimits::default()).await;
    let mut cl = Vec::new();
    for (i, name) in ["mila", "nik", "olga"].iter().enumerate() {
        let dk = key();
        let token = register(&s, name, 100 + i as i64, &dk).await;
        let (c, r) = resume(&s, &token, &dk).await;
        assert!(matches!(r, S::Authenticated(_)));
        let account = key();
        let signer = new_mls_signer();
        let cert = DeviceCert::issue(
            &account,
            dk.verifying_key().to_bytes(),
            signer.public().to_vec(),
            name,
            0,
        );
        let policy = KeyPolicy {
            switch_delay_ms: 0,
            ..KeyPolicy::default()
        };
        cl.push(MlsClient {
            c,
            m: Member::with_cert(signer, cert, policy).unwrap(),
            other: Vec::new(),
        });
    }
    let S::RoomCreated(nexus_proto::RoomRef { room_id }) = cl[0]
        .c
        .request(C::CreateRoom(nexus_proto::CreateRoom {
            name: "Голос".into(),
            ..Default::default()
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let join = C::JoinRoom(JoinRoom {
        room_id,
        password: String::new(),
    });
    let mut now = 1000;
    // Входят по одному; после каждого входа все обрабатывают события.
    for i in 0..3 {
        assert!(matches!(
            cl[i].c.request(join.clone()).await.unwrap(),
            S::Ok(_)
        ));
        for _ in 0..2 {
            for c in cl.iter_mut().take(i + 1) {
                now += 10;
                c.pump(now).await;
            }
        }
    }
    let epochs: Vec<_> = cl.iter().map(|c| c.m.epoch()).collect();
    assert_eq!(epochs, vec![Some(2); 3], "все в одной эпохе");
    assert!(cl.iter().all(|c| c.m.member_count() == 3));
    // Каждый слышит каждого.
    for i in 0..3 {
        let f = cl[i].m.encrypt(b"opus frame", now).unwrap();
        for j in (0..3).filter(|&j| j != i) {
            assert_eq!(cl[j].m.decrypt(&f, now).unwrap(), b"opus frame");
        }
    }
    // Второй отключается: назначенный участник (первый) удаляет его, третий применяет Commit.
    let gone = cl.remove(1);
    drop(gone.c);
    for _ in 0..2 {
        for c in cl.iter_mut() {
            now += 10;
            c.pump(now).await;
        }
    }
    assert_eq!(cl[0].m.epoch(), Some(3));
    assert_eq!(cl[1].m.epoch(), Some(3));
    assert!(cl.iter().all(|c| c.m.member_count() == 2));
    let f = cl[0].m.encrypt(b"after", now).unwrap();
    assert_eq!(cl[1].m.decrypt(&f, now).unwrap(), b"after");
    // Ушедший не может расшифровать новый кадр.
    let mut gone_m = gone.m;
    assert!(gone_m.decrypt(&f, now).is_err());
    // Сообщение в чат до прихода нового участника (шифрует клиент, сервер хранит шифртекст).
    let (epoch, ct) = cl[0].m.seal_chat(b"do pavla").unwrap();
    let S::RoomMessageSent(_) = cl[0]
        .c
        .request(C::SendRoomMessage(nexus_proto::SendRoomMessage {
            room_id,
            epoch,
            ciphertext: ct,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    // Новый входит по GroupInfo, присланной вместе с Commit-ом удаления.
    let dk = key();
    let token = register(&s, "pavel", 200, &dk).await;
    let (c, _) = resume(&s, &token, &dk).await;
    let signer = new_mls_signer();
    let cert = DeviceCert::issue(
        &key(),
        dk.verifying_key().to_bytes(),
        signer.public().to_vec(),
        "pavel",
        0,
    );
    cl.push(MlsClient {
        c,
        m: Member::with_cert(signer, cert, KeyPolicy::default()).unwrap(),
        other: Vec::new(),
    });
    assert!(matches!(
        cl[2].c.request(join.clone()).await.unwrap(),
        S::Ok(_)
    ));
    for _ in 0..2 {
        for c in cl.iter_mut() {
            now += 10;
            c.pump(now).await;
        }
    }
    assert!(cl.iter().all(|c| c.m.epoch() == Some(4)));
    let f = cl[2].m.encrypt(b"new", now).unwrap();
    assert_eq!(cl[0].m.decrypt(&f, now).unwrap(), b"new");

    // История чата новичку: участник шлёт ему ключи прошлых эпох (без хранения на сервере).
    let keys = cl[0].m.seal_history_keys(now).unwrap();
    assert!(matches!(
        cl[0]
            .c
            .request(C::RoomSignal(nexus_proto::RoomSignal {
                room_id,
                to_device: 0,
                data: keys,
                ..Default::default()
            }))
            .await
            .unwrap(),
        S::Ok(_)
    ));
    cl[2].pump(now).await;
    let sig = cl[2]
        .other
        .iter()
        .find_map(|e| match e {
            nexus_proto::event::Kind::RoomSignal(s) => Some(s.clone()),
            _ => None,
        })
        .expect("room signal");
    cl[2].m.open_chat(&sig.data).unwrap();
    let S::RoomMessages(h) = cl[2]
        .c
        .request(C::RoomHistory(nexus_proto::RoomHistory {
            room_id,
            before_id: 0,
            limit: 10,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let opened = cl[2].m.open_chat(&h.messages[0].ciphertext).unwrap();
    assert_eq!(opened.payload, b"do pavla");
    assert_eq!(opened.sender.device_name, "mila");
}

/// Голос через шлюз: вход в комнату → SDP через signaling → пересылка SFU; события слотов.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn voice_through_gateway_and_sfu() {
    use nexus_proto::{CreateRoom, JoinRoom, RoomRef, Sdp, event::Kind as Ev};
    use nexus_sfu::test_client::{TestClient, offer};
    let s = start(GatewayLimits::default()).await;
    let (ka, kb) = (key(), key());
    let ta = register(&s, "vera", 31, &ka).await;
    let tb = register(&s, "gleb", 32, &kb).await;
    let (mut a, ra) = resume(&s, &ta, &ka).await;
    let (mut b, _) = resume(&s, &tb, &kb).await;
    let S::Authenticated(ida) = ra else { panic!() };

    // Без комнаты медиасоединение не дают.
    let r = a
        .request(C::MediaOffer(Sdp { sdp: offer(2).2 }))
        .await
        .unwrap();
    assert_eq!(err_code(&r), "media_not_in_room");

    let S::RoomCreated(RoomRef { room_id }) = a
        .request(C::CreateRoom(CreateRoom {
            name: "Голос".into(),
            ..Default::default()
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let join = C::JoinRoom(JoinRoom {
        room_id,
        password: String::new(),
    });
    let mut clients = Vec::new();
    for (c, id) in [(&mut a, 1u64), (&mut b, 2u64)] {
        assert!(matches!(c.request(join.clone()).await.unwrap(), S::Ok(_)));
        let prepared = offer(4);
        let S::MediaAnswer(ans) = c
            .request(C::MediaOffer(Sdp {
                sdp: prepared.2.clone(),
            }))
            .await
            .unwrap()
        else {
            panic!()
        };
        clients.push(TestClient::start(id, prepared, &ans.sdp, true));
    }
    let t = std::time::Instant::now();
    while clients[1].count_from(1) < 10 || clients[0].count_from(2) < 10 {
        assert!(t.elapsed() < Duration::from_secs(10), "голос не дошёл");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // B получает событие: в слот пришёл голос A (с аккаунтом A).
    let slot = loop {
        let e = tokio::time::timeout(Duration::from_secs(5), b.next_event())
            .await
            .expect("slot event")
            .unwrap();
        if let Ev::MediaSlot(m) = e {
            break m;
        }
    };
    assert_eq!(slot.device_id, ida.device_id);
    assert_eq!(slot.account_id, ida.account_id);
    assert!(!slot.mid.is_empty());

    // A выходит из комнаты — его голос больше не идёт B.
    assert!(matches!(
        a.request(C::LeaveRoom(Empty {})).await.unwrap(),
        S::Ok(_)
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    clients[1].reset();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(clients[1].count_from(1), 0);
}

/// Чат комнаты по сети: отправка, событие участникам, история, правка, удаление у всех.
#[tokio::test]
async fn room_chat_over_network() {
    use nexus_proto::{
        CreateRoom, EditRoomMessage, JoinRoom, MessageRef, RoomHistory, RoomRef, SendRoomMessage,
        event::Kind as Ev,
    };
    let s = start(GatewayLimits::default()).await;
    let (ka, kb, kc) = (key(), key(), key());
    let ta = register(&s, "dina", 41, &ka).await;
    let tb = register(&s, "egor", 42, &kb).await;
    let tc = register(&s, "fima", 43, &kc).await;
    let (mut a, _) = resume(&s, &ta, &ka).await;
    let (mut b, rb) = resume(&s, &tb, &kb).await;
    let (mut c, _) = resume(&s, &tc, &kc).await;
    let S::Authenticated(idb) = rb else { panic!() };
    let S::RoomCreated(RoomRef { room_id }) = a
        .request(C::CreateRoom(CreateRoom {
            name: "Чат".into(),
            ..Default::default()
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let join = C::JoinRoom(JoinRoom {
        room_id,
        password: String::new(),
    });
    for x in [&mut a, &mut b] {
        assert!(matches!(x.request(join.clone()).await.unwrap(), S::Ok(_)));
    }
    let next_msg = async |x: &mut nexus_client_core::net::Connection| loop {
        let e = tokio::time::timeout(Duration::from_secs(5), x.next_event())
            .await
            .expect("event")
            .unwrap();
        match e {
            Ev::RoomMessage(_) | Ev::RoomMessageDeleted(_) => break e,
            _ => {}
        }
    };
    let send = |text: &[u8]| {
        C::SendRoomMessage(SendRoomMessage {
            room_id,
            epoch: 1,
            ciphertext: text.to_vec(),
        })
    };
    // Не в комнате — нельзя ни писать, ни читать.
    assert_eq!(
        err_code(&c.request(send(b"x")).await.unwrap()),
        "chat_not_in_room"
    );
    let S::RoomMessageSent(sent) = a.request(send(b"ct-1")).await.unwrap() else {
        panic!()
    };
    let Ev::RoomMessage(m) = next_msg(&mut b).await else {
        panic!()
    };
    assert_eq!(
        (m.id, m.ciphertext.as_slice(), m.edited_at),
        (sent.message_id, &b"ct-1"[..], 0)
    );
    let S::RoomMessageSent(sent_b) = b.request(send(b"ct-2")).await.unwrap() else {
        panic!()
    };
    // Автор тоже получает своё сообщение (для других его устройств и порядка в ленте).
    let Ev::RoomMessage(echo) = next_msg(&mut b).await else {
        panic!()
    };
    assert_eq!(echo.id, sent_b.message_id);
    assert_eq!(
        err_code(
            &c.request(C::RoomHistory(RoomHistory {
                room_id,
                before_id: 0,
                limit: 10
            }))
            .await
            .unwrap()
        ),
        "chat_not_in_room"
    );
    let S::RoomMessages(h) = b
        .request(C::RoomHistory(RoomHistory {
            room_id,
            before_id: 0,
            limit: 10,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(h.messages.len(), 2);
    assert_eq!(h.messages[1].sender_device, idb.device_id);
    // Чужое не правится; своё — да, участники получают новую версию.
    let edit = |id, ct: &[u8]| {
        C::EditRoomMessage(EditRoomMessage {
            message_id: id,
            epoch: 2,
            ciphertext: ct.to_vec(),
        })
    };
    assert_eq!(
        err_code(&b.request(edit(sent.message_id, b"hack")).await.unwrap()),
        "forbidden"
    );
    assert!(matches!(
        a.request(edit(sent.message_id, b"ct-1b")).await.unwrap(),
        S::Ok(_)
    ));
    let Ev::RoomMessage(m) = next_msg(&mut b).await else {
        panic!()
    };
    assert!(m.edited_at > 0 && m.ciphertext == b"ct-1b");
    // Участник не удаляет чужое; владелец комнаты удаляет сообщение участника у всех.
    let del = |id| C::DeleteRoomMessage(MessageRef { message_id: id });
    assert_eq!(
        err_code(&b.request(del(sent.message_id)).await.unwrap()),
        "forbidden"
    );
    assert!(matches!(
        a.request(del(sent_b.message_id)).await.unwrap(),
        S::Ok(_)
    ));
    let Ev::RoomMessageDeleted(d) = next_msg(&mut b).await else {
        panic!()
    };
    assert_eq!(d.message_id, sent_b.message_id);
    // Удалённое и в журнале аудита.
    let n: i64 = s
        .auth
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT count(*) FROM audit_log WHERE action = 'chat.delete'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(n, 1);
}

/// Модерация по сети: права по ролям, mute, перемещение, исключение, предупреждение, бан с
/// отключением и запретом входа, разбан. Пострадавший видит действие, но не автора.
#[tokio::test]
async fn moderation_over_network() {
    use nexus_proto::{CreateRoom, JoinRoom, ModAction, Moderate, RoomRef, event::Kind as Ev};
    use nexus_server::rooms::Role;
    let s = start(GatewayLimits::default()).await;
    let keys: Vec<SigningKey> = (0..4).map(|_| key()).collect();
    let names = ["boss", "modr", "ivan", "petr"];
    let mut tokens = Vec::new();
    for (i, n) in names.iter().enumerate() {
        tokens.push(register(&s, n, 60 + i as i64, &keys[i]).await);
    }
    let mut conns = Vec::new();
    let mut ids = Vec::new();
    for i in 0..4 {
        let (c, r) = resume(&s, &tokens[i], &keys[i]).await;
        let S::Authenticated(a) = r else { panic!() };
        conns.push(c);
        ids.push(a);
    }
    let md = s.gw.moderation();
    md.set_role(None, ids[0].account_id, Role::Admin)
        .await
        .unwrap();
    md.set_role(None, ids[1].account_id, Role::Moderator)
        .await
        .unwrap();
    let (boss, rest) = conns.split_at_mut(1);
    let (modr, rest) = rest.split_at_mut(1);
    let (ivan, petr) = rest.split_at_mut(1);
    let (boss, modr, ivan, petr) = (&mut boss[0], &mut modr[0], &mut ivan[0], &mut petr[0]);
    let ivan_id = ids[2].account_id;

    let mk = |c: &'static str| {
        C::CreateRoom(CreateRoom {
            name: c.into(),
            ..Default::default()
        })
    };
    let S::RoomCreated(RoomRef { room_id: r1 }) = boss.request(mk("Первая")).await.unwrap()
    else {
        panic!()
    };
    let S::RoomCreated(RoomRef { room_id: r2 }) = modr.request(mk("Вторая")).await.unwrap()
    else {
        panic!()
    };
    assert!(matches!(
        ivan.request(C::JoinRoom(JoinRoom {
            room_id: r1,
            password: String::new()
        }))
        .await
        .unwrap(),
        S::Ok(_)
    ));
    let act = |action: ModAction, target: i64| Moderate {
        action: action as i32,
        target_account: target,
        reason: "тест".into(),
        ..Default::default()
    };
    let notice = async |c: &mut nexus_client_core::net::Connection| loop {
        let e = tokio::time::timeout(Duration::from_secs(5), c.next_event())
            .await
            .expect("notice")
            .unwrap();
        if let Ev::ModerationNotice(n) = e {
            break n;
        }
    };

    // Обычный участник не модерирует; модератор не трогает администратора.
    let r = petr
        .request(C::Moderate(act(ModAction::Kick, ivan_id)))
        .await
        .unwrap();
    assert_eq!(err_code(&r), "forbidden");
    let r = modr
        .request(C::Moderate(act(ModAction::Mute, ids[0].account_id)))
        .await
        .unwrap();
    assert_eq!(err_code(&r), "forbidden");

    // Mute.
    assert!(matches!(
        modr.request(C::Moderate(act(ModAction::Mute, ivan_id)))
            .await
            .unwrap(),
        S::Ok(_)
    ));
    let n = notice(ivan).await;
    assert_eq!(n.action, ModAction::Mute as i32);
    assert!(md.muted(ivan_id).await.unwrap().is_some());
    assert!(matches!(
        modr.request(C::Moderate(act(ModAction::Unmute, ivan_id)))
            .await
            .unwrap(),
        S::Ok(_)
    ));
    assert_eq!(notice(ivan).await.action, ModAction::Unmute as i32);

    // Перемещение в другую комнату — без пароля и сверх лимита.
    let mv = Moderate {
        room_id: r2,
        ..act(ModAction::Move, ivan_id)
    };
    assert!(matches!(
        modr.request(C::Moderate(mv)).await.unwrap(),
        S::Ok(_)
    ));
    let n = notice(ivan).await;
    assert_eq!((n.action, n.room_id), (ModAction::Move as i32, r2));
    assert_eq!(s.gw.rooms().room_of(ids[2].device_id), Some(r2));

    // Исключение из комнаты.
    assert!(matches!(
        modr.request(C::Moderate(act(ModAction::Kick, ivan_id)))
            .await
            .unwrap(),
        S::Ok(_)
    ));
    assert_eq!(notice(ivan).await.action, ModAction::Kick as i32);
    assert_eq!(s.gw.rooms().room_of(ids[2].device_id), None);

    // Предупреждение.
    assert!(matches!(
        modr.request(C::Moderate(act(ModAction::Warn, ivan_id)))
            .await
            .unwrap(),
        S::Ok(_)
    ));
    assert_eq!(notice(ivan).await.reason, "тест");

    // Модератор: бессрочный бан нельзя, роль назначать нельзя.
    let r = modr
        .request(C::Moderate(act(ModAction::Ban, ivan_id)))
        .await
        .unwrap();
    assert_eq!(err_code(&r), "ban_too_long");
    let r = modr
        .request(C::Moderate(Moderate {
            role: "moderator".into(),
            ..act(ModAction::SetRole, ivan_id)
        }))
        .await
        .unwrap();
    assert_eq!(err_code(&r), "forbidden");

    // Бан на час от модератора: соединение закрывается, вход и сессии не работают.
    let ban = Moderate {
        duration_s: 3600,
        ..act(ModAction::Ban, ivan_id)
    };
    assert!(matches!(
        modr.request(C::Moderate(ban)).await.unwrap(),
        S::Ok(_)
    ));
    let closed = loop {
        match tokio::time::timeout(Duration::from_secs(5), ivan.recv())
            .await
            .unwrap()
        {
            Ok(m) if matches!(&m.body, Some(S::Error(e)) if e.code == "banned") => {}
            Ok(_) => continue,
            Err(_) => break true,
        }
    };
    assert!(closed, "соединение забаненного закрыто");
    let (_, r) = resume(&s, &tokens[2], &keys[2]).await;
    assert!(
        matches!(err_code(&r), "session_invalid" | "banned"),
        "{r:?}"
    );
    let mut c = connect(&s.pin).await.unwrap();
    c.request(hello()).await.unwrap();
    let r = c
        .request(C::Login(Login {
            username: "ivan".into(),
            password: "correct horse battery".into(),
            device: Some(dev(&keys[2], b"hw-ivan")),
        }))
        .await
        .unwrap();
    assert_eq!(err_code(&r), "banned");

    // Разбан — только администратор; затем вход снова работает.
    let r = modr
        .request(C::Moderate(act(ModAction::Unban, ivan_id)))
        .await
        .unwrap();
    assert_eq!(err_code(&r), "forbidden");
    assert!(matches!(
        boss.request(C::Moderate(act(ModAction::Unban, ivan_id)))
            .await
            .unwrap(),
        S::Ok(_)
    ));
    let r = c
        .request(C::Login(Login {
            username: "ivan".into(),
            password: "correct horse battery".into(),
            device: Some(dev(&keys[2], b"hw-ivan")),
        }))
        .await
        .unwrap();
    assert!(matches!(r, S::Session(_)), "{r:?}");

    // Всё в журнале аудита, автор указан.
    let n: i64 = s
        .auth
        .db()
        .read(|c| {
            Ok(c.query_row(
                "SELECT count(*) FROM audit_log WHERE action LIKE 'mod.%' AND actor LIKE 'account:%'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert!(n >= 7, "записей аудита: {n}");
}

/// Бан по устройствам: после удаления аккаунта с этого компьютера нельзя завести новый,
/// пока бан действует; по истечении/снятии — можно.
#[tokio::test]
async fn device_ban_survives_account_deletion() {
    let s = start(GatewayLimits::default()).await;
    let k = key();
    register(&s, "zloy", 90, &k).await;
    let md = s.gw.moderation();
    let id = md.account_by_name("zloy").await.unwrap();
    md.ban(None, id, Some(3600), true, "читы").await.unwrap();
    s.auth.admin_delete_account("zloy", "test").await.unwrap();
    // Тот же ключ устройства и то же оборудование («hw-<имя>» → другое имя даёт другой отпечаток,
    // поэтому проверяем ключ устройства).
    let r = register_reply(&s, "zloy2", 91, &k).await;
    assert_eq!(err_code(&r), "banned", "{r:?}");
    // Другой компьютер — можно; номер удалённого аккаунта новому не достаётся.
    register(&s, "dobry", 92, &key()).await;
    let new_id = md.account_by_name("dobry").await.unwrap();
    assert!(
        new_id > id,
        "номер аккаунта переиспользован: {new_id} <= {id}"
    );
}

/// Друзья по сети: поиск, заявка, принятие, статусы друзьям, Invisible, выход из сети, блокировка.
#[tokio::test]
async fn friends_and_presence_over_network() {
    use nexus_proto::{FindUser, FriendAction, FriendOp, SetStatus, event::Kind as Ev};
    let s = start(GatewayLimits::default()).await;
    let (ka, kb) = (key(), key());
    let ta = register(&s, "anya", 71, &ka).await;
    let tb = register(&s, "borya", 72, &kb).await;
    let (mut a, _) = resume(&s, &ta, &ka).await;
    let (mut b, rb) = resume(&s, &tb, &kb).await;
    let S::Authenticated(idb) = rb else { panic!() };
    let wait = async |c: &mut nexus_client_core::net::Connection, pred: &dyn Fn(&Ev) -> bool| loop {
        let e = tokio::time::timeout(Duration::from_secs(5), c.next_event())
            .await
            .expect("event")
            .unwrap();
        if pred(&e) {
            break e;
        }
    };
    let S::Users(u) = a
        .request(C::FindUser(FindUser {
            username: "Borya".into(),
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(u.users[0].id, idb.account_id);
    assert_eq!(u.users[0].status, "offline", "статус не друга скрыт");
    let act = |op: FriendOp, id: i64| {
        C::FriendAction(FriendAction {
            op: op as i32,
            account_id: id,
        })
    };
    assert!(matches!(
        a.request(act(FriendOp::Request, idb.account_id))
            .await
            .unwrap(),
        S::Ok(_)
    ));
    wait(&mut b, &|e| matches!(e, Ev::SocialChanged(_))).await;
    let S::SocialList(l) = b.request(C::ListSocial(Empty {})).await.unwrap() else {
        panic!()
    };
    let ida = l.incoming[0].id;
    assert_eq!(l.incoming[0].username, "anya");
    assert!(matches!(
        b.request(act(FriendOp::Accept, ida)).await.unwrap(),
        S::Ok(_)
    ));
    // Теперь Аня видит Борю в сети.
    let Ev::Presence(p) = wait(
        &mut a,
        &|e| matches!(e, Ev::Presence(p) if p.id == idb.account_id),
    )
    .await
    else {
        panic!()
    };
    assert_eq!(p.status, "online");

    // Свой статус и «невидимка».
    let set = |st: &str, t: &str| {
        C::SetStatus(SetStatus {
            status: st.into(),
            text: t.into(),
        })
    };
    assert!(matches!(
        a.request(set("away", "в игре")).await.unwrap(),
        S::Ok(_)
    ));
    let Ev::Presence(p) = wait(
        &mut b,
        &|e| matches!(e, Ev::Presence(p) if p.status == "away"),
    )
    .await
    else {
        panic!()
    };
    assert_eq!((p.id, p.status_text.as_str()), (ida, "в игре"));
    assert!(matches!(
        a.request(set("invisible", "")).await.unwrap(),
        S::Ok(_)
    ));
    wait(
        &mut b,
        &|e| matches!(e, Ev::Presence(p) if p.status == "offline"),
    )
    .await;
    assert_eq!(
        err_code(&a.request(set("sleeping", "")).await.unwrap()),
        "bad_status"
    );

    // Боря выходит из сети — Аня видит «не в сети».
    assert!(matches!(
        a.request(set("online", "")).await.unwrap(),
        S::Ok(_)
    ));
    drop(b);
    wait(
        &mut a,
        &|e| matches!(e, Ev::Presence(p) if p.id == idb.account_id && p.status == "offline"),
    )
    .await;

    // Блокировка: дружба исчезает, заявку отправить нельзя.
    let (mut b, _) = resume(&s, &tb, &kb).await;
    assert!(matches!(
        b.request(act(FriendOp::Block, ida)).await.unwrap(),
        S::Ok(_)
    ));
    let S::SocialList(l) = a.request(C::ListSocial(Empty {})).await.unwrap() else {
        panic!()
    };
    assert!(l.friends.is_empty());
    assert_eq!(
        err_code(
            &a.request(act(FriendOp::Request, idb.account_id))
                .await
                .unwrap()
        ),
        "not_allowed"
    );
}

/// Транспорт ЛС по сети (содержимое — непрозрачные байты, шифрование — 7c): KeyPackage,
/// Commit по эпохам, Welcome, доставка онлайн и после переподключения, «доставлено»,
/// архив, удаление у всех, приватность «только от друзей».
#[tokio::test]
async fn direct_messages_transport_over_network() {
    use nexus_proto::{
        ArchiveEntries, ArchiveEntry, ArchiveFetch, ClaimKeyPackages, DmAck, DmDelete, DmFetch,
        DmSend, SetDmPrivacy, UploadKeyPackages, event::Kind as Ev,
    };
    let s = start(GatewayLimits::default()).await;
    let (ka, kb) = (key(), key());
    let ta = register(&s, "lera", 81, &ka).await;
    let tb = register(&s, "maks", 82, &kb).await;
    let (mut a, ra) = resume(&s, &ta, &ka).await;
    let (mut b, rb) = resume(&s, &tb, &kb).await;
    let (S::Authenticated(ida), S::Authenticated(idb)) = (ra, rb) else {
        panic!()
    };
    let wait = async |c: &mut nexus_client_core::net::Connection, pred: &dyn Fn(&Ev) -> bool| loop {
        let e = tokio::time::timeout(Duration::from_secs(5), c.next_event())
            .await
            .expect("event")
            .unwrap();
        if pred(&e) {
            break e;
        }
    };
    let S::KeyPackageCount(n) = b
        .request(C::UploadKeyPackages(UploadKeyPackages {
            packages: vec![vec![1, 1], vec![2, 2]],
            last_resort: vec![9, 9],
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(n.count, 2);
    let S::KeyPackages(kp) = a
        .request(C::ClaimKeyPackages(ClaimKeyPackages {
            account_ids: vec![idb.account_id],
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(
        (kp.items[0].device_id, kp.items[0].data.clone()),
        (idb.device_id, vec![1, 1])
    );
    wait(
        &mut b,
        &|e| matches!(e, Ev::KeyPackagesLow(k) if k.count == 1),
    )
    .await;

    let send = |kind: i32, epoch: u64, data: &[u8], to: Vec<i64>| {
        C::DmSend(DmSend {
            peer_account: idb.account_id,
            kind,
            epoch,
            data: data.to_vec(),
            to_devices: to,
        })
    };
    assert!(matches!(
        a.request(send(2, 0, b"commit", vec![])).await.unwrap(),
        S::DmSent(_)
    ));
    assert_eq!(
        err_code(&a.request(send(2, 0, b"again", vec![])).await.unwrap()),
        "dm_stale_epoch"
    );
    assert!(matches!(
        a.request(send(3, 1, b"welcome", vec![idb.device_id]))
            .await
            .unwrap(),
        S::DmSent(_)
    ));
    let S::DmSent(m1) = a.request(send(1, 1, b"privet", vec![])).await.unwrap() else {
        panic!()
    };
    let mut got = Vec::new();
    while got.len() < 3 {
        if let Ev::DmIncoming(i) = wait(&mut b, &|e| matches!(e, Ev::DmIncoming(_))).await {
            assert_eq!(i.peer_account, ida.account_id);
            got.push(i);
        }
    }
    assert_eq!(
        got.iter().map(|i| i.kind).collect::<Vec<_>>(),
        vec![2, 3, 1]
    );
    assert!(matches!(
        b.request(C::DmAck(DmAck {
            ids: got.iter().map(|i| i.id).collect()
        }))
        .await
        .unwrap(),
        S::Ok(_)
    ));
    let Ev::DmDelivered(d) = wait(&mut a, &|e| matches!(e, Ev::DmDelivered(_))).await else {
        panic!()
    };
    assert_eq!(
        (d.message_id, d.peer_account),
        (m1.message_id, idb.account_id)
    );

    // Офлайн: сообщение ждёт в очереди и приходит после переподключения.
    drop(b);
    let S::DmSent(m2) = a.request(send(1, 1, b"ty gde", vec![])).await.unwrap() else {
        panic!()
    };
    let (mut b, _) = resume(&s, &tb, &kb).await;
    let S::DmBatch(batch) = b
        .request(C::DmFetch(DmFetch {
            after_id: 0,
            limit: 50,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(batch.items.len(), 1);
    assert_eq!(
        (batch.items[0].id, batch.items[0].data.as_slice()),
        (m2.message_id, &b"ty gde"[..])
    );

    // Архив и удаление у всех.
    for (c, peer) in [(&mut a, idb.account_id), (&mut b, ida.account_id)] {
        let r = c
            .request(C::ArchivePut(ArchiveEntries {
                items: vec![ArchiveEntry {
                    message_id: m2.message_id,
                    peer_account: peer,
                    data: b"aak-copy".to_vec(),
                    created_at: 0,
                }],
            }))
            .await
            .unwrap();
        assert!(matches!(r, S::Ok(_)), "{r:?}");
    }
    let fetch = C::ArchiveFetch(ArchiveFetch {
        peer_account: ida.account_id,
        before_id: 0,
        limit: 10,
    });
    let S::ArchiveEntries(e) = b.request(fetch.clone()).await.unwrap() else {
        panic!()
    };
    assert_eq!(e.items.len(), 1);
    let del = |id, all| {
        C::DmDelete(DmDelete {
            message_id: id,
            for_all: all,
        })
    };
    assert_eq!(
        err_code(&b.request(del(m2.message_id, true)).await.unwrap()),
        "dm_not_allowed"
    );
    assert!(matches!(
        a.request(del(m2.message_id, true)).await.unwrap(),
        S::Ok(_)
    ));
    wait(
        &mut b,
        &|e| matches!(e, Ev::DmDeleted(d) if d.message_id == m2.message_id),
    )
    .await;
    let S::ArchiveEntries(e) = b.request(fetch).await.unwrap() else {
        panic!()
    };
    assert!(e.items.is_empty());

    // «Только от друзей»: не друг больше не пишет и не получает ключи.
    assert!(matches!(
        b.request(C::SetDmPrivacy(SetDmPrivacy { friends_only: true }))
            .await
            .unwrap(),
        S::Ok(_)
    ));
    assert_eq!(
        err_code(&a.request(send(1, 1, b"eshe", vec![])).await.unwrap()),
        "dm_not_allowed"
    );
    let r = a
        .request(C::ClaimKeyPackages(ClaimKeyPackages {
            account_ids: vec![idb.account_id],
        }))
        .await
        .unwrap();
    assert_eq!(err_code(&r), "dm_not_allowed");
}

/// Сквозное E2EE ЛС через сервер: KeyPackage → новая группа → Commit (эпоха 0) → Welcome →
/// сообщения в обе стороны → «доставлено» → архив AAK. Сервер видит только шифртекст.
#[tokio::test]
async fn encrypted_direct_messages_end_to_end() {
    use nexus_crypto::dm::DmDevice;
    use nexus_proto::{ClaimKeyPackages, DmAck, DmSend, UploadKeyPackages, event::Kind as Ev};
    let s = start(GatewayLimits::default()).await;
    let (ka, kb) = (key(), key());
    let ta = register(&s, "nina", 101, &ka).await;
    let tb = register(&s, "oleg", 102, &kb).await;
    let (mut a, ra) = resume(&s, &ta, &ka).await;
    let (mut b, rb) = resume(&s, &tb, &kb).await;
    let (S::Authenticated(ida), S::Authenticated(idb)) = (ra, rb) else {
        panic!()
    };
    // Ключи аккаунтов (в приложении выводятся из фразы).
    let (acc_a, acc_b) = (key(), key());
    let da = DmDevice::for_account(&acc_a, ka.verifying_key().to_bytes(), "nina-pc");
    let db = DmDevice::for_account(&acc_b, kb.verifying_key().to_bytes(), "oleg-pc");
    let wait_dm = async |c: &mut nexus_client_core::net::Connection| loop {
        let e = tokio::time::timeout(Duration::from_secs(5), c.next_event())
            .await
            .expect("event")
            .unwrap();
        if let Ev::DmIncoming(i) = e {
            break i;
        }
    };

    // Олег выкладывает KeyPackage; Нина берёт их и начинает переписку.
    b.request(C::UploadKeyPackages(UploadKeyPackages {
        packages: db.key_packages(5).unwrap(),
        last_resort: db.last_resort_key_package().unwrap(),
    }))
    .await
    .unwrap();
    let S::KeyPackages(kp) = a
        .request(C::ClaimKeyPackages(ClaimKeyPackages {
            account_ids: vec![ida.account_id, idb.account_id],
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let kps: Vec<Vec<u8>> = kp.items.into_iter().map(|i| i.data).collect();
    let (mut ca, commit, welcome) = da
        .start_conversation(acc_b.verifying_key().to_bytes(), &kps)
        .unwrap();
    let send = |kind: i32, epoch: u64, data: Vec<u8>, to: Vec<i64>, peer: i64| {
        C::DmSend(DmSend {
            peer_account: peer,
            kind,
            epoch,
            data,
            to_devices: to,
        })
    };
    assert!(matches!(
        a.request(send(2, 0, commit, vec![], idb.account_id))
            .await
            .unwrap(),
        S::DmSent(_)
    ));
    ca.confirm(&da).unwrap();
    assert!(matches!(
        a.request(send(3, 1, welcome, vec![idb.device_id], idb.account_id))
            .await
            .unwrap(),
        S::DmSent(_)
    ));
    let m = ca.encrypt(&da, b"Privet, Oleg!").unwrap();
    assert!(
        !m.windows(5).any(|w| w == b"Oleg!"),
        "на сервер уходит только шифртекст"
    );
    let S::DmSent(sent) = a
        .request(send(1, 1, m, vec![], idb.account_id))
        .await
        .unwrap()
    else {
        panic!()
    };

    // Олег: Commit (не для него — он ещё не в группе), Welcome, сообщение.
    let mut cb = None;
    let mut acks = Vec::new();
    let mut text = None;
    while text.is_none() {
        let i = wait_dm(&mut b).await;
        acks.push(i.id);
        match i.kind {
            2 => {}
            3 => cb = Some(db.join_conversation(&i.data).unwrap()),
            1 => {
                let r = cb.as_mut().unwrap().handle(&db, &i.data).unwrap().unwrap();
                assert_eq!(r.sender.device_name, "nina-pc");
                text = Some(r.payload);
            }
            _ => unreachable!(),
        }
    }
    assert_eq!(text.unwrap(), b"Privet, Oleg!");
    b.request(C::DmAck(DmAck { ids: acks })).await.unwrap();
    // Ответ Олега доходит до Нины.
    let mut cb = cb.unwrap();
    let r = cb.encrypt(&db, b"Privet, Nina").unwrap();
    assert!(matches!(
        b.request(send(1, 1, r, vec![], ida.account_id))
            .await
            .unwrap(),
        S::DmSent(_)
    ));
    let i = wait_dm(&mut a).await;
    assert_eq!(
        ca.handle(&da, &i.data).unwrap().unwrap().payload,
        b"Privet, Nina"
    );
    let _ = sent;
}

/// Вложение по сети: зашифрованный файл загружается частями, скачивается другим пользователем
/// по номеру и расшифровывается ключом из (E2EE-)сообщения; квота на файл.
#[tokio::test]
async fn attachment_upload_and_download() {
    use nexus_crypto::archive::{AttachmentKey, decrypt_attachment, encrypt_attachment};
    use nexus_proto::{BlobBegin, BlobChunk, BlobGet, BlobRef};
    let s = start(GatewayLimits::default()).await;
    let (ka, kb) = (key(), key());
    let ta = register(&s, "foto", 111, &ka).await;
    let tb = register(&s, "zritel", 112, &kb).await;
    let (mut a, _) = resume(&s, &ta, &ka).await;
    let (mut b, _) = resume(&s, &tb, &kb).await;
    let picture: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 256) as u8).collect();
    let k = AttachmentKey::generate();
    let ct = encrypt_attachment(&k, &picture);

    let S::BlobStarted(st) = a
        .request(C::BlobBegin(BlobBegin {
            size: ct.len() as u64,
        }))
        .await
        .unwrap()
    else {
        panic!()
    };
    let mut off = 0u64;
    for c in ct.chunks(st.chunk_size as usize) {
        let S::BlobProgress(p) = a
            .request(C::BlobChunk(BlobChunk {
                blob_id: st.blob_id.clone(),
                offset: off,
                data: c.to_vec(),
            }))
            .await
            .unwrap()
        else {
            panic!()
        };
        off = p.received;
    }
    assert!(matches!(
        a.request(C::BlobFinish(BlobRef {
            blob_id: st.blob_id.clone()
        }))
        .await
        .unwrap(),
        S::Ok(_)
    ));
    // Получатель скачивает по номеру и расшифровывает.
    let mut got = Vec::new();
    loop {
        let S::BlobData(d) = b
            .request(C::BlobGet(BlobGet {
                blob_id: st.blob_id.clone(),
                offset: got.len() as u64,
                length: st.chunk_size,
            }))
            .await
            .unwrap()
        else {
            panic!()
        };
        got.extend(d.data);
        if got.len() as u64 >= d.total_size {
            break;
        }
    }
    assert_eq!(decrypt_attachment(&k, &got).unwrap(), picture);
    // Чужое не удалить; слишком большой файл не принять.
    assert_eq!(
        err_code(
            &b.request(C::BlobDelete(BlobRef {
                blob_id: st.blob_id.clone()
            }))
            .await
            .unwrap()
        ),
        "not_found"
    );
    assert_eq!(
        err_code(
            &a.request(C::BlobBegin(BlobBegin {
                size: 5 * 1024 * 1024
            }))
            .await
            .unwrap()
        ),
        "blob_too_large"
    );
}
