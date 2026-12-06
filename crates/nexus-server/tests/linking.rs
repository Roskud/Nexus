//! Подключение нового устройства (этап 4d): клиентская криптография (nexus-crypto::link) +
//! серверное хранение (auth::linking). Сервер не видит ключей аккаунта, но проверяет сертификаты.

use std::sync::Arc;

use ed25519_dalek::SigningKey;
use nexus_crypto::device::DeviceCert;
use nexus_crypto::identity::RecoveryPhrase;
use nexus_crypto::link::{LinkApproval, LinkRequest, PendingDevice, approve};
use nexus_server::auth::{
    AuthError, AuthService, Authed, BotReply, DeferredNotifier, DeviceInfo, KeyAlg, SystemClock,
};
use nexus_server::config::Config;
use nexus_server::db::Db;

fn svc(dir: &tempfile::TempDir) -> AuthService {
    let mut cfg: Config =
        toml::from_str(include_str!("../../../deploy/config/server.example.toml")).unwrap();
    cfg.auth.argon2_m_kib = 15_360;
    cfg.auth.argon2_t = 1;
    let db = Db::open(&dir.path().join("n.db"), 2).unwrap();
    AuthService::new(
        db,
        cfg,
        Arc::new(SystemClock),
        Arc::new(DeferredNotifier::default()),
        b"pepper".to_vec(),
    )
}

fn info(k: &SigningKey, hw: &[u8]) -> DeviceInfo {
    DeviceInfo {
        key: k.verifying_key().to_bytes().to_vec(),
        alg: KeyAlg::Ed25519,
        hw_fingerprint: Some(hw.to_vec()),
        name: "ПК".into(),
    }
}

const IP: &str = "203.0.113.30";

#[tokio::test]
async fn old_device_approves_new_device_via_server() {
    let dir = tempfile::tempdir().unwrap();
    let auth = svc(&dir);
    let ip = IP.parse().unwrap();
    let keys = RecoveryPhrase::generate().derive();

    // Регистрация с устройства A и публикация его сертификата (выпущен ключом аккаунта из фразы).
    let dev_a = SigningKey::from_bytes(&[1; 32]);
    let d = auth
        .start_registration("anna", "correct horse battery", ip)
        .await
        .unwrap();
    let BotReply::Code(code) = auth.telegram_start(&d.start_token, 10).await.unwrap() else {
        panic!()
    };
    auth.verify_code(d.draft_id, &d.start_token, &code)
        .await
        .unwrap();
    let sa = auth
        .complete_registration(
            d.draft_id,
            &d.start_token,
            &keys.account_public(),
            &keys.recovery_public(),
            info(&dev_a, b"hw-a"),
            ip,
        )
        .await
        .unwrap();
    let a = Authed {
        account_id: sa.account_id,
        device_id: sa.device_id,
    };
    let cert_a = DeviceCert::issue(
        &keys.account,
        dev_a.verifying_key().to_bytes(),
        vec![0xA; 32],
        "ПК",
        1,
    );
    // Сертификат на чужое устройство или от чужого аккаунта сервер не принимает.
    let wrong_dev = DeviceCert::issue(&keys.account, [9; 32], vec![], "x", 1);
    assert!(matches!(
        auth.publish_own_cert(a, wrong_dev.to_bytes()).await,
        Err(AuthError::BadCertificate)
    ));
    let other_acc = RecoveryPhrase::generate().derive();
    let foreign = DeviceCert::issue(
        &other_acc.account,
        dev_a.verifying_key().to_bytes(),
        vec![],
        "x",
        1,
    );
    assert!(matches!(
        auth.publish_own_cert(a, foreign.to_bytes()).await,
        Err(AuthError::BadCertificate)
    ));
    auth.publish_own_cert(a, cert_a.to_bytes()).await.unwrap();

    // Устройство B входит паролем (то же оборудование нельзя — Device Lock; другой ПК).
    let dev_b = SigningKey::from_bytes(&[2; 32]);
    let sb = auth
        .login("anna", "correct horse battery", info(&dev_b, b"hw-b"), ip)
        .await
        .unwrap();
    assert!(sb.new_device);
    let b = Authed {
        account_id: sb.account_id,
        device_id: sb.device_id,
    };
    // Неподтверждённое устройство не видит чужих запросов.
    assert!(matches!(
        auth.pending_links(b).await,
        Err(AuthError::NotTrusted)
    ));

    let pending = PendingDevice::new(dev_b.clone(), vec![0xB; 32], "Ноутбук").unwrap();
    auth.submit_link_request(b, pending.request().to_bytes())
        .await
        .unwrap();
    // Ответа пока нет.
    assert_eq!(auth.take_link_approval(b).await.unwrap(), None);

    // A видит запрос, показывает код — совпадает с кодом на B.
    let list = auth.pending_links(a).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].device_id, b.device_id);
    let req = LinkRequest::from_bytes(&list[0].request).unwrap();
    assert_eq!(req.code(), pending.code());
    let approval = approve(&keys.account, &keys.archive, &req, 2).unwrap();
    // Сертификат для другого устройства в одобрении сервер отвергнет.
    assert!(matches!(
        auth.approve_link(a, b.device_id, wrong_dev.to_bytes(), approval.to_bytes())
            .await,
        Err(AuthError::BadCertificate)
    ));
    auth.approve_link(
        a,
        b.device_id,
        approval.cert.to_bytes(),
        approval.to_bytes(),
    )
    .await
    .unwrap();

    // B забирает ответ один раз и получает ключи аккаунта.
    let bytes = auth.take_link_approval(b).await.unwrap().expect("approval");
    assert_eq!(
        auth.take_link_approval(b).await.unwrap(),
        None,
        "approval must be deleted after delivery"
    );
    let linked = pending
        .accept(&LinkApproval::from_bytes(&bytes).unwrap())
        .unwrap();
    assert_eq!(
        linked.account.verifying_key().to_bytes(),
        keys.account_public()
    );

    // Теперь B подтверждено, у аккаунта два сертификата, оба проверяются собеседником.
    assert!(matches!(
        auth.submit_link_request(b, vec![1]).await,
        Err(AuthError::AlreadyTrusted)
    ));
    let certs = auth.account_certs(a.account_id).await.unwrap();
    assert_eq!(certs.len(), 2);
    for c in certs {
        DeviceCert::from_bytes(&c.cert)
            .unwrap()
            .verify(&keys.account_public())
            .unwrap();
    }
}

#[tokio::test]
async fn reject_removes_unknown_device() {
    let dir = tempfile::tempdir().unwrap();
    let auth = svc(&dir);
    let ip = IP.parse().unwrap();
    let keys = RecoveryPhrase::generate().derive();
    let dev_a = SigningKey::from_bytes(&[3; 32]);
    let d = auth
        .start_registration("boris", "correct horse battery", ip)
        .await
        .unwrap();
    let BotReply::Code(code) = auth.telegram_start(&d.start_token, 11).await.unwrap() else {
        panic!()
    };
    auth.verify_code(d.draft_id, &d.start_token, &code)
        .await
        .unwrap();
    let sa = auth
        .complete_registration(
            d.draft_id,
            &d.start_token,
            &keys.account_public(),
            &keys.recovery_public(),
            info(&dev_a, b"hw-1"),
            ip,
        )
        .await
        .unwrap();
    let a = Authed {
        account_id: sa.account_id,
        device_id: sa.device_id,
    };
    auth.publish_own_cert(
        a,
        DeviceCert::issue(
            &keys.account,
            dev_a.verifying_key().to_bytes(),
            vec![],
            "ПК",
            1,
        )
        .to_bytes(),
    )
    .await
    .unwrap();

    // Злоумышленник узнал пароль и вошёл со своего ПК.
    let evil = SigningKey::from_bytes(&[4; 32]);
    let se = auth
        .login(
            "boris",
            "correct horse battery",
            info(&evil, b"hw-evil"),
            ip,
        )
        .await
        .unwrap();
    let e = Authed {
        account_id: se.account_id,
        device_id: se.device_id,
    };
    let p = PendingDevice::new(evil, vec![], "чужой").unwrap();
    auth.submit_link_request(e, p.request().to_bytes())
        .await
        .unwrap();
    // Владелец нажимает «это не я»: устройство и его сессии удалены.
    auth.reject_link(a, e.device_id).await.unwrap();
    let n = AuthService::challenge();
    assert!(
        auth.authenticate(
            &se.token,
            &n,
            &nexus_crypto::device::sign_auth(&SigningKey::from_bytes(&[4; 32]), &n)
        )
        .await
        .is_err()
    );
    // Подтверждённое устройство так удалить нельзя.
    assert!(matches!(
        auth.reject_link(a, a.device_id).await,
        Err(AuthError::LinkNotFound)
    ));
}
