//! Совместимость клиентской криптографии (nexus-crypto) с сервером: ключи из 12 слов,
//! подпись входа ключом устройства, сброс пароля ключом восстановления.

use std::sync::Arc;

use ed25519_dalek::SigningKey;
use nexus_crypto::device::{sign_auth, sign_reset};
use nexus_crypto::identity::RecoveryPhrase;
use nexus_server::auth::{
    AuthService, BotReply, DeferredNotifier, DeviceInfo, KeyAlg, SystemClock,
};
use nexus_server::config::Config;
use nexus_server::db::Db;

#[tokio::test]
async fn phrase_keys_work_with_server() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg: Config =
        toml::from_str(include_str!("../../../deploy/config/server.example.toml")).unwrap();
    cfg.auth.argon2_m_kib = 15_360;
    cfg.auth.argon2_t = 1;
    let db = Db::open(&dir.path().join("n.db"), 2).unwrap();
    let clock = Arc::new(SystemClock);
    let auth = AuthService::new(
        db,
        cfg,
        clock,
        Arc::new(DeferredNotifier::default()),
        b"pepper".to_vec(),
    );
    let ip = "203.0.113.20".parse().unwrap();

    // Клиент: фраза → ключи; ключ устройства — отдельный.
    let phrase = RecoveryPhrase::generate();
    let keys = phrase.derive();
    let device = SigningKey::from_bytes(&[42; 32]);
    let dev = DeviceInfo {
        key: device.verifying_key().to_bytes().to_vec(),
        alg: KeyAlg::Ed25519,
        hw_fingerprint: None,
        name: "ПК".into(),
    };

    let d = auth
        .start_registration("zoya", "correct horse battery", ip)
        .await
        .unwrap();
    let BotReply::Code(code) = auth.telegram_start(&d.start_token, 5).await.unwrap() else {
        panic!()
    };
    auth.verify_code(d.draft_id, &d.start_token, &code)
        .await
        .unwrap();
    let s = auth
        .complete_registration(
            d.draft_id,
            &d.start_token,
            &keys.account_public(),
            &keys.recovery_public(),
            dev,
            ip,
        )
        .await
        .unwrap();

    // Вход по сессии подписью из nexus-crypto.
    let nonce = AuthService::challenge();
    auth.authenticate(&s.token, &nonce, &sign_auth(&device, &nonce))
        .await
        .unwrap();

    // Пользователь потерял пароль и устройство: вводит фразу на новом ПК → ARK → сброс пароля.
    let restored = RecoveryPhrase::parse(&phrase.words().join(" "))
        .unwrap()
        .derive();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let sig = sign_reset(&restored.recovery, "Zoya", ts, "brand new passphrase");
    auth.reset_password("zoya", "brand new passphrase", ts, &sig, ip)
        .await
        .unwrap();
    // Подпись ключом аккаунта (не восстановления) не принимается — ключи разделены по назначению.
    let bad = sign_reset(&restored.account, "zoya", ts, "another passphrase");
    assert!(
        auth.reset_password("zoya", "another passphrase", ts, &bad, ip)
            .await
            .is_err()
    );
}
