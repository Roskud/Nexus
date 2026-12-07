//! E2EE личных сообщений (этап 7c, 03-e2ee-identity §7.1).
//!
//! * Одна MLS-группа на пару собеседников: все доверенные устройства обоих аккаунтов.
//! * Начало переписки: устройство берёт у сервера KeyPackage всех нужных устройств (собеседника
//!   и своих других), создаёт группу и коммитит их добавление; Welcome уходит добавленным.
//!   Сервер принимает Commit только для текущей эпохи пары — при гонке побеждает первый,
//!   проигравший вызывает [`DmConversation::reject`] и входит по пришедшему Welcome.
//! * Новое устройство — Add (любым участником), отвязанное — Remove: удалённое устройство
//!   больше ничего не расшифрует.
//! * Каждый участник проверяется по сертификату устройства, и аккаунт сертификата должен быть
//!   одним из двух аккаунтов пары — посторонний в переписку не попадёт.
//! * Содержимое (текст, ответы, реакции, правки, удаление, квитанции «прочитано») — внутри
//!   сообщений; формат решает приложение. Бессрочная история — архив (`archive::seal_archive`
//!   ключом AAK), а не хранение MLS-сообщений.

use openmls::prelude::tls_codec::{Deserialize, Serialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;

use crate::device::DeviceCert;
use crate::room::{
    AccountVerifier, MLS_CS, RoomError, join_config, mls, new_mls_signer, validate_member,
};

/// Устройство как участник личных переписок (свои ключи MLS и хранилище OpenMLS).
pub struct DmDevice {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    cwk: CredentialWithKey,
    cert: DeviceCert,
    verifier: AccountVerifier,
}

/// Расшифрованное сообщение.
#[derive(Debug, Clone)]
pub struct DmReceived {
    pub payload: Vec<u8>,
    /// Сертификат устройства-отправителя (проверен при его входе в группу).
    pub sender: DeviceCert,
}

/// Переписка с одним собеседником.
pub struct DmConversation {
    group: MlsGroup,
    /// Ключи двух аккаунтов пары.
    accounts: [[u8; 32]; 2],
}

impl DmDevice {
    /// Устройство с настоящим сертификатом (в нём открытая часть `signer`).
    pub fn with_cert(signer: SignatureKeyPair, cert: DeviceCert) -> Result<Self, RoomError> {
        if cert.mls_signature_key != signer.public() {
            return Err(RoomError::Untrusted(
                "certificate is for another MLS key".into(),
            ));
        }
        cert.verify(&cert.account_key)
            .map_err(|_| RoomError::Untrusted("own certificate is invalid".into()))?;
        let provider = OpenMlsRustCrypto::default();
        signer.store(provider.storage()).map_err(mls)?;
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(cert.to_bytes()).into(),
            signature_key: signer.public().into(),
        };
        Ok(Self {
            provider,
            signer,
            cwk,
            cert,
            verifier: Box::new(|_| true),
        })
    }

    /// Для тестов: устройство аккаунта `account` с ключом устройства `device_key`.
    pub fn for_account(
        account: &ed25519_dalek::SigningKey,
        device_key: [u8; 32],
        name: &str,
    ) -> Self {
        let signer = new_mls_signer();
        let cert = DeviceCert::issue(account, device_key, signer.public().to_vec(), name, 0);
        Self::with_cert(signer, cert).expect("valid identity")
    }

    pub fn cert(&self) -> &DeviceCert {
        &self.cert
    }

    /// Какие аккаунты приложение признаёт (ключи с сервера / закреплённые при первом контакте).
    pub fn set_account_verifier(&mut self, v: AccountVerifier) {
        self.verifier = v;
    }

    fn kp(&self, last_resort: bool) -> Result<Vec<u8>, RoomError> {
        let mut b = KeyPackage::builder();
        if last_resort {
            b = b.mark_as_last_resort();
        }
        let bundle = b
            .build(MLS_CS, &self.provider, &self.signer, self.cwk.clone())
            .map_err(mls)?;
        bundle.key_package().tls_serialize_detached().map_err(mls)
    }

    /// Новые KeyPackage для сервера (закрытые части остаются в хранилище устройства).
    pub fn key_packages(&self, n: usize) -> Result<Vec<Vec<u8>>, RoomError> {
        (0..n).map(|_| self.kp(false)).collect()
    }

    /// «Резервный» KeyPackage: сервер выдаёт его, когда обычные кончились.
    pub fn last_resort_key_package(&self) -> Result<Vec<u8>, RoomError> {
        self.kp(true)
    }

    /// Проверить KeyPackage с сервера: подпись, сертификат, аккаунт пары.
    fn check_kp(&self, bytes: &[u8], accounts: &[[u8; 32]; 2]) -> Result<KeyPackage, RoomError> {
        let kp = KeyPackageIn::tls_deserialize_exact(bytes)
            .map_err(mls)?
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(mls)?;
        let leaf = kp.leaf_node();
        let cert = validate_member(
            leaf.credential(),
            leaf.signature_key().as_slice(),
            &self.verifier,
        )?;
        if !accounts.contains(&cert.account_key) {
            return Err(RoomError::Untrusted(
                "device of a third account in a direct conversation".into(),
            ));
        }
        Ok(kp)
    }

    /// Начать переписку с аккаунтом `peer`: группа + добавление устройств по их KeyPackage.
    /// Возвращает переписку (Commit ещё не применён), Commit и Welcome для сервера.
    pub fn start_conversation(
        &self,
        peer: [u8; 32],
        key_packages: &[Vec<u8>],
    ) -> Result<(DmConversation, Vec<u8>, Vec<u8>), RoomError> {
        let accounts = [self.cert.account_key, peer];
        let kps = key_packages
            .iter()
            .map(|b| self.check_kp(b, &accounts))
            .collect::<Result<Vec<_>, _>>()?;
        if kps.is_empty() {
            return Err(RoomError::Mls("no devices to add".into()));
        }
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(MLS_CS)
            .use_ratchet_tree_extension(true)
            .build();
        let mut group =
            MlsGroup::new(&self.provider, &self.signer, &cfg, self.cwk.clone()).map_err(mls)?;
        let (commit, welcome, _) = group
            .add_members(&self.provider, &self.signer, &kps)
            .map_err(mls)?;
        Ok((
            DmConversation { group, accounts },
            commit.tls_serialize_detached().map_err(mls)?,
            welcome.tls_serialize_detached().map_err(mls)?,
        ))
    }

    /// Войти в переписку по Welcome. Все участники должны принадлежать двум аккаунтам,
    /// один из которых — свой.
    pub fn join_conversation(&self, welcome: &[u8]) -> Result<DmConversation, RoomError> {
        let w = match MlsMessageIn::tls_deserialize_exact(welcome)
            .map_err(mls)?
            .extract()
        {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(RoomError::Mls("not a welcome".into())),
        };
        let group = StagedWelcome::new_from_welcome(&self.provider, &join_config(), w, None)
            .map_err(mls)?
            .into_group(&self.provider)
            .map_err(mls)?;
        let mut accounts = vec![self.cert.account_key];
        for m in group.members() {
            let cert = validate_member(&m.credential, &m.signature_key, &self.verifier)?;
            if !accounts.contains(&cert.account_key) {
                accounts.push(cert.account_key);
            }
        }
        if accounts.len() > 2 {
            return Err(RoomError::Untrusted(
                "direct conversation with more than two accounts".into(),
            ));
        }
        let peer = *accounts.get(1).unwrap_or(&accounts[0]);
        Ok(DmConversation {
            group,
            accounts: [accounts[0], peer],
        })
    }
}

impl DmConversation {
    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    pub fn member_count(&self) -> usize {
        self.group.members().count()
    }

    pub fn is_active(&self) -> bool {
        self.group.is_active()
    }

    /// Сервер принял наш Commit — применить.
    pub fn confirm(&mut self, dev: &DmDevice) -> Result<(), RoomError> {
        self.group.merge_pending_commit(&dev.provider).map_err(mls)
    }

    /// Сервер отклонил наш Commit (эпоха устарела) — забыть его.
    pub fn reject(&mut self, dev: &DmDevice) -> Result<(), RoomError> {
        self.group
            .clear_pending_commit(dev.provider.storage())
            .map_err(mls)
    }

    /// Добавить устройства (новое устройство собеседника или своё). Commit + Welcome.
    pub fn add_devices(
        &mut self,
        dev: &DmDevice,
        key_packages: &[Vec<u8>],
    ) -> Result<(Vec<u8>, Vec<u8>), RoomError> {
        let kps = key_packages
            .iter()
            .map(|b| dev.check_kp(b, &self.accounts))
            .collect::<Result<Vec<_>, _>>()?;
        let (commit, welcome, _) = self
            .group
            .add_members(&dev.provider, &dev.signer, &kps)
            .map_err(mls)?;
        Ok((
            commit.tls_serialize_detached().map_err(mls)?,
            welcome.tls_serialize_detached().map_err(mls)?,
        ))
    }

    /// Удалить отвязанное устройство (по ключу устройства из его сертификата). Commit.
    pub fn remove_device(
        &mut self,
        dev: &DmDevice,
        device_key: &[u8],
    ) -> Result<Vec<u8>, RoomError> {
        let leaf = self
            .group
            .members()
            .find(|m| {
                BasicCredential::try_from(m.credential.clone())
                    .ok()
                    .and_then(|c| DeviceCert::from_bytes(c.identity()).ok())
                    .is_some_and(|c| c.device_key.as_slice() == device_key)
            })
            .map(|m| m.index)
            .ok_or_else(|| RoomError::Mls("device is not in the conversation".into()))?;
        let (commit, _, _) = self
            .group
            .remove_members(&dev.provider, &dev.signer, &[leaf])
            .map_err(mls)?;
        commit.tls_serialize_detached().map_err(mls)
    }

    /// Зашифровать сообщение для собеседника и своих других устройств.
    pub fn encrypt(&mut self, dev: &DmDevice, payload: &[u8]) -> Result<Vec<u8>, RoomError> {
        self.group
            .create_message(&dev.provider, &dev.signer, payload)
            .map_err(mls)?
            .tls_serialize_detached()
            .map_err(mls)
    }

    /// Входящее транспортное сообщение: Commit применяется (с проверкой новых участников),
    /// сообщение расшифровывается.
    pub fn handle(
        &mut self,
        dev: &DmDevice,
        bytes: &[u8],
    ) -> Result<Option<DmReceived>, RoomError> {
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(mls)?;
        let pm = msg.try_into_protocol_message().map_err(mls)?;
        let processed = self.group.process_message(&dev.provider, pm).map_err(mls)?;
        let sender_cred = processed.credential().clone();
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => {
                let basic = BasicCredential::try_from(sender_cred)
                    .map_err(|_| RoomError::Untrusted("unsupported credential".into()))?;
                let sender = DeviceCert::from_bytes(basic.identity())
                    .map_err(|_| RoomError::Untrusted("bad sender certificate".into()))?;
                Ok(Some(DmReceived {
                    payload: m.into_bytes(),
                    sender,
                }))
            }
            ProcessedMessageContent::StagedCommitMessage(c) => {
                for add in c.add_proposals() {
                    let leaf = add.add_proposal().key_package().leaf_node();
                    let cert = validate_member(
                        leaf.credential(),
                        leaf.signature_key().as_slice(),
                        &dev.verifier,
                    )?;
                    if !self.accounts.contains(&cert.account_key) {
                        return Err(RoomError::Untrusted(
                            "commit adds a device of a third account".into(),
                        ));
                    }
                }
                self.group
                    .merge_staged_commit(&dev.provider, *c)
                    .map_err(mls)?;
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{open_archive, seal_archive};

    fn key() -> ed25519_dalek::SigningKey {
        let mut b = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut b);
        ed25519_dalek::SigningKey::from_bytes(&b)
    }

    /// Аня (2 устройства) пишет Боре (1 устройство); Боря подключает новый ПК; Аня отвязывает
    /// старый — он больше не читает; посторонний аккаунт в переписку не добавить; архив AAK.
    #[test]
    fn conversation_between_two_accounts_with_device_changes() {
        let (ann, bob, eve) = (key(), key(), key());
        let a1 = DmDevice::for_account(&ann, [1; 32], "ann-pc");
        let a2 = DmDevice::for_account(&ann, [2; 32], "ann-laptop");
        let b1 = DmDevice::for_account(&bob, [3; 32], "bob-pc");
        let bob_pub = bob.verifying_key().to_bytes();

        // a1 начинает: KeyPackage устройства Бори и своего второго.
        let kps = vec![
            b1.key_packages(1).unwrap().remove(0),
            a2.key_packages(1).unwrap().remove(0),
        ];
        let (mut ca1, _commit, welcome) = a1.start_conversation(bob_pub, &kps).unwrap();
        ca1.confirm(&a1).unwrap(); // сервер принял Commit эпохи 0
        let mut cb1 = b1.join_conversation(&welcome).unwrap();
        let mut ca2 = a2.join_conversation(&welcome).unwrap();
        assert_eq!((ca1.epoch(), cb1.epoch(), ca2.epoch()), (1, 1, 1));
        assert_eq!(cb1.member_count(), 3);

        // Сообщение доходит до собеседника и до своего второго устройства; автор проверен.
        let m = ca1.encrypt(&a1, b"privet").unwrap();
        let r = cb1.handle(&b1, &m).unwrap().unwrap();
        assert_eq!(
            (r.payload.as_slice(), r.sender.device_name.as_str()),
            (&b"privet"[..], "ann-pc")
        );
        assert_eq!(ca2.handle(&a2, &m).unwrap().unwrap().payload, b"privet");

        // Посторонний аккаунт: его KeyPackage отвергается.
        let e1 = DmDevice::for_account(&eve, [9; 32], "eve");
        let bad = e1.key_packages(1).unwrap();
        assert!(matches!(
            ca1.add_devices(&a1, &bad),
            Err(RoomError::Untrusted(_))
        ));

        // Боря подключает новый ПК: его добавляет b1.
        let b2 = DmDevice::for_account(&bob, [4; 32], "bob-new");
        let (commit, welcome) = cb1.add_devices(&b1, &b2.key_packages(1).unwrap()).unwrap();
        cb1.confirm(&b1).unwrap();
        ca1.handle(&a1, &commit).unwrap();
        ca2.handle(&a2, &commit).unwrap();
        let mut cb2 = b2.join_conversation(&welcome).unwrap();
        let m = cb2.encrypt(&b2, b"s novogo").unwrap();
        assert_eq!(ca1.handle(&a1, &m).unwrap().unwrap().payload, b"s novogo");
        assert_eq!(cb1.handle(&b1, &m).unwrap().unwrap().payload, b"s novogo");
        assert_eq!(ca2.handle(&a2, &m).unwrap().unwrap().payload, b"s novogo");

        // Аня отвязывает ноутбук: удаление, после него ноутбук не читает.
        let commit = ca1.remove_device(&a1, &[2; 32]).unwrap();
        ca1.confirm(&a1).unwrap();
        cb1.handle(&b1, &commit).unwrap();
        cb2.handle(&b2, &commit).unwrap();
        ca2.handle(&a2, &commit).unwrap();
        assert!(!ca2.is_active());
        let m = cb1.encrypt(&b1, b"bez noutbuka").unwrap();
        assert_eq!(
            ca1.handle(&a1, &m).unwrap().unwrap().payload,
            b"bez noutbuka"
        );
        assert!(ca2.handle(&a2, &m).is_err());

        // Гонка: Боря тоже начал переписку, сервер отклонил его Commit — он его забывает.
        let (mut race, _, _) = b1
            .start_conversation(ann.verifying_key().to_bytes(), &a1.key_packages(1).unwrap())
            .unwrap();
        race.reject(&b1).unwrap();
        assert_eq!(race.epoch(), 0);

        // Архив: копия под ключом AAK, расшифровывается на любом устройстве аккаунта.
        let aak = crate::identity::RecoveryPhrase::generate().derive().archive;
        let sealed = seal_archive(&aak, b"dm:bob", b"42", b"bez noutbuka");
        assert_eq!(
            open_archive(&aak, b"dm:bob", b"42", &sealed)
                .unwrap()
                .as_slice(),
            b"bez noutbuka"
        );
        assert!(open_archive(&aak, b"dm:bob", b"43", &sealed).is_err());
    }
}
