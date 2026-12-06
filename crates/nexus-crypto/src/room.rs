//! E2EE голосовой комнаты: MLS-группа (OpenMLS) + ключи медиа SFrame (RFC 9605 §5.2).
//!
//! Прототип этапа 2c. Схема — [03-e2ee-identity.md §7.2](../../../docs/architecture/03-e2ee-identity.md):
//! * группа = устройства, находящиеся в комнате сейчас;
//! * вход — External Commit по GroupInfo, которую хранит сервер (Delivery Service);
//! * выход/исключение — внешнее предложение Remove от сервера (расширение `external_senders`),
//!   коммитит один назначенный сервером участник;
//! * базовый ключ SFrame эпохи = MLS-Exporter("SFrame 1.0 Base Key", "", Nk), ключ отправителя
//!   выводится из базового ключа и KID = (эпоха, индекс участника) — как в `sframe::mls`.
//!
//! Политика смены ключей (то, что проверяет симулятор):
//! * после новой эпохи отправитель ещё `switch_delay_ms` шифрует старым ключом — чтобы участники,
//!   которые ещё не получили Commit, не теряли голос; новый участник сразу шифрует ключом своей эпохи;
//! * ключи прошлой эпохи для расшифровки хранятся `grace_ms` после переключения, затем стираются.

use std::collections::{HashMap, VecDeque};

use openmls::prelude::tls_codec::{Deserialize, Serialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use sframe::frame::{EncryptedFrameView, MediaFrameView, MonotonicCounter};
use sframe::key::{DecryptionKey, EncryptionKey};
use sframe::mls::{MlsKeyId, MlsKeyIdBitRange};

use crate::device::DeviceCert;

/// Набор MLS: X25519 + AES-128-GCM + SHA-256 + Ed25519.
pub const MLS_CS: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
/// Набор SFrame: AES-128-GCM, тег 16 байт.
pub const SFRAME_CS: sframe::CipherSuite = sframe::CipherSuite::AesGcm128Sha256;
/// Метка экспортёра по RFC 9605 §5.2.
pub const SFRAME_EXPORTER_LABEL: &str = "SFrame 1.0 Base Key";

/// KID: 8 бит эпохи, 8 бит индекса участника (до 256 устройств в комнате), остальное — контекст 0.
fn bit_range() -> MlsKeyIdBitRange {
    MlsKeyIdBitRange::new(8, 8)
}

#[derive(Debug, thiserror::Error)]
pub enum RoomError {
    #[error("not in a group")]
    NoGroup,
    #[error("mls: {0}")]
    Mls(String),
    #[error("sframe: {0}")]
    Sframe(String),
    #[error("no key for epoch {0}")]
    NoKey(u64),
    #[error("untrusted member: {0}")]
    Untrusted(String),
}

fn mls<E: std::fmt::Debug>(e: E) -> RoomError {
    RoomError::Mls(format!("{e:?}"))
}

fn sf<E: std::fmt::Debug>(e: E) -> RoomError {
    RoomError::Sframe(format!("{e:?}"))
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build()
}

/// Новый ключ подписи MLS устройства (его открытая часть вписывается в сертификат устройства).
pub fn new_mls_signer() -> SignatureKeyPair {
    SignatureKeyPair::new(MLS_CS.signature_algorithm()).expect("keygen")
}

/// Проверка участника группы: учётные данные — сертификат устройства, подписанный ключом аккаунта;
/// ключ подписи листа MLS совпадает с вписанным в сертификат; аккаунт принимает приложение.
fn validate_member(
    credential: &Credential,
    signature_key: &[u8],
    verifier: &AccountVerifier,
) -> Result<DeviceCert, RoomError> {
    let basic = BasicCredential::try_from(credential.clone())
        .map_err(|_| RoomError::Untrusted("unsupported credential".into()))?;
    let cert = DeviceCert::from_bytes(basic.identity())
        .map_err(|_| RoomError::Untrusted("credential is not a device certificate".into()))?;
    cert.verify(&cert.account_key)
        .map_err(|_| RoomError::Untrusted("device certificate signature is invalid".into()))?;
    if cert.mls_signature_key != signature_key {
        return Err(RoomError::Untrusted(
            "MLS key does not match the device certificate".into(),
        ));
    }
    if !verifier(&cert) {
        return Err(RoomError::Untrusted("unknown account".into()));
    }
    Ok(cert)
}

/// Решение приложения, известен ли аккаунт (ключ аккаунта с сервера / закреплённый при первом контакте).
pub type AccountVerifier = Box<dyn Fn(&DeviceCert) -> bool + Send>;

fn new_identity(provider: &OpenMlsRustCrypto, name: &str) -> (SignatureKeyPair, CredentialWithKey) {
    let signer = SignatureKeyPair::new(MLS_CS.signature_algorithm()).expect("keygen");
    signer.store(provider.storage()).expect("store signer");
    let credential = BasicCredential::new(name.as_bytes().to_vec());
    let cwk = CredentialWithKey {
        credential: credential.into(),
        signature_key: signer.public().into(),
    };
    (signer, cwk)
}

/// Идентичность сервера как «внешнего отправителя» MLS: он может предлагать удаление участников,
/// но не является участником и не получает ключей.
pub struct ServerSender {
    signer: SignatureKeyPair,
    cwk: CredentialWithKey,
}

impl Default for ServerSender {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerSender {
    pub fn new() -> Self {
        let provider = OpenMlsRustCrypto::default();
        let (signer, cwk) = new_identity(&provider, "nexus-server");
        Self { signer, cwk }
    }

    fn external_sender(&self) -> ExternalSender {
        ExternalSender::new(self.cwk.signature_key.clone(), self.cwk.credential.clone())
    }

    /// Внешнее предложение удалить участника `leaf` в эпохе `epoch` (сериализованный MlsMessage).
    pub fn propose_remove(&self, group_id: &[u8], epoch: u64, leaf: u32) -> Vec<u8> {
        ExternalProposal::new_remove::<OpenMlsRustCrypto>(
            LeafNodeIndex::new(leaf),
            GroupId::from_slice(group_id),
            GroupEpoch::from(epoch),
            &self.signer,
            SenderExtensionIndex::new(0),
        )
        .expect("remove proposal")
        .tls_serialize_detached()
        .expect("serialize")
    }
}

/// Эпоха сообщения MLS (её видит и сервер — для упорядочивания Commit-ов).
pub fn message_epoch(bytes: &[u8]) -> Option<u64> {
    let m = MlsMessageIn::tls_deserialize_exact(bytes).ok()?;
    let p = m.try_into_protocol_message().ok()?;
    Some(p.epoch().as_u64())
}

#[derive(Clone, Copy, Debug)]
pub struct KeyPolicy {
    pub switch_delay_ms: u64,
    pub grace_ms: u64,
}

impl Default for KeyPolicy {
    fn default() -> Self {
        Self {
            switch_delay_ms: 50,
            grace_ms: 2000,
        }
    }
}

struct EpochKeys {
    epoch: u64,
    base: Vec<u8>,
    /// Когда эпоха перестала быть текущей для отправки (для стирания по `grace_ms`).
    retired_at: Option<u64>,
}

/// Устройство-участник комнаты.
pub struct Member {
    pub name: String,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    cwk: CredentialWithKey,
    verifier: AccountVerifier,
    group: Option<MlsGroup>,
    pub policy: KeyPolicy,
    epochs: VecDeque<EpochKeys>,
    send_epoch: Option<u64>,
    pending_switch: Option<(u64, u64)>,
    counter: MonotonicCounter,
    enc_cache: Option<(u64, EncryptionKey)>,
    dec_cache: HashMap<sframe::header::KeyId, DecryptionKey>,
}

impl Member {
    /// Устройство с настоящим сертификатом (выпущен ключом аккаунта, см. `device::DeviceCert`).
    /// В сертификат должна быть вписана открытая часть `signer`.
    pub fn with_cert(
        signer: SignatureKeyPair,
        cert: DeviceCert,
        policy: KeyPolicy,
    ) -> Result<Self, RoomError> {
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
        Ok(Self::assemble(
            cert.device_name.clone(),
            provider,
            signer,
            cwk,
            policy,
        ))
    }

    /// Для тестов и симулятора: устройство случайного аккаунта с действительным сертификатом.
    pub fn new(name: &str, policy: KeyPolicy) -> Self {
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rng(), &mut seed);
        let account = ed25519_dalek::SigningKey::from_bytes(&seed);
        let signer = new_mls_signer();
        let cert = DeviceCert::issue(
            &account,
            account.verifying_key().to_bytes(),
            signer.public().to_vec(),
            name,
            0,
        );
        Self::with_cert(signer, cert, policy).expect("valid test identity")
    }

    /// Только для тестов атак: произвольные учётные данные в обход проверок `with_cert`.
    #[cfg(test)]
    fn with_raw_credential(
        signer: SignatureKeyPair,
        credential_bytes: Vec<u8>,
        name: &str,
    ) -> Self {
        let provider = OpenMlsRustCrypto::default();
        signer.store(provider.storage()).unwrap();
        let cwk = CredentialWithKey {
            credential: BasicCredential::new(credential_bytes).into(),
            signature_key: signer.public().into(),
        };
        Self::assemble(name.into(), provider, signer, cwk, KeyPolicy::default())
    }

    /// Проверщик аккаунтов (по умолчанию — любой аккаунт с самосогласованным сертификатом).
    pub fn set_account_verifier(&mut self, v: AccountVerifier) {
        self.verifier = v;
    }

    fn assemble(
        name: String,
        provider: OpenMlsRustCrypto,
        signer: SignatureKeyPair,
        cwk: CredentialWithKey,
        policy: KeyPolicy,
    ) -> Self {
        Self {
            name,
            provider,
            signer,
            cwk,
            verifier: Box::new(|_| true),
            group: None,
            policy,
            epochs: VecDeque::new(),
            send_epoch: None,
            pending_switch: None,
            counter: MonotonicCounter::default(),
            enc_cache: None,
            dec_cache: HashMap::new(),
        }
    }

    pub fn is_active(&self) -> bool {
        self.group.as_ref().is_some_and(|g| g.is_active())
    }

    pub fn epoch(&self) -> Option<u64> {
        self.group.as_ref().map(|g| g.epoch().as_u64())
    }

    pub fn leaf(&self) -> Option<u32> {
        self.group.as_ref().map(|g| g.own_leaf_index().u32())
    }

    /// Эпоха, ключом которой сейчас шифруются исходящие кадры.
    pub fn send_epoch(&self) -> Option<u64> {
        self.send_epoch
    }

    pub fn group_id(&self) -> Option<Vec<u8>> {
        self.group
            .as_ref()
            .map(|g| g.group_id().as_slice().to_vec())
    }

    /// Индекс листа участника по имени (сервер знает состав — это метаданные).
    pub fn leaf_of(&self, name: &str) -> Option<u32> {
        let g = self.group.as_ref()?;
        g.members()
            .find(|m| {
                BasicCredential::try_from(m.credential.clone())
                    .ok()
                    .and_then(|c| DeviceCert::from_bytes(c.identity()).ok())
                    .is_some_and(|cert| cert.device_name == name)
            })
            .map(|m| m.index.u32())
    }

    pub fn member_count(&self) -> usize {
        self.group
            .as_ref()
            .map(|g| g.members().count())
            .unwrap_or(0)
    }

    /// Первый вошедший создаёт группу. Возвращает GroupInfo для сервера.
    pub fn create_room(&mut self, server: &ServerSender, now: u64) -> Result<Vec<u8>, RoomError> {
        let ext = Extensions::single(Extension::ExternalSenders(vec![server.external_sender()]))
            .map_err(mls)?;
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(MLS_CS)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .with_group_context_extensions(ext)
            .build();
        let g = MlsGroup::new(&self.provider, &self.signer, &cfg, self.cwk.clone()).map_err(mls)?;
        self.group = Some(g);
        self.on_new_epoch(now, true)?;
        self.group_info()
    }

    /// Первый вошедший создаёт группу без внешнего отправителя: сервер NEXUS не участвует в MLS
    /// (удаление коммитит назначенный сервером участник, см. 08-decisions §8). Возвращает GroupInfo.
    pub fn create_group(&mut self, now: u64) -> Result<Vec<u8>, RoomError> {
        let cfg = MlsGroupCreateConfig::builder()
            .ciphersuite(MLS_CS)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .build();
        let g = MlsGroup::new(&self.provider, &self.signer, &cfg, self.cwk.clone()).map_err(mls)?;
        self.group = Some(g);
        self.on_new_epoch(now, true)?;
        self.group_info()
    }

    /// Ключ устройства из собственного сертификата.
    pub fn device_key(&self) -> Option<[u8; 32]> {
        BasicCredential::try_from(self.cwk.credential.clone())
            .ok()
            .and_then(|c| DeviceCert::from_bytes(c.identity()).ok())
            .map(|c| c.device_key)
    }

    /// Лист участника по ключу устройства из его сертификата (сервер называет удаляемого так).
    pub fn leaf_of_device(&self, device_key: &[u8]) -> Option<u32> {
        let g = self.group.as_ref()?;
        g.members()
            .find(|m| {
                BasicCredential::try_from(m.credential.clone())
                    .ok()
                    .and_then(|c| DeviceCert::from_bytes(c.identity()).ok())
                    .is_some_and(|cert| cert.device_key.as_slice() == device_key)
            })
            .map(|m| m.index.u32())
    }

    /// Назначенный сервером участник удаляет ушедшего. Применяется только после подтверждения
    /// сервером ([`Member::confirm_commit`]), при отказе — [`Member::reject_commit`].
    /// Возвращает Commit и GroupInfo новой эпохи (для следующих входящих).
    pub fn commit_remove(&mut self, leaf: u32) -> Result<(Vec<u8>, Vec<u8>), RoomError> {
        let g = self.group.as_mut().ok_or(RoomError::NoGroup)?;
        let (commit, _, gi) = g
            .remove_members(&self.provider, &self.signer, &[LeafNodeIndex::new(leaf)])
            .map_err(mls)?;
        let gi = gi.ok_or_else(|| RoomError::Mls("no group info in commit".into()))?;
        Ok((
            commit.tls_serialize_detached().map_err(mls)?,
            MlsMessageOut::from(gi)
                .tls_serialize_detached()
                .map_err(mls)?,
        ))
    }

    /// Свежая GroupInfo (с деревом) — сервер раздаёт её тем, кто входит.
    pub fn group_info(&self) -> Result<Vec<u8>, RoomError> {
        let g = self.group.as_ref().ok_or(RoomError::NoGroup)?;
        g.export_group_info(self.provider.crypto(), &self.signer, true)
            .map_err(mls)?
            .tls_serialize_detached()
            .map_err(mls)
    }

    /// Вход по External Commit. Возвращает Commit для сервера; группа становится текущей сразу,
    /// но если сервер Commit отклонит, нужно вызвать [`Member::abort_join`] и повторить.
    pub fn join_external(&mut self, group_info: &[u8], now: u64) -> Result<Vec<u8>, RoomError> {
        let gi = match MlsMessageIn::tls_deserialize_exact(group_info)
            .map_err(mls)?
            .extract()
        {
            MlsMessageBodyIn::GroupInfo(gi) => gi,
            _ => return Err(RoomError::Mls("not a group info".into())),
        };
        let (group, bundle) = MlsGroup::external_commit_builder()
            .with_config(join_config())
            .build_group(&self.provider, gi, self.cwk.clone())
            .map_err(mls)?
            .load_psks(self.provider.storage())
            .map_err(mls)?
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                &self.signer,
                |_| true,
            )
            .map_err(mls)?
            .finalize(&self.provider)
            .map_err(mls)?;
        let (commit, _, _) = bundle.into_contents();
        // Новый участник проверяет всех, кто уже в комнате (себя — не нужно).
        let own = group.own_leaf_index();
        for m in group.members().filter(|m| m.index != own) {
            validate_member(&m.credential, &m.signature_key, &self.verifier)?;
        }
        self.group = Some(group);
        self.on_new_epoch(now, true)?;
        commit.tls_serialize_detached().map_err(mls)
    }

    pub fn abort_join(&mut self) {
        self.group = None;
        self.epochs.clear();
        self.send_epoch = None;
        self.pending_switch = None;
        self.enc_cache = None;
        self.dec_cache.clear();
    }

    /// Входящее сообщение MLS от сервера: Commit (применяется) или внешнее предложение (сохраняется).
    pub fn handle(&mut self, bytes: &[u8], now: u64) -> Result<(), RoomError> {
        let g = self.group.as_mut().ok_or(RoomError::NoGroup)?;
        let msg = MlsMessageIn::tls_deserialize_exact(bytes).map_err(mls)?;
        let pm = msg.try_into_protocol_message().map_err(mls)?;
        let processed = g.process_message(&self.provider, pm).map_err(mls)?;
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(c) => {
                // Проверка новых участников ДО применения: добавленные предложениями и вошедшие
                // через External Commit (лист пути обновления).
                for add in c.add_proposals() {
                    let leaf = add.add_proposal().key_package().leaf_node();
                    validate_member(
                        leaf.credential(),
                        leaf.signature_key().as_slice(),
                        &self.verifier,
                    )?;
                }
                if let Some(leaf) = c.update_path_leaf_node() {
                    validate_member(
                        leaf.credential(),
                        leaf.signature_key().as_slice(),
                        &self.verifier,
                    )?;
                }
                g.merge_staged_commit(&self.provider, *c).map_err(mls)?;
                if g.is_active() {
                    self.on_new_epoch(now, false)?;
                } else {
                    // Нас удалили: стираем все ключи медиа.
                    self.epochs.clear();
                    self.send_epoch = None;
                    self.enc_cache = None;
                    self.dec_cache.clear();
                }
            }
            ProcessedMessageContent::ProposalMessage(p) => {
                g.store_pending_proposal(self.provider.storage(), *p)
                    .map_err(mls)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Коммит сохранённых предложений (назначенный сервером участник). Применяется только после
    /// подтверждения сервером ([`Member::confirm_commit`]).
    pub fn commit_pending(&mut self) -> Result<Vec<u8>, RoomError> {
        let g = self.group.as_mut().ok_or(RoomError::NoGroup)?;
        let (commit, _, _) = g
            .commit_to_pending_proposals(&self.provider, &self.signer)
            .map_err(mls)?;
        commit.tls_serialize_detached().map_err(mls)
    }

    pub fn confirm_commit(&mut self, now: u64) -> Result<(), RoomError> {
        let g = self.group.as_mut().ok_or(RoomError::NoGroup)?;
        g.merge_pending_commit(&self.provider).map_err(mls)?;
        self.on_new_epoch(now, false)
    }

    pub fn reject_commit(&mut self) -> Result<(), RoomError> {
        let g = self.group.as_mut().ok_or(RoomError::NoGroup)?;
        g.clear_pending_commit(self.provider.storage())
            .map_err(mls)?;
        g.clear_pending_proposals(self.provider.storage())
            .map_err(mls)
    }

    fn on_new_epoch(&mut self, now: u64, immediate: bool) -> Result<(), RoomError> {
        let g = self.group.as_ref().ok_or(RoomError::NoGroup)?;
        let epoch = g.epoch().as_u64();
        let base = g
            .export_secret(
                self.provider.crypto(),
                SFRAME_EXPORTER_LABEL,
                b"",
                SFRAME_CS.key_len(),
            )
            .map_err(mls)?;
        self.epochs.push_back(EpochKeys {
            epoch,
            base,
            retired_at: None,
        });
        if immediate || self.send_epoch.is_none() || self.policy.switch_delay_ms == 0 {
            self.switch_to(epoch, now);
        } else {
            // Новый Commit не откладывает уже назначенное переключение (иначе при частой смене
            // участников отправитель надолго застрял бы на старом ключе) — меняется только целевая эпоха.
            let at = self
                .pending_switch
                .map_or(now + self.policy.switch_delay_ms, |(_, at)| at);
            self.pending_switch = Some((epoch, at));
        }
        Ok(())
    }

    fn switch_to(&mut self, epoch: u64, now: u64) {
        for e in self.epochs.iter_mut() {
            if e.epoch < epoch && e.retired_at.is_none() {
                e.retired_at = Some(now);
            }
        }
        self.send_epoch = Some(epoch);
        self.pending_switch = None;
        self.enc_cache = None;
    }

    /// Время идёт: переключение ключа отправки и стирание старых эпох.
    pub fn tick(&mut self, now: u64) {
        if let Some((e, at)) = self.pending_switch
            && now >= at
        {
            // Срок хранения старого ключа считаем от запланированного момента переключения.
            self.switch_to(e, at);
        }
        let grace = self.policy.grace_ms;
        let before = self.epochs.len();
        self.epochs
            .retain(|e| e.retired_at.is_none_or(|t| now < t + grace));
        if self.epochs.len() != before {
            let keep: Vec<u64> = self.epochs.iter().map(|e| e.epoch & 0xff).collect();
            let br = bit_range();
            self.dec_cache
                .retain(|kid, _| keep.contains(&MlsKeyId::from_key_id(*kid, br).epoch_lsb()));
        }
    }

    /// Шифрует кадр медиа (SFrame) ключом текущей эпохи отправки.
    pub fn encrypt(&mut self, payload: &[u8], now: u64) -> Result<Vec<u8>, RoomError> {
        self.tick(now);
        let epoch = self.send_epoch.ok_or(RoomError::NoGroup)?;
        let leaf = self.leaf().ok_or(RoomError::NoGroup)?;
        if self.enc_cache.as_ref().is_none_or(|(e, _)| *e != epoch) {
            let base = &self
                .epochs
                .iter()
                .find(|e| e.epoch == epoch)
                .ok_or(RoomError::NoKey(epoch))?
                .base;
            let kid = MlsKeyId::try_new(0u64, epoch, leaf as u64, bit_range()).map_err(sf)?;
            self.enc_cache = Some((
                epoch,
                EncryptionKey::derive_from(SFRAME_CS, kid, base).map_err(sf)?,
            ));
        }
        let key = &self.enc_cache.as_ref().unwrap().1;
        let frame = MediaFrameView::try_new(&mut self.counter, payload).map_err(sf)?;
        let mut out = Vec::new();
        frame.encrypt_into(key, &mut out).map_err(sf)?;
        Ok(out)
    }

    /// Расшифровывает кадр любого участника текущей или недавней эпохи.
    pub fn decrypt(&mut self, data: &[u8], now: u64) -> Result<Vec<u8>, RoomError> {
        self.tick(now);
        let ef = EncryptedFrameView::try_new(data).map_err(sf)?;
        let kid = ef.header().key_id();
        if !self.dec_cache.contains_key(&kid) {
            let mk = MlsKeyId::from_key_id(kid, bit_range());
            let lsb = mk.epoch_lsb();
            // Эпоха по младшим 8 битам: берём самую новую подходящую из хранимых.
            let base = self
                .epochs
                .iter()
                .rev()
                .find(|e| e.epoch & 0xff == lsb)
                .ok_or(RoomError::NoKey(lsb))?
                .base
                .clone();
            self.dec_cache.insert(
                kid,
                DecryptionKey::derive_from(SFRAME_CS, kid, base).map_err(sf)?,
            );
        }
        let mut out = Vec::new();
        let plain = ef.decrypt_into(&self.dec_cache, &mut out).map_err(sf)?;
        Ok(plain.payload().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Комната на 32 устройства по схеме сервера (5b-2): создание без внешнего отправителя,
    /// входы по External Commit, удаление назначенным участником. GroupInfo и Commit должны
    /// помещаться в кадр протокола (60 КиБ с запасом).
    #[test]
    fn server_driven_room_of_32_fits_protocol_frame() {
        let mut ms: Vec<Member> = (0..32)
            .map(|i| Member::new(&format!("d{i}"), KeyPolicy::default()))
            .collect();
        let mut gi = ms[0].create_group(0).unwrap();
        let (mut max_gi, mut max_commit) = (gi.len(), 0);
        for i in 1..32 {
            let commit = ms[i].join_external(&gi, i as u64).unwrap();
            max_commit = max_commit.max(commit.len());
            for m in ms.iter_mut().take(i) {
                m.handle(&commit, i as u64).unwrap();
            }
            gi = ms[i].group_info().unwrap();
            max_gi = max_gi.max(gi.len());
        }
        let key = ms[5].device_key().unwrap();
        let leaf = ms[0].leaf_of_device(&key).unwrap();
        let (commit, gi2) = ms[0].commit_remove(leaf).unwrap();
        ms[0].confirm_commit(100).unwrap();
        for (j, m) in ms.iter_mut().enumerate().skip(1) {
            if j != 5 {
                m.handle(&commit, 100).unwrap();
            }
        }
        assert_eq!(ms[0].member_count(), 31);
        assert_eq!(ms[1].epoch(), ms[0].epoch());
        println!(
            "32 members: group_info max {max_gi} B, join commit max {max_commit} B, remove commit {} B, gi after remove {} B",
            commit.len(),
            gi2.len()
        );
        assert!(max_gi < 60 * 1024 && max_commit < 60 * 1024);
    }

    fn now() -> u64 {
        1_000
    }

    /// Создатель + вход по External Commit + обмен кадрами.
    fn two() -> (ServerSender, Member, Member, Vec<u8>) {
        let server = ServerSender::new();
        let mut a = Member::new("alice", KeyPolicy::default());
        let gi = a.create_room(&server, now()).unwrap();
        let mut b = Member::new("bob", KeyPolicy::default());
        let commit = b.join_external(&gi, now()).unwrap();
        a.handle(&commit, now()).unwrap();
        (server, a, b, commit)
    }

    #[test]
    fn join_and_exchange_media() {
        let (_s, mut a, mut b, _) = two();
        assert_eq!(a.epoch(), b.epoch());
        // Alice ещё шифрует ключом прошлой эпохи (switch_delay), Bob его не знает:
        // это осознанно — новый участник не слышит голос до своего входа.
        let f = b.encrypt(b"hello", now()).unwrap();
        assert_eq!(a.decrypt(&f, now()).unwrap(), b"hello");
        let later = now() + 1000;
        let f = a.encrypt(b"hi bob", later).unwrap();
        assert_eq!(b.decrypt(&f, later).unwrap(), b"hi bob");
    }

    #[test]
    fn joiner_cannot_decrypt_earlier_epoch() {
        let server = ServerSender::new();
        let mut a = Member::new("alice", KeyPolicy::default());
        let gi = a.create_room(&server, now()).unwrap();
        let old = a.encrypt(b"before bob", now()).unwrap();
        let mut b = Member::new("bob", KeyPolicy::default());
        let commit = b.join_external(&gi, now()).unwrap();
        a.handle(&commit, now()).unwrap();
        assert!(b.decrypt(&old, now()).is_err());
    }

    #[test]
    fn removed_member_cannot_decrypt_after_switch() {
        let (server, mut a, mut b, _) = two();
        let mut c = Member::new("carol", KeyPolicy::default());
        let commit = c.join_external(&a.group_info().unwrap(), now()).unwrap();
        a.handle(&commit, now()).unwrap();
        b.handle(&commit, now()).unwrap();

        // Сервер предлагает удалить Bob, Alice коммитит.
        let leaf = a.leaf_of("bob").unwrap();
        let prop = server.propose_remove(&a.group_id().unwrap(), a.epoch().unwrap(), leaf);
        a.handle(&prop, now()).unwrap();
        c.handle(&prop, now()).unwrap();
        b.handle(&prop, now()).unwrap();
        let commit = a.commit_pending().unwrap();
        a.confirm_commit(now()).unwrap();
        c.handle(&commit, now()).unwrap();
        b.handle(&commit, now()).unwrap();
        assert!(!b.is_active());

        let t = now() + a.policy.switch_delay_ms + 1;
        let f = a.encrypt(b"secret", t).unwrap();
        assert_eq!(c.decrypt(&f, t).unwrap(), b"secret");
        assert!(
            b.decrypt(&f, t).is_err(),
            "removed member decrypted a frame of the new epoch"
        );
    }

    #[test]
    fn old_epoch_keys_are_erased_after_grace() {
        let (_s, mut a, mut b, _) = two();
        let t0 = now();
        let old = a.encrypt(b"x", t0).unwrap(); // старая эпоха (switch_delay)
        // Bob — новый участник, старую эпоху не знает; проверяем стирание у Alice самой себе:
        let t1 = t0 + a.policy.switch_delay_ms + a.policy.grace_ms + 10;
        a.tick(t1);
        assert!(a.decrypt(&old, t1).is_err());
        let _ = b.encrypt(b"y", t1).unwrap();
    }

    fn account(b: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[b; 32])
    }

    fn real(acc: &ed25519_dalek::SigningKey, name: &str) -> Member {
        let signer = new_mls_signer();
        let cert = DeviceCert::issue(acc, [7; 32], signer.public().to_vec(), name, 0);
        Member::with_cert(signer, cert, KeyPolicy::default()).unwrap()
    }

    #[test]
    fn forged_certificate_is_rejected_by_room() {
        let server = ServerSender::new();
        let mut alice = real(&account(1), "alice");
        let gi = alice.create_room(&server, now()).unwrap();
        // Злоумышленник подписал сертификат своим ключом, но вписал ключ аккаунта жертвы.
        let signer = new_mls_signer();
        let mut cert =
            DeviceCert::issue(&account(66), [7; 32], signer.public().to_vec(), "victim", 0);
        cert.account_key = account(2).verifying_key().to_bytes();
        let mut evil = Member::with_raw_credential(signer, cert.to_bytes(), "victim");
        let commit = evil.join_external(&gi, now()).unwrap();
        let before = alice.epoch();
        assert!(matches!(
            alice.handle(&commit, now()),
            Err(RoomError::Untrusted(_))
        ));
        assert_eq!(
            alice.epoch(),
            before,
            "commit with a forged member must not be applied"
        );
    }

    #[test]
    fn stolen_certificate_with_other_mls_key_is_rejected() {
        let server = ServerSender::new();
        let mut alice = real(&account(1), "alice");
        let gi = alice.create_room(&server, now()).unwrap();
        // Настоящий сертификат Боба, но ключ MLS — чужой (у вора нет ключа Боба).
        let bob_signer = new_mls_signer();
        let bob_cert =
            DeviceCert::issue(&account(2), [8; 32], bob_signer.public().to_vec(), "bob", 0);
        let mut thief = Member::with_raw_credential(new_mls_signer(), bob_cert.to_bytes(), "bob");
        let commit = thief.join_external(&gi, now()).unwrap();
        assert!(matches!(
            alice.handle(&commit, now()),
            Err(RoomError::Untrusted(_))
        ));
        // Свой сертификат для чужого ключа нельзя даже использовать локально.
        assert!(Member::with_cert(new_mls_signer(), bob_cert, KeyPolicy::default()).is_err());
    }

    #[test]
    fn unknown_account_is_rejected_by_verifier() {
        let server = ServerSender::new();
        let mut alice = real(&account(1), "alice");
        let known = [
            account(1).verifying_key().to_bytes(),
            account(2).verifying_key().to_bytes(),
        ];
        alice.set_account_verifier(Box::new(move |c| known.contains(&c.account_key)));
        let gi = alice.create_room(&server, now()).unwrap();
        let mut carol = real(&account(3), "carol");
        let commit = carol.join_external(&gi, now()).unwrap();
        assert!(matches!(
            alice.handle(&commit, now()),
            Err(RoomError::Untrusted(_))
        ));
        // Известный аккаунт проходит.
        let mut bob = real(&account(2), "bob");
        let commit = bob.join_external(&gi, now()).unwrap();
        alice.handle(&commit, now()).unwrap();
        assert_eq!(alice.member_count(), 2);
        assert_eq!(alice.leaf_of("bob"), bob.leaf());
    }

    #[test]
    fn joiner_refuses_room_with_untrusted_member() {
        let server = ServerSender::new();
        let mut fake =
            Member::with_raw_credential(new_mls_signer(), b"just a name".to_vec(), "fake");
        let gi = fake.create_room(&server, now()).unwrap();
        let mut bob = real(&account(2), "bob");
        assert!(matches!(
            bob.join_external(&gi, now()),
            Err(RoomError::Untrusted(_))
        ));
    }
}
