//! Протокол signaling NEXUS: сообщения клиент ↔ сервер (protobuf, prost).
//!
//! Транспорт: TLS 1.3 → WebSocket, один бинарный кадр = одно сообщение.
//! Схема описана derive-макросами prost (внешний `protoc` не нужен); номера полей менять нельзя,
//! только добавлять новые. Несовместимые изменения — новая `PROTOCOL_VERSION`.
//!
//! Порядок подключения:
//! 1. `Hello` → `HelloOk` (проверка версии протокола);
//! 2. без сессии: `RegisterStart` → `RegisterStarted` (ссылка на бота) → `RegisterVerifyCode` → `Ok`
//!    → `RegisterComplete` → `Session`; или `Login` → `Session`;
//! 3. `Resume{token}` → `Challenge{nonce}` → `Prove{signature}` → `Authenticated`.
//!    Подпись: Ed25519 ключом устройства над `"nexus-auth-v1" || nonce`.

use prost::{Message, Oneof};

pub use prost;

pub const PROTOCOL_VERSION: u32 = 1;
/// Максимальный размер одного сообщения signaling (вложения идут отдельно по HTTPS).
pub const MAX_FRAME_BYTES: usize = 64 * 1024;

#[derive(Clone, PartialEq, Message)]
pub struct ClientMsg {
    /// Идентификатор запроса; ответ сервера несёт тот же `request_id`.
    #[prost(uint64, tag = "1")]
    pub request_id: u64,
    #[prost(
        oneof = "client_msg::Body",
        tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62"
    )]
    pub body: Option<client_msg::Body>,
}

pub mod client_msg {
    use super::*;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Body {
        #[prost(message, tag = "10")]
        Hello(Hello),
        #[prost(message, tag = "11")]
        RegisterStart(RegisterStart),
        #[prost(message, tag = "12")]
        RegisterVerifyCode(RegisterVerifyCode),
        #[prost(message, tag = "13")]
        RegisterComplete(RegisterComplete),
        #[prost(message, tag = "14")]
        Login(Login),
        #[prost(message, tag = "15")]
        Resume(Resume),
        #[prost(message, tag = "16")]
        Prove(Prove),
        #[prost(message, tag = "17")]
        ResetPassword(ResetPassword),
        #[prost(message, tag = "18")]
        Logout(Empty),
        #[prost(message, tag = "19")]
        RevokeAllSessions(Empty),
        #[prost(message, tag = "20")]
        Ping(Empty),
        /// Опубликовать сертификат своего устройства (после регистрации или ввода фразы).
        #[prost(message, tag = "21")]
        PublishDeviceCert(DeviceCertMsg),
        /// Новое устройство просит подключения (запрос — открытые ключи, см. nexus-crypto::link).
        #[prost(message, tag = "22")]
        SubmitLinkRequest(LinkRequestMsg),
        #[prost(message, tag = "23")]
        ListLinkRequests(Empty),
        #[prost(message, tag = "24")]
        ApproveLink(ApproveLink),
        #[prost(message, tag = "25")]
        RejectLink(DeviceRef),
        #[prost(message, tag = "26")]
        TakeLinkApproval(Empty),
        #[prost(message, tag = "27")]
        GetAccountCerts(AccountRef),
        #[prost(message, tag = "28")]
        CreateRoom(CreateRoom),
        #[prost(message, tag = "29")]
        ListRooms(Empty),
        #[prost(message, tag = "30")]
        JoinRoom(JoinRoom),
        #[prost(message, tag = "31")]
        LeaveRoom(Empty),
        #[prost(message, tag = "32")]
        UpdateRoom(UpdateRoom),
        #[prost(message, tag = "33")]
        TransferRoom(TransferRoom),
        #[prost(message, tag = "34")]
        DeleteRoom(RoomRef),
        /// Ответ на событие `MlsCreate`: первый в комнате создал группу MLS.
        #[prost(message, tag = "35")]
        MlsGroupCreated(MlsGroupCreated),
        /// Commit (вход по External Commit или удаление ушедшего) и новая GroupInfo.
        #[prost(message, tag = "36")]
        MlsCommit(MlsCommit),
        /// SDP-предложение медиасоединения с SFU (после входа в комнату). Ответ — `MediaAnswer`.
        #[prost(message, tag = "37")]
        MediaOffer(Sdp),
        /// Чат комнаты (этап 6a): шифртекст E2EE, сервер не читает. Ответ — `RoomMessageSent`.
        #[prost(message, tag = "38")]
        SendRoomMessage(SendRoomMessage),
        /// Правка своего сообщения (новый шифртекст). Ответ — `Ok`.
        #[prost(message, tag = "39")]
        EditRoomMessage(EditRoomMessage),
        /// Удалить у всех: автор, владелец комнаты, модератор, администратор. Ответ — `Ok`.
        #[prost(message, tag = "40")]
        DeleteRoomMessage(MessageRef),
        /// История чата за 24 ч, страницами. Ответ — `RoomMessages`.
        #[prost(message, tag = "41")]
        RoomHistory(RoomHistory),
        /// Служебные E2EE-данные участникам комнаты без хранения (например, ключи истории
        /// чата новичку). Ответ — `Ok`.
        #[prost(message, tag = "42")]
        RoomSignal(RoomSignal),
        /// Действие модерации (этап 6b). Ответ — `Ok`.
        #[prost(message, tag = "43")]
        Moderate(Moderate),
        /// Друзья (этап 7a). Найти пользователя по имени. Ответ — `Users`.
        #[prost(message, tag = "44")]
        FindUser(FindUser),
        /// Имена и статусы по номерам (например, участников комнаты). Ответ — `Users`.
        #[prost(message, tag = "45")]
        LookupUsers(LookupUsers),
        /// Заявка, ответ на заявку, удаление из друзей, блокировка. Ответ — `Ok`.
        #[prost(message, tag = "46")]
        FriendAction(FriendAction),
        /// Друзья, заявки, блокировки и свои настройки. Ответ — `SocialList`.
        #[prost(message, tag = "47")]
        ListSocial(Empty),
        #[prost(message, tag = "48")]
        SetStatus(SetStatus),
        #[prost(message, tag = "49")]
        SetDmPrivacy(SetDmPrivacy),
        /// Личные сообщения (этап 7b). Выложить KeyPackage своего устройства. Ответ — `KeyPackageCount`.
        #[prost(message, tag = "50")]
        UploadKeyPackages(UploadKeyPackages),
        /// По KeyPackage на каждое доверенное устройство аккаунтов. Ответ — `KeyPackages`.
        #[prost(message, tag = "51")]
        ClaimKeyPackages(ClaimKeyPackages),
        /// Транспортное сообщение MLS собеседнику (сообщение, Commit, Welcome). Ответ — `DmSent`.
        #[prost(message, tag = "52")]
        DmSend(DmSend),
        /// Неполученное этим устройством. Ответ — `DmBatch`.
        #[prost(message, tag = "53")]
        DmFetch(DmFetch),
        /// Подтвердить получение (сервер удалит из очереди). Ответ — `Ok`.
        #[prost(message, tag = "54")]
        DmAck(DmAck),
        /// Копии в свой архив (зашифрованы ключом AAK). Ответ — `Ok`.
        #[prost(message, tag = "55")]
        ArchivePut(ArchiveEntries),
        /// Страница своего архива. Ответ — `ArchiveEntries`.
        #[prost(message, tag = "56")]
        ArchiveFetch(ArchiveFetch),
        /// Удалить сообщение: у всех (только отправитель) или у себя. Ответ — `Ok`.
        #[prost(message, tag = "57")]
        DmDelete(DmDelete),
        /// Вложения: начать загрузку зашифрованного файла. Ответ — `BlobStarted`.
        #[prost(message, tag = "58")]
        BlobBegin(BlobBegin),
        /// Следующая часть (по порядку, до `chunk_size`). Ответ — `BlobProgress`.
        #[prost(message, tag = "59")]
        BlobChunk(BlobChunk),
        /// Завершить загрузку. Ответ — `Ok`.
        #[prost(message, tag = "60")]
        BlobFinish(BlobRef),
        /// Часть готового вложения. Ответ — `BlobData`.
        #[prost(message, tag = "61")]
        BlobGet(BlobGet),
        /// Удалить своё вложение. Ответ — `Ok`.
        #[prost(message, tag = "62")]
        BlobDelete(BlobRef),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct ServerMsg {
    #[prost(uint64, tag = "1")]
    pub request_id: u64,
    #[prost(
        oneof = "server_msg::Body",
        tags = "10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36"
    )]
    pub body: Option<server_msg::Body>,
}

pub mod server_msg {
    use super::*;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Body {
        #[prost(message, tag = "10")]
        HelloOk(HelloOk),
        #[prost(message, tag = "11")]
        Error(Error),
        #[prost(message, tag = "12")]
        Ok(Empty),
        #[prost(message, tag = "13")]
        RegisterStarted(RegisterStarted),
        #[prost(message, tag = "14")]
        Session(Session),
        #[prost(message, tag = "15")]
        Challenge(Challenge),
        #[prost(message, tag = "16")]
        Authenticated(Authenticated),
        #[prost(message, tag = "17")]
        Pong(Empty),
        #[prost(message, tag = "18")]
        LinkRequests(LinkRequests),
        /// Ответ старого устройства (пустой `approval` — ещё не одобрено).
        #[prost(message, tag = "19")]
        LinkApproval(LinkApprovalMsg),
        #[prost(message, tag = "20")]
        AccountCerts(AccountCerts),
        #[prost(message, tag = "21")]
        RoomCreated(RoomRef),
        #[prost(message, tag = "22")]
        Rooms(Rooms),
        /// Событие от сервера (`request_id` = 0).
        #[prost(message, tag = "23")]
        Event(Event),
        #[prost(message, tag = "24")]
        MediaAnswer(Sdp),
        #[prost(message, tag = "25")]
        RoomMessageSent(RoomMessageSent),
        #[prost(message, tag = "26")]
        RoomMessages(RoomMessages),
        #[prost(message, tag = "27")]
        Users(Users),
        #[prost(message, tag = "28")]
        SocialList(SocialList),
        #[prost(message, tag = "29")]
        KeyPackageCount(KeyPackageCount),
        #[prost(message, tag = "30")]
        KeyPackages(KeyPackages),
        #[prost(message, tag = "31")]
        DmSent(DmSent),
        #[prost(message, tag = "32")]
        DmBatch(DmBatch),
        #[prost(message, tag = "33")]
        ArchiveEntries(ArchiveEntries),
        #[prost(message, tag = "34")]
        BlobStarted(BlobStarted),
        #[prost(message, tag = "35")]
        BlobProgress(BlobProgress),
        #[prost(message, tag = "36")]
        BlobData(BlobData),
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct CreateRoom {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(bool, tag = "2")]
    pub private: bool,
    /// Пароль приватной комнаты (только пропуск на сервере, не ключ шифрования).
    #[prost(string, tag = "3")]
    pub password: String,
    #[prost(bool, tag = "4")]
    pub persistent: bool,
    /// Раздел и порядок задают только администраторы; у обычных пользователей игнорируются.
    #[prost(string, tag = "5")]
    pub category: String,
    #[prost(int32, tag = "6")]
    pub position: i32,
    /// Лимит участников, 0 — без лимита.
    #[prost(uint32, tag = "7")]
    pub max_members: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct JoinRoom {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
    #[prost(string, tag = "2")]
    pub password: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct UpdateRoom {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
    #[prost(string, optional, tag = "2")]
    pub name: Option<String>,
    #[prost(bool, optional, tag = "3")]
    pub private: Option<bool>,
    #[prost(string, optional, tag = "4")]
    pub password: Option<String>,
    /// Только администраторы.
    #[prost(string, optional, tag = "5")]
    pub category: Option<String>,
    /// Только администраторы.
    #[prost(int32, optional, tag = "6")]
    pub position: Option<i32>,
    #[prost(uint32, optional, tag = "7")]
    pub max_members: Option<u32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TransferRoom {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
    #[prost(int64, tag = "2")]
    pub new_owner_id: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct RoomRef {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct RoomInfo {
    #[prost(int64, tag = "1")]
    pub id: i64,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(bool, tag = "3")]
    pub private: bool,
    #[prost(bool, tag = "4")]
    pub persistent: bool,
    /// Для приватной комнаты снаружи — не передаётся (0 / пусто, `details_hidden`).
    #[prost(int64, tag = "5")]
    pub owner_id: i64,
    #[prost(int64, repeated, tag = "6")]
    pub members: Vec<i64>,
    #[prost(bool, tag = "7")]
    pub details_hidden: bool,
    #[prost(string, tag = "8")]
    pub category: String,
    #[prost(int32, tag = "9")]
    pub position: i32,
    #[prost(uint32, tag = "10")]
    pub max_members: u32,
    /// Сколько человек внутри (видно и для приватной комнаты, как в привычном списке каналов).
    #[prost(uint32, tag = "11")]
    pub member_count: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct Rooms {
    #[prost(message, repeated, tag = "1")]
    pub rooms: Vec<RoomInfo>,
    /// Пользователей в сети / всего зарегистрировано (счётчик «6 / 32»).
    #[prost(uint32, tag = "2")]
    pub online: u32,
    #[prost(uint32, tag = "3")]
    pub accounts: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct MemberEvent {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
    #[prost(int64, tag = "2")]
    pub account_id: i64,
    #[prost(int64, tag = "3")]
    pub device_id: i64,
}

/// Delivery Service MLS (этап 5b-2). Сервер не участвует в группе и не видит ключей: он только
/// упорядочивает операции состава (по одной на комнату) и пересылает Commit-ы.
#[derive(Clone, PartialEq, Message)]
pub struct MlsGroupCreated {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
    #[prost(bytes = "vec", tag = "2")]
    pub group_info: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct MlsCommit {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
    /// Эпоха, в которой сделан Commit (сервер принимает только текущую).
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub commit: Vec<u8>,
    /// GroupInfo после Commit-а — для следующих входящих.
    #[prost(bytes = "vec", tag = "4")]
    pub group_info: Vec<u8>,
}

/// Войти в группу по External Commit.
#[derive(Clone, PartialEq, Message)]
pub struct MlsJoin {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub group_info: Vec<u8>,
}

/// Назначенному участнику: удалить из группы ушедшее устройство.
#[derive(Clone, PartialEq, Message)]
pub struct MlsRemove {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
    #[prost(int64, tag = "3")]
    pub device_id: i64,
    /// Ключ устройства (как в его сертификате) — по нему клиент находит лист MLS.
    #[prost(bytes = "vec", tag = "4")]
    pub device_key: Vec<u8>,
}

/// Принятый сервером Commit — применить всем, кроме автора.
#[derive(Clone, PartialEq, Message)]
pub struct MlsCommitted {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub commit: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SendRoomMessage {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
    /// Эпоха MLS, ключом которой зашифровано сообщение.
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct EditRoomMessage {
    #[prost(int64, tag = "1")]
    pub message_id: i64,
    #[prost(uint64, tag = "2")]
    pub epoch: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub ciphertext: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct MessageRef {
    #[prost(int64, tag = "1")]
    pub message_id: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct RoomHistory {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
    /// Сообщения с id меньше этого (0 — самые последние).
    #[prost(int64, tag = "2")]
    pub before_id: i64,
    /// До 100.
    #[prost(uint32, tag = "3")]
    pub limit: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct RoomMessageSent {
    #[prost(int64, tag = "1")]
    pub message_id: i64,
    #[prost(int64, tag = "2")]
    pub created_at: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct RoomMessage {
    #[prost(int64, tag = "1")]
    pub id: i64,
    #[prost(int64, tag = "2")]
    pub room_id: i64,
    #[prost(int64, tag = "3")]
    pub sender_account: i64,
    #[prost(int64, tag = "4")]
    pub sender_device: i64,
    #[prost(uint64, tag = "5")]
    pub epoch: u64,
    #[prost(bytes = "vec", tag = "6")]
    pub ciphertext: Vec<u8>,
    #[prost(int64, tag = "7")]
    pub created_at: i64,
    /// 0 — не правилось.
    #[prost(int64, tag = "8")]
    pub edited_at: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct RoomMessages {
    #[prost(message, repeated, tag = "1")]
    pub messages: Vec<RoomMessage>,
}

#[derive(Clone, PartialEq, Message)]
pub struct RoomSignal {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
    /// Кому (устройство в этой комнате); 0 — всем в комнате, кроме себя.
    #[prost(int64, tag = "2")]
    pub to_device: i64,
    #[prost(bytes = "vec", tag = "3")]
    pub data: Vec<u8>,
    /// Заполняет сервер в событии.
    #[prost(int64, tag = "4")]
    pub from_device: i64,
    #[prost(int64, tag = "5")]
    pub from_account: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct FindUser {
    #[prost(string, tag = "1")]
    pub username: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct LookupUsers {
    /// До 200.
    #[prost(int64, repeated, tag = "1")]
    pub ids: Vec<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum FriendOp {
    Unspecified = 0,
    Request = 1,
    Accept = 2,
    Decline = 3,
    /// Отозвать свою заявку.
    Cancel = 4,
    Remove = 5,
    Block = 6,
    Unblock = 7,
}

#[derive(Clone, PartialEq, Message)]
pub struct FriendAction {
    #[prost(enumeration = "FriendOp", tag = "1")]
    pub op: i32,
    #[prost(int64, tag = "2")]
    pub account_id: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct SetStatus {
    /// "online" | "away" | "dnd" | "invisible"
    #[prost(string, tag = "1")]
    pub status: String,
    /// Свой статус (Custom), до 128 символов.
    #[prost(string, tag = "2")]
    pub text: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct SetDmPrivacy {
    #[prost(bool, tag = "1")]
    pub friends_only: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct UserInfo {
    #[prost(int64, tag = "1")]
    pub id: i64,
    #[prost(string, tag = "2")]
    pub username: String,
    /// "online" | "away" | "dnd" | "offline" (статус виден только друзьям; Invisible = "offline").
    #[prost(string, tag = "3")]
    pub status: String,
    #[prost(string, tag = "4")]
    pub status_text: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct Users {
    #[prost(message, repeated, tag = "1")]
    pub users: Vec<UserInfo>,
}

#[derive(Clone, PartialEq, Message)]
pub struct SocialList {
    #[prost(message, repeated, tag = "1")]
    pub friends: Vec<UserInfo>,
    #[prost(message, repeated, tag = "2")]
    pub incoming: Vec<UserInfo>,
    #[prost(message, repeated, tag = "3")]
    pub outgoing: Vec<UserInfo>,
    #[prost(message, repeated, tag = "4")]
    pub blocked: Vec<UserInfo>,
    #[prost(string, tag = "5")]
    pub my_status: String,
    #[prost(string, tag = "6")]
    pub my_status_text: String,
    #[prost(bool, tag = "7")]
    pub dm_friends_only: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct UploadKeyPackages {
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub packages: Vec<Vec<u8>>,
    /// Новый резервный KeyPackage (не расходуется); пусто — оставить прежний.
    #[prost(bytes = "vec", tag = "2")]
    pub last_resort: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct KeyPackageCount {
    /// Сколько обычных KeyPackage осталось у устройства.
    #[prost(uint32, tag = "1")]
    pub count: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ClaimKeyPackages {
    #[prost(int64, repeated, tag = "1")]
    pub account_ids: Vec<i64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct KeyPackageItem {
    #[prost(int64, tag = "1")]
    pub account_id: i64,
    #[prost(int64, tag = "2")]
    pub device_id: i64,
    #[prost(bytes = "vec", tag = "3")]
    pub data: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct KeyPackages {
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<KeyPackageItem>,
}

/// Вид транспортного сообщения ЛС: 1 — сообщение, 2 — Commit, 3 — Welcome.
#[derive(Clone, PartialEq, Message)]
pub struct DmSend {
    #[prost(int64, tag = "1")]
    pub peer_account: i64,
    #[prost(int32, tag = "2")]
    pub kind: i32,
    /// Эпоха MLS (для Commit сервер принимает только текущую эпоху пары).
    #[prost(uint64, tag = "3")]
    pub epoch: u64,
    #[prost(bytes = "vec", tag = "4")]
    pub data: Vec<u8>,
    /// Для Welcome — каким устройствам.
    #[prost(int64, repeated, tag = "5")]
    pub to_devices: Vec<i64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct DmSent {
    #[prost(int64, tag = "1")]
    pub message_id: i64,
    #[prost(int64, tag = "2")]
    pub created_at: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct DmItem {
    #[prost(int64, tag = "1")]
    pub id: i64,
    /// Собеседник (с точки зрения получателя).
    #[prost(int64, tag = "2")]
    pub peer_account: i64,
    #[prost(int64, tag = "3")]
    pub from_account: i64,
    #[prost(int64, tag = "4")]
    pub from_device: i64,
    #[prost(int32, tag = "5")]
    pub kind: i32,
    #[prost(uint64, tag = "6")]
    pub epoch: u64,
    #[prost(bytes = "vec", tag = "7")]
    pub data: Vec<u8>,
    #[prost(int64, tag = "8")]
    pub created_at: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct DmFetch {
    #[prost(int64, tag = "1")]
    pub after_id: i64,
    #[prost(uint32, tag = "2")]
    pub limit: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct DmBatch {
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<DmItem>,
}

#[derive(Clone, PartialEq, Message)]
pub struct DmAck {
    #[prost(int64, repeated, tag = "1")]
    pub ids: Vec<i64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ArchiveEntry {
    #[prost(int64, tag = "1")]
    pub message_id: i64,
    #[prost(int64, tag = "2")]
    pub peer_account: i64,
    #[prost(bytes = "vec", tag = "3")]
    pub data: Vec<u8>,
    /// Заполняет сервер при выдаче.
    #[prost(int64, tag = "4")]
    pub created_at: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ArchiveEntries {
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<ArchiveEntry>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ArchiveFetch {
    /// 0 — все собеседники.
    #[prost(int64, tag = "1")]
    pub peer_account: i64,
    #[prost(int64, tag = "2")]
    pub before_id: i64,
    #[prost(uint32, tag = "3")]
    pub limit: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct DmDelete {
    #[prost(int64, tag = "1")]
    pub message_id: i64,
    #[prost(bool, tag = "2")]
    pub for_all: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct DmRef {
    #[prost(int64, tag = "1")]
    pub message_id: i64,
    #[prost(int64, tag = "2")]
    pub peer_account: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct BlobBegin {
    /// Размер шифртекста, байт.
    #[prost(uint64, tag = "1")]
    pub size: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct BlobStarted {
    #[prost(string, tag = "1")]
    pub blob_id: String,
    #[prost(uint32, tag = "2")]
    pub chunk_size: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct BlobChunk {
    #[prost(string, tag = "1")]
    pub blob_id: String,
    #[prost(uint64, tag = "2")]
    pub offset: u64,
    #[prost(bytes = "vec", tag = "3")]
    pub data: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct BlobProgress {
    #[prost(uint64, tag = "1")]
    pub received: u64,
}

#[derive(Clone, PartialEq, Message)]
pub struct BlobRef {
    #[prost(string, tag = "1")]
    pub blob_id: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct BlobGet {
    #[prost(string, tag = "1")]
    pub blob_id: String,
    #[prost(uint64, tag = "2")]
    pub offset: u64,
    #[prost(uint32, tag = "3")]
    pub length: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct BlobData {
    #[prost(bytes = "vec", tag = "1")]
    pub data: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pub total_size: u64,
}

/// Действия модерации.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ModAction {
    Unspecified = 0,
    /// Серверный mute (голос перестаёт пересылаться). `duration_s` 0 — бессрочно.
    Mute = 1,
    Unmute = 2,
    /// Переместить в комнату `room_id` (без пароля и сверх лимита).
    Move = 3,
    /// Исключить из текущей комнаты.
    Kick = 4,
    Warn = 5,
    /// `duration_s` 0 — бессрочно (только администратор); `devices` — и по устройствам.
    Ban = 6,
    Unban = 7,
    /// Запретить / разрешить демонстрацию экрана.
    NoScreen = 8,
    AllowScreen = 9,
    /// Назначить роль `role` ("member" | "moderator" | "admin").
    SetRole = 10,
}

#[derive(Clone, PartialEq, Message)]
pub struct Moderate {
    #[prost(enumeration = "ModAction", tag = "1")]
    pub action: i32,
    #[prost(int64, tag = "2")]
    pub target_account: i64,
    #[prost(string, tag = "3")]
    pub reason: String,
    #[prost(int64, tag = "4")]
    pub duration_s: i64,
    #[prost(int64, tag = "5")]
    pub room_id: i64,
    #[prost(bool, tag = "6")]
    pub devices: bool,
    #[prost(string, tag = "7")]
    pub role: String,
}

/// Пострадавшему: что с ним сделали (без автора — 01-requirements A-9).
#[derive(Clone, PartialEq, Message)]
pub struct ModerationNotice {
    #[prost(enumeration = "ModAction", tag = "1")]
    pub action: i32,
    #[prost(string, tag = "2")]
    pub reason: String,
    /// Срок (unix-время), 0 — бессрочно или неприменимо.
    #[prost(int64, tag = "3")]
    pub until: i64,
    #[prost(int64, tag = "4")]
    pub room_id: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct RoomMessageDeleted {
    #[prost(int64, tag = "1")]
    pub room_id: i64,
    #[prost(int64, tag = "2")]
    pub message_id: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Sdp {
    #[prost(string, tag = "1")]
    pub sdp: String,
}

/// В принимающий слот `mid` теперь идёт голос этого участника (`device_id` = 0 — слот свободен).
#[derive(Clone, PartialEq, Message)]
pub struct MediaSlot {
    #[prost(string, tag = "1")]
    pub mid: String,
    #[prost(int64, tag = "2")]
    pub device_id: i64,
    #[prost(int64, tag = "3")]
    pub account_id: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Event {
    #[prost(
        oneof = "event::Kind",
        tags = "1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19"
    )]
    pub kind: Option<event::Kind>,
}

pub mod event {
    use super::*;

    #[derive(Clone, PartialEq, Oneof)]
    pub enum Kind {
        #[prost(message, tag = "1")]
        MemberJoined(MemberEvent),
        #[prost(message, tag = "2")]
        MemberLeft(MemberEvent),
        #[prost(message, tag = "3")]
        RoomDeleted(RoomRef),
        /// Список комнат изменился — клиент перечитывает его (`ListRooms`).
        #[prost(message, tag = "4")]
        RoomsChanged(Empty),
        /// Вы первый в комнате: создайте группу MLS (ответ — `MlsGroupCreated`).
        #[prost(message, tag = "5")]
        MlsCreate(RoomRef),
        #[prost(message, tag = "6")]
        MlsJoin(MlsJoin),
        #[prost(message, tag = "7")]
        MlsRemove(MlsRemove),
        #[prost(message, tag = "8")]
        MlsCommitted(MlsCommitted),
        #[prost(message, tag = "9")]
        MediaSlot(MediaSlot),
        /// Новое или изменённое (`edited_at` ≠ 0) сообщение чата комнаты.
        #[prost(message, tag = "10")]
        RoomMessage(RoomMessage),
        #[prost(message, tag = "11")]
        RoomMessageDeleted(RoomMessageDeleted),
        #[prost(message, tag = "12")]
        RoomSignal(RoomSignal),
        #[prost(message, tag = "13")]
        ModerationNotice(ModerationNotice),
        /// Друзья или заявки изменились — перечитать `ListSocial`.
        #[prost(message, tag = "14")]
        SocialChanged(Empty),
        /// Друг сменил статус или вошёл/вышел.
        #[prost(message, tag = "15")]
        Presence(UserInfo),
        /// Новое транспортное сообщение ЛС для этого устройства (подтвердить `DmAck`).
        #[prost(message, tag = "16")]
        DmIncoming(DmItem),
        /// Все устройства собеседника получили сообщение.
        #[prost(message, tag = "17")]
        DmDelivered(DmRef),
        /// Отправитель удалил сообщение у всех.
        #[prost(message, tag = "18")]
        DmDeleted(DmRef),
        /// У устройства мало KeyPackage — выложить ещё.
        #[prost(message, tag = "19")]
        KeyPackagesLow(KeyPackageCount),
    }
}

impl ServerMsg {
    pub fn event(kind: event::Kind) -> Self {
        Self::new(0, server_msg::Body::Event(Event { kind: Some(kind) }))
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct DeviceCertMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub cert: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct LinkRequestMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub request: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct PendingLink {
    #[prost(int64, tag = "1")]
    pub device_id: i64,
    #[prost(string, tag = "2")]
    pub device_name: String,
    #[prost(bytes = "vec", tag = "3")]
    pub request: Vec<u8>,
    #[prost(int64, tag = "4")]
    pub created_at: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct LinkRequests {
    #[prost(message, repeated, tag = "1")]
    pub items: Vec<PendingLink>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ApproveLink {
    #[prost(int64, tag = "1")]
    pub device_id: i64,
    /// Сертификат нового устройства (сервер проверяет подпись ключом аккаунта).
    #[prost(bytes = "vec", tag = "2")]
    pub cert: Vec<u8>,
    /// Ключи аккаунта под HPKE нового устройства (сервер не может прочитать).
    #[prost(bytes = "vec", tag = "3")]
    pub approval: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct DeviceRef {
    #[prost(int64, tag = "1")]
    pub device_id: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct AccountRef {
    #[prost(int64, tag = "1")]
    pub account_id: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct LinkApprovalMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub approval: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct DeviceCertEntry {
    #[prost(int64, tag = "1")]
    pub device_id: i64,
    #[prost(bytes = "vec", tag = "2")]
    pub cert: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct AccountCerts {
    #[prost(message, repeated, tag = "1")]
    pub certs: Vec<DeviceCertEntry>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Empty {}

#[derive(Clone, PartialEq, Message)]
pub struct Hello {
    #[prost(uint32, tag = "1")]
    pub protocol_version: u32,
    #[prost(string, tag = "2")]
    pub client_version: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct HelloOk {
    #[prost(uint32, tag = "1")]
    pub protocol_version: u32,
    #[prost(int64, tag = "2")]
    pub server_time: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Error {
    /// Машиночитаемый код (`rate_limited`, `unauthenticated`, `code_invalid`, …).
    #[prost(string, tag = "1")]
    pub code: String,
    /// Текст для пользователя (русский).
    #[prost(string, tag = "2")]
    pub message: String,
    /// Через сколько секунд можно повторить (0 — не применимо).
    #[prost(int64, tag = "3")]
    pub retry_after: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Device {
    /// Публичный ключ устройства (Ed25519, 32 байта).
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
    #[prost(string, tag = "2")]
    pub alg: String,
    /// Отпечаток оборудования (сервер хранит только HMAC).
    #[prost(bytes = "vec", tag = "3")]
    pub hw_fingerprint: Vec<u8>,
    #[prost(string, tag = "4")]
    pub name: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RegisterStart {
    #[prost(string, tag = "1")]
    pub username: String,
    #[prost(string, tag = "2")]
    pub password: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RegisterStarted {
    #[prost(int64, tag = "1")]
    pub draft_id: i64,
    #[prost(string, tag = "2")]
    pub start_token: String,
    /// Ссылка на Telegram-бота (кнопка и QR-код в окне регистрации).
    #[prost(string, tag = "3")]
    pub deep_link: String,
    #[prost(int64, tag = "4")]
    pub expires_at: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct RegisterVerifyCode {
    #[prost(int64, tag = "1")]
    pub draft_id: i64,
    #[prost(string, tag = "2")]
    pub start_token: String,
    #[prost(string, tag = "3")]
    pub code: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct RegisterComplete {
    #[prost(int64, tag = "1")]
    pub draft_id: i64,
    #[prost(string, tag = "2")]
    pub start_token: String,
    /// Публичный ключ аккаунта (AIK) и ключ восстановления (ARK), выведенные из 12 слов на клиенте.
    #[prost(bytes = "vec", tag = "3")]
    pub account_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    pub recovery_key: Vec<u8>,
    #[prost(message, optional, tag = "5")]
    pub device: Option<Device>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Login {
    #[prost(string, tag = "1")]
    pub username: String,
    #[prost(string, tag = "2")]
    pub password: String,
    #[prost(message, optional, tag = "3")]
    pub device: Option<Device>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Session {
    #[prost(string, tag = "1")]
    pub token: String,
    #[prost(int64, tag = "2")]
    pub account_id: i64,
    #[prost(int64, tag = "3")]
    pub device_id: i64,
    #[prost(bool, tag = "4")]
    pub new_device: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct Resume {
    #[prost(string, tag = "1")]
    pub token: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct Challenge {
    #[prost(bytes = "vec", tag = "1")]
    pub nonce: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Prove {
    #[prost(bytes = "vec", tag = "1")]
    pub signature: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Authenticated {
    #[prost(int64, tag = "1")]
    pub account_id: i64,
    #[prost(int64, tag = "2")]
    pub device_id: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct ResetPassword {
    #[prost(string, tag = "1")]
    pub username: String,
    #[prost(string, tag = "2")]
    pub new_password: String,
    #[prost(int64, tag = "3")]
    pub ts: i64,
    #[prost(bytes = "vec", tag = "4")]
    pub signature: Vec<u8>,
}

impl ClientMsg {
    pub fn new(request_id: u64, body: client_msg::Body) -> Self {
        Self {
            request_id,
            body: Some(body),
        }
    }
}

impl ServerMsg {
    pub fn new(request_id: u64, body: server_msg::Body) -> Self {
        Self {
            request_id,
            body: Some(body),
        }
    }

    pub fn error(
        request_id: u64,
        code: &str,
        message: impl Into<String>,
        retry_after: i64,
    ) -> Self {
        Self::new(
            request_id,
            server_msg::Body::Error(Error {
                code: code.into(),
                message: message.into(),
                retry_after,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Каждый вариант тела должен переживать кодирование: ловит забытый номер в `tags = "..."`.
    #[test]
    fn every_body_variant_roundtrips() {
        use client_msg::Body as C;
        use server_msg::Body as S;
        let clients = vec![
            C::Hello(Hello::default()),
            C::RegisterStart(RegisterStart::default()),
            C::RegisterVerifyCode(RegisterVerifyCode::default()),
            C::RegisterComplete(RegisterComplete::default()),
            C::Login(Login::default()),
            C::Resume(Resume::default()),
            C::Prove(Prove::default()),
            C::ResetPassword(ResetPassword::default()),
            C::Logout(Empty {}),
            C::RevokeAllSessions(Empty {}),
            C::Ping(Empty {}),
            C::PublishDeviceCert(DeviceCertMsg::default()),
            C::SubmitLinkRequest(LinkRequestMsg::default()),
            C::ListLinkRequests(Empty {}),
            C::ApproveLink(ApproveLink::default()),
            C::RejectLink(DeviceRef::default()),
            C::TakeLinkApproval(Empty {}),
            C::GetAccountCerts(AccountRef::default()),
            C::CreateRoom(CreateRoom::default()),
            C::ListRooms(Empty {}),
            C::JoinRoom(JoinRoom::default()),
            C::LeaveRoom(Empty {}),
            C::UpdateRoom(UpdateRoom {
                name: Some("x".into()),
                ..Default::default()
            }),
            C::TransferRoom(TransferRoom::default()),
            C::DeleteRoom(RoomRef::default()),
            C::MlsGroupCreated(MlsGroupCreated::default()),
            C::MlsCommit(MlsCommit::default()),
            C::MediaOffer(Sdp::default()),
            C::SendRoomMessage(SendRoomMessage::default()),
            C::EditRoomMessage(EditRoomMessage::default()),
            C::DeleteRoomMessage(MessageRef::default()),
            C::RoomHistory(RoomHistory::default()),
            C::RoomSignal(RoomSignal::default()),
            C::Moderate(Moderate {
                action: ModAction::Ban as i32,
                ..Default::default()
            }),
            C::FindUser(FindUser::default()),
            C::LookupUsers(LookupUsers::default()),
            C::FriendAction(FriendAction::default()),
            C::ListSocial(Empty {}),
            C::SetStatus(SetStatus::default()),
            C::SetDmPrivacy(SetDmPrivacy::default()),
            C::UploadKeyPackages(UploadKeyPackages::default()),
            C::ClaimKeyPackages(ClaimKeyPackages::default()),
            C::DmSend(DmSend::default()),
            C::DmFetch(DmFetch::default()),
            C::DmAck(DmAck::default()),
            C::ArchivePut(ArchiveEntries::default()),
            C::ArchiveFetch(ArchiveFetch::default()),
            C::DmDelete(DmDelete::default()),
            C::BlobBegin(BlobBegin::default()),
            C::BlobChunk(BlobChunk::default()),
            C::BlobFinish(BlobRef::default()),
            C::BlobGet(BlobGet::default()),
            C::BlobDelete(BlobRef::default()),
        ];
        for b in clients {
            let m = ClientMsg::new(1, b);
            assert_eq!(ClientMsg::decode(m.encode_to_vec().as_slice()).unwrap(), m);
        }
        let servers = vec![
            S::HelloOk(HelloOk::default()),
            S::Error(Error::default()),
            S::Ok(Empty {}),
            S::RegisterStarted(RegisterStarted::default()),
            S::Session(Session::default()),
            S::Challenge(Challenge::default()),
            S::Authenticated(Authenticated::default()),
            S::Pong(Empty {}),
            S::LinkRequests(LinkRequests::default()),
            S::LinkApproval(LinkApprovalMsg::default()),
            S::AccountCerts(AccountCerts::default()),
            S::RoomCreated(RoomRef::default()),
            S::Rooms(Rooms::default()),
            S::MediaAnswer(Sdp::default()),
            S::RoomMessageSent(RoomMessageSent::default()),
            S::RoomMessages(RoomMessages::default()),
            S::Users(Users::default()),
            S::SocialList(SocialList::default()),
            S::KeyPackageCount(KeyPackageCount::default()),
            S::KeyPackages(KeyPackages::default()),
            S::DmSent(DmSent::default()),
            S::DmBatch(DmBatch::default()),
            S::ArchiveEntries(ArchiveEntries::default()),
            S::BlobStarted(BlobStarted::default()),
            S::BlobProgress(BlobProgress::default()),
            S::BlobData(BlobData::default()),
            S::Event(Event {
                kind: Some(event::Kind::RoomsChanged(Empty {})),
            }),
        ];
        let kinds = vec![
            event::Kind::MemberJoined(MemberEvent::default()),
            event::Kind::MemberLeft(MemberEvent::default()),
            event::Kind::RoomDeleted(RoomRef::default()),
            event::Kind::RoomsChanged(Empty {}),
            event::Kind::MlsCreate(RoomRef::default()),
            event::Kind::MlsJoin(MlsJoin::default()),
            event::Kind::MlsRemove(MlsRemove::default()),
            event::Kind::MlsCommitted(MlsCommitted::default()),
            event::Kind::MediaSlot(MediaSlot::default()),
            event::Kind::RoomMessage(RoomMessage::default()),
            event::Kind::RoomMessageDeleted(RoomMessageDeleted::default()),
            event::Kind::RoomSignal(RoomSignal::default()),
            event::Kind::ModerationNotice(ModerationNotice::default()),
            event::Kind::SocialChanged(Empty {}),
            event::Kind::Presence(UserInfo::default()),
            event::Kind::DmIncoming(DmItem::default()),
            event::Kind::DmDelivered(DmRef::default()),
            event::Kind::DmDeleted(DmRef::default()),
            event::Kind::KeyPackagesLow(KeyPackageCount::default()),
        ];
        for k in kinds {
            let m = ServerMsg::event(k);
            assert_eq!(ServerMsg::decode(m.encode_to_vec().as_slice()).unwrap(), m);
        }
        for b in servers {
            let m = ServerMsg::new(1, b);
            assert_eq!(ServerMsg::decode(m.encode_to_vec().as_slice()).unwrap(), m);
        }
    }

    #[test]
    fn roundtrip_and_unknown_fields() {
        let m = ClientMsg::new(
            7,
            client_msg::Body::Login(Login {
                username: "a".into(),
                password: "b".into(),
                device: None,
            }),
        );
        let bytes = m.encode_to_vec();
        assert_eq!(ClientMsg::decode(bytes.as_slice()).unwrap(), m);
        // Неизвестное поле от более нового клиента игнорируется (совместимость вперёд).
        let mut extended = bytes.clone();
        extended.extend_from_slice(&[0xF8, 0x07, 0x01]); // поле 127, varint 1
        assert_eq!(ClientMsg::decode(extended.as_slice()).unwrap(), m);
        // Мусор не роняет разбор, а даёт ошибку.
        assert!(ClientMsg::decode(&[0xFF, 0xFF, 0xFF][..]).is_err());
    }
}
