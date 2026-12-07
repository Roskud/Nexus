//! Шлюз signaling: TLS 1.3 → WebSocket → protobuf.
//!
//! Защита: лимит подключений на IP и всего, тайм-аут TLS/WebSocket-рукопожатия, `Hello` первым
//! сообщением с проверкой версии, максимальный размер кадра, ограничение частоты сообщений
//! (token bucket) с разрывом при злоупотреблении, тайм-аут простоя. Сессия активируется только
//! подписью ключа устройства над случайным вызовом (Resume → Challenge → Prove).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use nexus_proto::prost::Message as _;
use nexus_proto::{
    Authenticated, Challenge, ClientMsg, Empty, HelloOk, MAX_FRAME_BYTES, PROTOCOL_VERSION,
    RegisterStarted, ServerMsg, Session, client_msg::Body as C, server_msg::Body as S,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::auth::{AuthError, AuthService, Authed, Clock, DeviceInfo, KeyAlg};
use crate::blobs::{BlobError, Blobs};
use crate::chat::{ChatError, RoomChat};
use crate::dm::{Dm, DmError};
use crate::hub::Hub;
use crate::mls_ds::{Ds, DsError};
use crate::moderation::{Action, ModError, Moderation};
use crate::rooms::Role;
use crate::rooms::{RoomError, RoomService};
use crate::social::{Social, SocialError, Status};
use nexus_proto::FriendOp;
use nexus_proto::ModAction;
use nexus_proto::event::Kind as Ev;
use nexus_sfu::{SfuError, SfuEvent, SfuHandle};
use tokio::sync::mpsc;

#[derive(Clone, Debug)]
pub struct GatewayLimits {
    pub max_conns_per_ip: u32,
    pub max_conns_total: u32,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    /// Средняя частота сообщений на соединение и запас (burst).
    pub msgs_per_sec: f64,
    pub msgs_burst: f64,
}

impl GatewayLimits {
    pub fn from_config(l: &crate::config::Limits) -> Self {
        Self {
            max_conns_per_ip: l.max_conns_per_ip,
            max_conns_total: l.max_conns_total,
            ..Self::default()
        }
    }
}

impl Default for GatewayLimits {
    fn default() -> Self {
        Self {
            max_conns_per_ip: 64,
            max_conns_total: 512,
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(90),
            msgs_per_sec: 20.0,
            msgs_burst: 60.0,
        }
    }
}

pub struct Gateway {
    auth: Arc<AuthService>,
    clock: Arc<dyn Clock>,
    limits: GatewayLimits,
    conns: Mutex<HashMap<IpAddr, u32>>,
    rooms: Arc<RoomService>,
    hub: Arc<Hub>,
    /// Delivery Service MLS: порядок операций состава в комнатах.
    ds: Mutex<Ds>,
    started: std::time::Instant,
    /// SFU (пересылка голоса). Без него сервер работает, но медиасоединения отклоняются.
    sfu: std::sync::OnceLock<SfuHandle>,
    /// Чат комнат (отдельная БД, 24 ч).
    chat: std::sync::OnceLock<Arc<RoomChat>>,
    moderation: Arc<Moderation>,
    social: Arc<Social>,
    dm: std::sync::OnceLock<Arc<Dm>>,
    blobs: std::sync::OnceLock<Arc<Blobs>>,
    /// Последняя проверка истёкших mute (unix-время).
    mute_check: Mutex<i64>,
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Снимает счётчик подключения при любом завершении задачи.
struct ConnGuard {
    gw: Arc<Gateway>,
    ip: IpAddr,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut m = self.gw.conns.lock().unwrap();
        if let Some(n) = m.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn take(&mut self, rate: f64, burst: f64, cost: f64) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * rate).min(burst);
        self.last = now;
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

#[derive(Default)]
struct ConnState {
    /// Очередь событий сервера для этого подключения (после входа по сессии).
    events: Option<(mpsc::Sender<ServerMsg>, mpsc::Receiver<ServerMsg>, i64)>,
    hello: bool,
    authed: Option<Authed>,
    token: Option<String>,
    challenge: Option<[u8; 32]>,
    close: bool,
}

impl Gateway {
    pub fn new(
        auth: Arc<AuthService>,
        rooms: Arc<RoomService>,
        hub: Arc<Hub>,
        clock: Arc<dyn Clock>,
        limits: GatewayLimits,
    ) -> Arc<Self> {
        Arc::new(Self {
            ds: Mutex::new(Ds::default()),
            sfu: std::sync::OnceLock::new(),
            chat: std::sync::OnceLock::new(),
            moderation: Arc::new(Moderation::new(auth.db().clone(), clock.clone())),
            social: Arc::new(Social::new(auth.db().clone(), clock.clone())),
            dm: std::sync::OnceLock::new(),
            blobs: std::sync::OnceLock::new(),
            mute_check: Mutex::new(clock.now()),
            started: std::time::Instant::now(),
            auth,
            clock,
            limits,
            conns: Mutex::new(HashMap::new()),
            rooms,
            hub,
        })
    }

    /// Шлюз со своими службой комнат и концентратором событий поверх той же БД (main и тесты).
    pub fn with_defaults(
        auth: Arc<AuthService>,
        clock: Arc<dyn Clock>,
        limits: GatewayLimits,
    ) -> Arc<Self> {
        let rooms = Arc::new(RoomService::new(
            auth.db().clone(),
            auth.hasher(),
            clock.clone(),
        ));
        Self::new(auth, rooms, Arc::new(Hub::new()), clock, limits)
    }

    pub fn rooms(&self) -> &Arc<RoomService> {
        &self.rooms
    }

    pub fn hub(&self) -> &Arc<Hub> {
        &self.hub
    }

    pub fn active_connections(&self) -> u32 {
        self.conns.lock().unwrap().values().sum()
    }

    /// Принимает подключения, пока не отменят задачу.
    pub async fn serve(self: Arc<Self>, listener: TcpListener, acceptor: TlsAcceptor) {
        let ticker = {
            let gw = Arc::downgrade(&self);
            tokio::spawn(async move {
                let mut t = tokio::time::interval(Duration::from_secs(1));
                let mut n = 0u64;
                loop {
                    t.tick().await;
                    match gw.upgrade() {
                        Some(gw) => {
                            gw.ds_tick();
                            n += 1;
                            if n.is_multiple_of(5) {
                                gw.expire_mutes().await;
                            }
                        }
                        None => break,
                    }
                }
            })
        };
        let _ticker = AbortOnDrop(ticker);
        loop {
            let (stream, peer) = match listener.accept().await {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Some(guard) = self.admit(peer.ip()) else {
                drop(stream); // сверх лимита — молча закрываем, без TLS
                continue;
            };
            let gw = self.clone();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _guard = guard;
                if let Err(e) = gw.connection(stream, peer, acceptor).await {
                    tracing::debug!("connection {peer}: {e}");
                }
            });
        }
    }

    fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let mut m = self.conns.lock().unwrap();
        let total: u32 = m.values().sum();
        let per_ip = m.get(&ip).copied().unwrap_or(0);
        if total >= self.limits.max_conns_total || per_ip >= self.limits.max_conns_per_ip {
            return None;
        }
        *m.entry(ip).or_insert(0) += 1;
        Some(ConnGuard {
            gw: self.clone(),
            ip,
        })
    }

    async fn connection(
        &self,
        stream: TcpStream,
        peer: SocketAddr,
        acceptor: TlsAcceptor,
    ) -> Result<(), String> {
        let _ = stream.set_nodelay(true);
        let hs = self.limits.handshake_timeout;
        let tls = tokio::time::timeout(hs, acceptor.accept(stream))
            .await
            .map_err(|_| "tls timeout")?
            .map_err(|e| e.to_string())?;
        let cfg = WebSocketConfig::default()
            .max_message_size(Some(MAX_FRAME_BYTES))
            .max_frame_size(Some(MAX_FRAME_BYTES));
        let ws = tokio::time::timeout(
            hs,
            tokio_tungstenite::accept_async_with_config(tls, Some(cfg)),
        )
        .await
        .map_err(|_| "ws timeout")?
        .map_err(|e| e.to_string())?;
        let (mut tx, mut rx) = ws.split();
        let mut st = ConnState::default();
        let r = self.conn_loop(&mut tx, &mut rx, &mut st, peer).await;
        self.disconnected(&mut st);
        r
    }

    /// Устройство отключилось: снять очередь событий, выйти из комнаты, сообщить остальным.
    fn disconnected(&self, st: &mut ConnState) {
        if let Some((sender, _, device)) = st.events.take() {
            self.hub.unregister(device, &sender);
            // Выходим из комнаты, только если у устройства нет другого (нового) подключения.
            if !self.hub.is_online(device)
                && let Some(a) = st.authed
            {
                self.leave_room(a);
                if self.hub.devices_of(a.account_id).is_empty() {
                    self.push_presence(a.account_id);
                }
            }
        }
    }

    /// Подключить SFU и разбирать его события (назначение слотов → клиентам).
    pub fn attach_sfu(
        self: &Arc<Self>,
        sfu: SfuHandle,
        mut events: tokio::sync::mpsc::Receiver<SfuEvent>,
    ) -> tokio::task::JoinHandle<()> {
        let _ = self.sfu.set(sfu);
        let gw = Arc::downgrade(self);
        tokio::spawn(async move {
            while let Some(ev) = events.recv().await {
                let Some(gw) = gw.upgrade() else { break };
                match ev {
                    SfuEvent::Slot {
                        receiver,
                        mid,
                        origin,
                    } => {
                        let device_id = origin.unwrap_or(0);
                        let account_id = origin.and_then(|o| gw.rooms.account_of(o)).unwrap_or(0);
                        gw.hub.send(
                            receiver,
                            ServerMsg::event(Ev::MediaSlot(nexus_proto::MediaSlot {
                                mid,
                                device_id,
                                account_id,
                            })),
                        );
                    }
                    SfuEvent::Connected { peer } => {
                        tracing::debug!("media connected: device {peer}")
                    }
                    SfuEvent::Disconnected { peer } => {
                        tracing::debug!("media disconnected: device {peer}")
                    }
                }
            }
        })
    }

    pub fn attach_chat(&self, chat: Arc<RoomChat>) {
        let _ = self.chat.set(chat);
    }

    pub fn chat(&self) -> Option<&Arc<RoomChat>> {
        self.chat.get()
    }

    fn sfu(&self) -> Option<&SfuHandle> {
        self.sfu.get()
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// Устройство вошло в комнату (само или его переместили): MLS, SFU, события участникам.
    async fn entered(&self, a: Authed, room_id: i64, prev: Option<i64>) -> Result<(), AuthError> {
        let key = self.auth.device_key(a.device_id).await?;
        let now = self.now_ms();
        let outs = {
            let mut ds = self.ds.lock().unwrap();
            let mut o = prev
                .map(|old| ds.leave(old, a.device_id, now))
                .unwrap_or_default();
            o.extend(ds.join(room_id, a.device_id, key, now));
            o
        };
        let me = nexus_proto::MemberEvent {
            room_id,
            account_id: a.account_id,
            device_id: a.device_id,
        };
        if let Some(old) = prev {
            let left = ServerMsg::event(Ev::MemberLeft(nexus_proto::MemberEvent {
                room_id: old,
                ..me.clone()
            }));
            self.hub
                .send_many(self.rooms.members(old).into_iter().map(|(d, _)| d), &left);
        }
        let joined = ServerMsg::event(Ev::MemberJoined(me));
        self.hub.send_many(
            self.rooms
                .members(room_id)
                .into_iter()
                .map(|(d, _)| d)
                .filter(|&d| d != a.device_id),
            &joined,
        );
        if prev.is_some()
            && let Some(sfu) = self.sfu()
        {
            let _ = sfu.move_to(a.device_id, room_id);
        }
        // События MLS — после MemberJoined, порядок по одному соединению сохраняется.
        self.dispatch(outs);
        Ok(())
    }

    /// Разослать события Delivery Service.
    fn dispatch(&self, outs: Vec<crate::mls_ds::Out>) {
        for (device, kind) in outs {
            if !self.hub.send(device, ServerMsg::event(kind)) {
                tracing::debug!("mls event to device {device} dropped");
            }
        }
    }

    /// Раз в секунду: истёкшие операции MLS переназначаются.
    pub fn ds_tick(&self) {
        let outs = self.ds.lock().unwrap().tick(self.now_ms());
        self.dispatch(outs);
    }

    /// Сообщить друзьям, как они теперь видят `account` (вход, выход, смена статуса).
    fn push_presence(&self, account: i64) {
        let (social, hub) = (self.social.clone(), self.hub.clone());
        tokio::spawn(async move {
            let Ok(friends) = social.friends_of(account).await else {
                return;
            };
            for f in friends {
                let devices = hub.devices_of(f);
                if devices.is_empty() {
                    continue;
                }
                let online = |id: i64| !hub.devices_of(id).is_empty();
                if let Ok(v) = social.view(f, vec![account], online).await
                    && let Some(u) = v.into_iter().next()
                {
                    hub.send_many(devices, &ServerMsg::event(Ev::Presence(user_info(u))));
                }
            }
        });
    }

    fn social_changed(&self, accounts: &[i64]) {
        let ev = ServerMsg::event(Ev::SocialChanged(Empty {}));
        for &a in accounts {
            self.hub.send_many(self.hub.devices_of(a), &ev);
        }
    }

    /// Подключить службу ЛС (квота архива — из настроек хранилища).
    pub fn attach_dm(&self, dm: Arc<Dm>) {
        let _ = self.dm.set(dm);
    }

    pub fn attach_blobs(&self, b: Arc<Blobs>) {
        let _ = self.blobs.set(b);
    }

    pub fn dm(&self) -> Option<&Arc<Dm>> {
        self.dm.get()
    }

    pub fn social(&self) -> &Arc<Social> {
        &self.social
    }

    pub fn moderation(&self) -> &Arc<Moderation> {
        &self.moderation
    }

    /// Снять в SFU mute, срок которых истёк (вызывается раз в несколько секунд).
    pub async fn expire_mutes(&self) {
        let now = self.clock.now();
        let since = std::mem::replace(&mut *self.mute_check.lock().unwrap(), now);
        let Ok(accounts) = self.moderation.mutes_expired_between(since, now).await else {
            return;
        };
        for acc in accounts {
            if matches!(self.moderation.muted(acc).await, Ok(None)) {
                self.apply_mute(acc, false);
                self.notice(acc, ModAction::Unmute, String::new(), 0, 0);
            }
        }
    }

    fn apply_mute(&self, account: i64, muted: bool) {
        if let Some(sfu) = self.sfu() {
            for (d, _) in self.rooms.devices_of(account) {
                let _ = sfu.mute(d, muted);
            }
        }
    }

    fn notice(&self, account: i64, action: ModAction, reason: String, until: i64, room_id: i64) {
        let ev = ServerMsg::event(Ev::ModerationNotice(nexus_proto::ModerationNotice {
            action: action as i32,
            reason,
            until,
            room_id,
        }));
        self.hub.send_many(self.hub.devices_of(account), &ev);
    }

    fn leave_room(&self, a: Authed) {
        if let Some(sfu) = self.sfu() {
            let _ = sfu.leave(a.device_id);
        }
        if let Some(room) = self.rooms.leave(a.device_id) {
            let outs = self
                .ds
                .lock()
                .unwrap()
                .leave(room, a.device_id, self.now_ms());
            self.dispatch(outs);
            let ev = ServerMsg::event(Ev::MemberLeft(nexus_proto::MemberEvent {
                room_id: room,
                account_id: a.account_id,
                device_id: a.device_id,
            }));
            self.hub
                .send_many(self.rooms.members(room).into_iter().map(|(d, _)| d), &ev);
        }
    }

    async fn conn_loop<S, R>(
        &self,
        tx: &mut S,
        rx: &mut R,
        st: &mut ConnState,
        peer: SocketAddr,
    ) -> Result<(), String>
    where
        S: futures_util::Sink<Message> + Unpin,
        S::Error: std::fmt::Display,
        R: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
            + Unpin,
    {
        let mut bucket = Bucket {
            tokens: self.limits.msgs_burst,
            last: Instant::now(),
        };
        let mut violations = 0u32;
        loop {
            // Подписка на события после успешного входа по сессии.
            if let (Some(a), None) = (st.authed, &st.events) {
                let first = self.hub.devices_of(a.account_id).is_empty();
                let (s, r) = self.hub.register(a.device_id, a.account_id);
                st.events = Some((s, r, a.device_id));
                if first {
                    self.push_presence(a.account_id);
                }
            }
            let next = tokio::select! {
                n = tokio::time::timeout(self.limits.idle_timeout, rx.next()) => n.map_err(|_| "idle timeout")?,
                Some(ev) = async {
                    match st.events.as_mut() {
                        Some((_, r, _)) => r.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    // Бан или отзыв сессии: сообщить и закрыть соединение.
                    let close = matches!(&ev.body, Some(nexus_proto::server_msg::Body::Error(e)) if e.code == "banned");
                    tx.send(bin(ev)).await.map_err(|e| e.to_string())?;
                    if close {
                        return Ok(());
                    }
                    continue;
                }
            };
            let Some(frame) = next else { return Ok(()) };
            let frame = frame.map_err(|e| e.to_string())?;
            let data = match frame {
                Message::Binary(b) => b,
                Message::Ping(_) | Message::Pong(_) => continue,
                Message::Close(_) => return Ok(()),
                Message::Text(_) | Message::Frame(_) => {
                    return Err("text frames are not allowed".into());
                }
            };
            let decoded = ClientMsg::decode(data.as_ref());
            // Части файлов дешевле обычных запросов: ~5 МБ/с на соединение при лимите 20 сообщений/с.
            let cost = match &decoded {
                Ok(ClientMsg {
                    body: Some(C::BlobChunk(_) | C::BlobGet(_)),
                    ..
                }) => 0.2,
                _ => 1.0,
            };
            if !bucket.take(self.limits.msgs_per_sec, self.limits.msgs_burst, cost) {
                violations += 1;
                let _ = tx
                    .send(bin(ServerMsg::error(
                        0,
                        "rate_limited",
                        "слишком много запросов",
                        1,
                    )))
                    .await;
                if violations >= 20 {
                    return Err("rate limit abuse".into());
                }
                continue;
            }
            let reply = match decoded {
                Ok(m) => self.handle(m, st, peer.ip()).await,
                Err(_) => {
                    st.close = true;
                    ServerMsg::error(0, "bad_request", "некорректное сообщение", 0)
                }
            };
            tx.send(bin(reply)).await.map_err(|e| e.to_string())?;
            if st.close {
                let _ = tx.close().await;
                return Ok(());
            }
        }
    }

    async fn handle(&self, m: ClientMsg, st: &mut ConnState, ip: IpAddr) -> ServerMsg {
        let id = m.request_id;
        let Some(body) = m.body else {
            return ServerMsg::error(id, "bad_request", "пустое сообщение", 0);
        };
        if !st.hello && !matches!(body, C::Hello(_)) {
            st.close = true;
            return ServerMsg::error(
                id,
                "hello_required",
                "первым должно быть сообщение Hello",
                0,
            );
        }
        if matches!(
            body,
            C::CreateRoom(_)
                | C::ListRooms(_)
                | C::JoinRoom(_)
                | C::LeaveRoom(_)
                | C::UpdateRoom(_)
                | C::TransferRoom(_)
                | C::DeleteRoom(_)
                | C::MlsGroupCreated(_)
                | C::MlsCommit(_)
                | C::MediaOffer(_)
                | C::SendRoomMessage(_)
                | C::EditRoomMessage(_)
                | C::DeleteRoomMessage(_)
                | C::RoomHistory(_)
                | C::RoomSignal(_)
                | C::Moderate(_)
        ) {
            return self.handle_room(id, body, st).await;
        }
        if matches!(
            body,
            C::FindUser(_)
                | C::LookupUsers(_)
                | C::FriendAction(_)
                | C::ListSocial(_)
                | C::SetStatus(_)
                | C::SetDmPrivacy(_)
        ) {
            let Some(a) = st.authed else {
                return unauth(id);
            };
            return self.handle_social(id, a, body).await;
        }
        if matches!(
            body,
            C::UploadKeyPackages(_)
                | C::ClaimKeyPackages(_)
                | C::DmSend(_)
                | C::DmFetch(_)
                | C::DmAck(_)
                | C::ArchivePut(_)
                | C::ArchiveFetch(_)
                | C::DmDelete(_)
                | C::BlobBegin(_)
                | C::BlobChunk(_)
                | C::BlobFinish(_)
                | C::BlobGet(_)
                | C::BlobDelete(_)
        ) {
            let Some(a) = st.authed else {
                return unauth(id);
            };
            return self.handle_dm(id, a, body).await;
        }
        let r: Result<S, AuthError> = match body {
            C::Hello(h) => {
                if h.protocol_version != PROTOCOL_VERSION {
                    st.close = true;
                    return ServerMsg::error(
                        id,
                        "protocol_version",
                        format!("нужна версия протокола {PROTOCOL_VERSION}: обновите NEXUS"),
                        0,
                    );
                }
                st.hello = true;
                Ok(S::HelloOk(HelloOk {
                    protocol_version: PROTOCOL_VERSION,
                    server_time: self.clock.now(),
                }))
            }
            C::Ping(_) => Ok(S::Pong(Empty {})),
            C::CreateRoom(_)
            | C::ListRooms(_)
            | C::JoinRoom(_)
            | C::LeaveRoom(_)
            | C::UpdateRoom(_)
            | C::TransferRoom(_)
            | C::DeleteRoom(_)
            | C::MlsGroupCreated(_)
            | C::MlsCommit(_)
            | C::MediaOffer(_)
            | C::SendRoomMessage(_)
            | C::EditRoomMessage(_)
            | C::DeleteRoomMessage(_)
            | C::RoomHistory(_)
            | C::RoomSignal(_)
            | C::Moderate(_)
            | C::FindUser(_)
            | C::LookupUsers(_)
            | C::FriendAction(_)
            | C::ListSocial(_)
            | C::SetStatus(_)
            | C::SetDmPrivacy(_)
            | C::UploadKeyPackages(_)
            | C::ClaimKeyPackages(_)
            | C::DmSend(_)
            | C::DmFetch(_)
            | C::DmAck(_)
            | C::ArchivePut(_)
            | C::ArchiveFetch(_)
            | C::DmDelete(_)
            | C::BlobBegin(_)
            | C::BlobChunk(_)
            | C::BlobFinish(_)
            | C::BlobGet(_)
            | C::BlobDelete(_) => unreachable!("room messages are handled by handle_room"),
            C::RegisterStart(r) => self
                .auth
                .start_registration(&r.username, &r.password, ip)
                .await
                .map(|d| {
                    S::RegisterStarted(RegisterStarted {
                        draft_id: d.draft_id,
                        start_token: d.start_token,
                        deep_link: d.deep_link,
                        expires_at: d.expires_at,
                    })
                }),
            C::RegisterVerifyCode(r) => self
                .auth
                .verify_code(r.draft_id, &r.start_token, &r.code)
                .await
                .map(|_| S::Ok(Empty {})),
            C::RegisterComplete(r) => match device(r.device) {
                Some(d) => self
                    .auth
                    .complete_registration(
                        r.draft_id,
                        &r.start_token,
                        &r.account_key,
                        &r.recovery_key,
                        d,
                        ip,
                    )
                    .await
                    .map(session),
                None => Err(AuthError::BadKey),
            },
            C::Login(r) => match device(r.device) {
                Some(d) => self
                    .auth
                    .login(&r.username, &r.password, d, ip)
                    .await
                    .map(session),
                None => Err(AuthError::BadKey),
            },
            C::Resume(r) => {
                let nonce = AuthService::challenge();
                st.token = Some(r.token);
                st.challenge = Some(nonce);
                st.authed = None;
                Ok(S::Challenge(Challenge {
                    nonce: nonce.to_vec(),
                }))
            }
            C::Prove(p) => match (st.token.clone(), st.challenge.take()) {
                (Some(token), Some(nonce)) => self
                    .auth
                    .authenticate(&token, &nonce, &p.signature)
                    .await
                    .map(|a| {
                        st.authed = Some(a);
                        S::Authenticated(Authenticated {
                            account_id: a.account_id,
                            device_id: a.device_id,
                        })
                    }),
                _ => Err(AuthError::SessionInvalid),
            },
            C::ResetPassword(r) => self
                .auth
                .reset_password(&r.username, &r.new_password, r.ts, &r.signature, ip)
                .await
                .map(|_| S::Ok(Empty {})),
            C::Logout(_) => match (st.authed, st.token.clone()) {
                (Some(_), Some(t)) => {
                    st.close = true;
                    self.auth.logout(&t).await.map(|_| S::Ok(Empty {}))
                }
                _ => return unauth(id),
            },
            C::PublishDeviceCert(m) => match st.authed {
                Some(a) => self
                    .auth
                    .publish_own_cert(a, m.cert)
                    .await
                    .map(|_| S::Ok(Empty {})),
                None => return unauth(id),
            },
            C::SubmitLinkRequest(m) => match st.authed {
                Some(a) => self
                    .auth
                    .submit_link_request(a, m.request)
                    .await
                    .map(|_| S::Ok(Empty {})),
                None => return unauth(id),
            },
            C::ListLinkRequests(_) => match st.authed {
                Some(a) => self.auth.pending_links(a).await.map(|v| {
                    S::LinkRequests(nexus_proto::LinkRequests {
                        items: v
                            .into_iter()
                            .map(|p| nexus_proto::PendingLink {
                                device_id: p.device_id,
                                device_name: p.device_name,
                                request: p.request,
                                created_at: p.created_at,
                            })
                            .collect(),
                    })
                }),
                None => return unauth(id),
            },
            C::ApproveLink(m) => match st.authed {
                Some(a) => self
                    .auth
                    .approve_link(a, m.device_id, m.cert, m.approval)
                    .await
                    .map(|_| S::Ok(Empty {})),
                None => return unauth(id),
            },
            C::RejectLink(m) => match st.authed {
                Some(a) => self
                    .auth
                    .reject_link(a, m.device_id)
                    .await
                    .map(|_| S::Ok(Empty {})),
                None => return unauth(id),
            },
            C::TakeLinkApproval(_) => match st.authed {
                Some(a) => self.auth.take_link_approval(a).await.map(|ap| {
                    S::LinkApproval(nexus_proto::LinkApprovalMsg {
                        approval: ap.unwrap_or_default(),
                    })
                }),
                None => return unauth(id),
            },
            C::GetAccountCerts(m) => match st.authed {
                Some(_) => self.auth.account_certs(m.account_id).await.map(|v| {
                    S::AccountCerts(nexus_proto::AccountCerts {
                        certs: v
                            .into_iter()
                            .map(|c| nexus_proto::DeviceCertEntry {
                                device_id: c.device_id,
                                cert: c.cert,
                            })
                            .collect(),
                    })
                }),
                None => return unauth(id),
            },
            C::RevokeAllSessions(_) => match st.authed {
                Some(a) => {
                    st.close = true;
                    self.auth
                        .revoke_all(a.account_id)
                        .await
                        .map(|_| S::Ok(Empty {}))
                }
                None => return unauth(id),
            },
        };
        match r {
            Ok(b) => ServerMsg::new(id, b),
            Err(e) => error_reply(id, e),
        }
    }
}

impl Gateway {
    /// Комнаты: только для подтверждённых устройств (участие в E2EE-комнате требует сертификата).
    async fn handle_room(&self, id: u64, body: C, st: &mut ConnState) -> ServerMsg {
        let Some(a) = st.authed else {
            return unauth(id);
        };
        match self.auth.device_trusted(a).await {
            Ok(true) => {}
            Ok(false) => return error_reply(id, AuthError::NotTrusted),
            Err(e) => return error_reply(id, e),
        }
        let changed = || ServerMsg::event(Ev::RoomsChanged(Empty {}));
        let r: Result<S, RoomError> = match body {
            C::CreateRoom(m) => {
                let pw = (!m.password.is_empty()).then_some(m.password.as_str());
                let layout = crate::rooms::Layout {
                    category: m.category.clone(),
                    position: m.position,
                    max_members: m.max_members,
                };
                let r = self
                    .rooms
                    .create_with(a, &m.name, m.private, pw, m.persistent, layout)
                    .await;
                if r.is_ok() {
                    self.hub.broadcast(&changed());
                }
                r.map(|room_id| S::RoomCreated(nexus_proto::RoomRef { room_id }))
            }
            C::ListRooms(_) => match self.rooms.account_count().await {
                Err(e) => Err(e),
                Ok(accounts) => self.rooms.list(a).await.map(|v| {
                    S::Rooms(nexus_proto::Rooms {
                        online: self.hub.online_accounts() as u32,
                        accounts,
                        rooms: v
                            .into_iter()
                            .map(|r| nexus_proto::RoomInfo {
                                id: r.id,
                                name: r.name,
                                private: r.private,
                                persistent: r.persistent,
                                details_hidden: r.owner_id.is_none(),
                                owner_id: r.owner_id.unwrap_or(0),
                                members: r.members.unwrap_or_default(),
                                category: r.category,
                                position: r.position,
                                max_members: r.max_members,
                                member_count: r.member_count,
                            })
                            .collect(),
                    })
                }),
            },
            C::JoinRoom(m) => {
                let pw = (!m.password.is_empty()).then_some(m.password.as_str());
                match self.rooms.join(a, m.room_id, pw).await {
                    Ok(prev) => match self.entered(a, m.room_id, prev).await {
                        Ok(()) => Ok(S::Ok(Empty {})),
                        Err(e) => return error_reply(id, e),
                    },
                    Err(e) => Err(e),
                }
            }
            C::LeaveRoom(_) => {
                self.leave_room(a);
                Ok(S::Ok(Empty {}))
            }
            C::UpdateRoom(m) => {
                let mut r = Ok(());
                if m.name.is_some() || m.private.is_some() || m.password.is_some() {
                    r = self
                        .rooms
                        .update(
                            a,
                            m.room_id,
                            m.name.as_deref(),
                            m.private,
                            m.password.as_deref(),
                        )
                        .await;
                }
                if r.is_ok() {
                    r = self
                        .rooms
                        .update_layout(
                            a,
                            m.room_id,
                            m.category.as_deref(),
                            m.position,
                            m.max_members,
                        )
                        .await;
                }
                if r.is_ok() {
                    self.hub.broadcast(&changed());
                }
                r.map(|_| S::Ok(Empty {}))
            }
            C::TransferRoom(m) => {
                let r = self.rooms.transfer(a, m.room_id, m.new_owner_id).await;
                if r.is_ok() {
                    self.hub.broadcast(&changed());
                }
                r.map(|_| S::Ok(Empty {}))
            }
            C::DeleteRoom(m) => match self.rooms.delete(a, m.room_id).await {
                Ok(evicted) => {
                    self.ds.lock().unwrap().drop_room(m.room_id);
                    if let Some(chat) = self.chat()
                        && let Err(e) = chat.purge_room(m.room_id).await
                    {
                        tracing::warn!("chat purge: {e}");
                    }
                    if let Some(sfu) = self.sfu() {
                        for d in &evicted {
                            let _ = sfu.leave(*d);
                        }
                    }
                    self.hub.send_many(
                        evicted,
                        &ServerMsg::event(Ev::RoomDeleted(nexus_proto::RoomRef {
                            room_id: m.room_id,
                        })),
                    );
                    self.hub.broadcast(&changed());
                    Ok(S::Ok(Empty {}))
                }
                Err(e) => Err(e),
            },
            C::MlsGroupCreated(m) => {
                return self.mls_reply(id, a, m.room_id, |ds, now| {
                    ds.group_created(m.room_id, a.device_id, m.group_info, now)
                });
            }
            C::MlsCommit(m) => {
                return self.mls_reply(id, a, m.room_id, |ds, now| {
                    ds.commit(m.room_id, a.device_id, m.epoch, m.commit, m.group_info, now)
                });
            }
            C::SendRoomMessage(_)
            | C::EditRoomMessage(_)
            | C::DeleteRoomMessage(_)
            | C::RoomHistory(_) => return self.handle_chat(id, a, body).await,
            C::Moderate(m) => return self.handle_moderate(id, a, m).await,
            C::RoomSignal(m) => {
                if self.rooms.room_of(a.device_id) != Some(m.room_id) {
                    return ServerMsg::error(id, "not_in_room", "вы не в этой комнате", 0);
                }
                if m.data.is_empty() || m.data.len() > crate::mls_ds::MAX_MLS_BYTES {
                    return ServerMsg::error(
                        id,
                        "bad_size",
                        "пустые или слишком большие данные",
                        0,
                    );
                }
                let members: Vec<i64> = self
                    .rooms
                    .members(m.room_id)
                    .into_iter()
                    .map(|(d, _)| d)
                    .filter(|&d| d != a.device_id && (m.to_device == 0 || d == m.to_device))
                    .collect();
                if m.to_device != 0 && members.is_empty() {
                    return ServerMsg::error(id, "not_in_room", "получатель не в этой комнате", 0);
                }
                let ev = ServerMsg::event(Ev::RoomSignal(nexus_proto::RoomSignal {
                    room_id: m.room_id,
                    to_device: m.to_device,
                    data: m.data,
                    from_device: a.device_id,
                    from_account: a.account_id,
                }));
                self.hub.send_many(members, &ev);
                Ok(S::Ok(Empty {}))
            }
            C::MediaOffer(o) => {
                let Some(room) = self.rooms.room_of(a.device_id) else {
                    return ServerMsg::error(
                        id,
                        "media_not_in_room",
                        "сначала войдите в комнату",
                        0,
                    );
                };
                let Some(sfu) = self.sfu() else {
                    return ServerMsg::error(
                        id,
                        "media_unavailable",
                        "голосовой сервер не запущен",
                        5,
                    );
                };
                if o.sdp.len() > 16 * 1024 {
                    return ServerMsg::error(id, "media_bad_offer", "слишком большое SDP", 0);
                }
                return match sfu.join(a.device_id, room, o.sdp).await {
                    Ok(sdp) => {
                        if matches!(self.moderation.muted(a.account_id).await, Ok(Some(_))) {
                            let _ = sfu.mute(a.device_id, true);
                        }
                        ServerMsg::new(id, S::MediaAnswer(nexus_proto::Sdp { sdp }))
                    }
                    Err(SfuError::BadOffer(e)) => {
                        ServerMsg::error(id, "media_bad_offer", format!("неверное SDP: {e}"), 0)
                    }
                    Err(SfuError::Stopped) => {
                        ServerMsg::error(id, "media_unavailable", "голосовой сервер не запущен", 5)
                    }
                };
            }
            _ => unreachable!("not a room message"),
        };
        match r {
            Ok(b) => ServerMsg::new(id, b),
            Err(e) => {
                let code = match &e {
                    RoomError::BadName => "room_bad_name",
                    RoomError::BadPassword => "room_bad_password",
                    RoomError::AlreadyOwnsRoom => "room_already_owned",
                    RoomError::PersistentNotAllowed => "room_persistent_forbidden",
                    RoomError::NotFound => "room_not_found",
                    RoomError::Forbidden => "forbidden",
                    RoomError::WrongPassword => "room_wrong_password",
                    RoomError::TargetOwnsRoom => "room_target_owns_room",
                    RoomError::Full => "room_full",
                    RoomError::BadLimit => "room_bad_limit",
                    RoomError::BadCategory => "room_bad_category",
                    RoomError::Db(err) => {
                        tracing::error!("db error: {err}");
                        "internal"
                    }
                };
                ServerMsg::error(id, code, e.to_string(), 0)
            }
        }
    }
}

impl Gateway {
    /// Ответ на сообщение MLS (автор применяет свой Commit по подтверждению сервера).
    fn mls_reply(
        &self,
        id: u64,
        a: Authed,
        room_id: i64,
        f: impl FnOnce(&mut Ds, u64) -> Result<Vec<crate::mls_ds::Out>, DsError>,
    ) -> ServerMsg {
        if self.rooms.room_of(a.device_id) != Some(room_id) {
            return ServerMsg::error(id, "mls_not_in_room", "вы не в этой комнате", 0);
        }
        let now = self.now_ms();
        let r = f(&mut self.ds.lock().unwrap(), now);
        match r {
            Ok(outs) => {
                // Задания самому автору уйдут после этого ответа: conn_loop пишет ответ раньше,
                // чем читает очередь событий.
                self.dispatch(outs);
                ServerMsg::new(id, S::Ok(Empty {}))
            }
            Err(e) => {
                let code = match e {
                    DsError::NoSuchOp => "mls_no_such_op",
                    DsError::StaleEpoch => "mls_stale_epoch",
                    DsError::TooLarge => "mls_too_large",
                    DsError::Empty => "mls_empty",
                };
                ServerMsg::error(id, code, e.to_string(), 0)
            }
        }
    }
}

fn proto_message(m: crate::chat::ChatMessage) -> nexus_proto::RoomMessage {
    nexus_proto::RoomMessage {
        id: m.id,
        room_id: m.room_id,
        sender_account: m.sender_account,
        sender_device: m.sender_device,
        epoch: m.epoch,
        ciphertext: m.ciphertext,
        created_at: m.created_at,
        edited_at: m.edited_at.unwrap_or(0),
    }
}

impl Gateway {
    /// Разослать событие всем устройствам в комнате.
    fn to_room(&self, room_id: i64, ev: Ev) {
        let msg = ServerMsg::event(ev);
        self.hub.send_many(
            self.rooms.members(room_id).into_iter().map(|(d, _)| d),
            &msg,
        );
    }

    /// Чат комнаты: только для тех, кто сейчас в этой комнате.
    async fn handle_chat(&self, id: u64, a: Authed, body: C) -> ServerMsg {
        let Some(chat) = self.chat().cloned() else {
            return ServerMsg::error(id, "chat_unavailable", "чат не настроен", 5);
        };
        let here = self.rooms.room_of(a.device_id);
        let in_room = |room: i64| here == Some(room);
        let r: Result<S, ChatError> = match body {
            C::SendRoomMessage(m) => {
                if !in_room(m.room_id) {
                    return ServerMsg::error(id, "chat_not_in_room", "вы не в этой комнате", 0);
                }
                match chat
                    .post(m.room_id, a.account_id, a.device_id, m.epoch, m.ciphertext)
                    .await
                {
                    Ok(msg) => {
                        let sent = S::RoomMessageSent(nexus_proto::RoomMessageSent {
                            message_id: msg.id,
                            created_at: msg.created_at,
                        });
                        self.to_room(m.room_id, Ev::RoomMessage(proto_message(msg)));
                        Ok(sent)
                    }
                    Err(e) => Err(e),
                }
            }
            C::EditRoomMessage(m) => match chat.get(m.message_id).await {
                Ok(old) if !in_room(old.room_id) => Err(ChatError::Forbidden),
                Ok(_) => match chat
                    .edit(m.message_id, a.account_id, m.epoch, m.ciphertext)
                    .await
                {
                    Ok(msg) => {
                        self.to_room(msg.room_id, Ev::RoomMessage(proto_message(msg)));
                        Ok(S::Ok(Empty {}))
                    }
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            },
            C::DeleteRoomMessage(m) => match chat.get(m.message_id).await {
                Ok(msg) => {
                    let own = msg.sender_account == a.account_id;
                    let allowed = own
                        || self
                            .rooms
                            .can_moderate(a.account_id, msg.room_id)
                            .await
                            .unwrap_or(false);
                    if !allowed {
                        Err(ChatError::Forbidden)
                    } else {
                        match chat.delete(m.message_id).await {
                            Ok(msg) => {
                                if !own {
                                    let _ = self
                                        .rooms
                                        .audit_action(
                                            a.account_id,
                                            "chat.delete",
                                            format!(
                                                "room:{} message:{} author:{}",
                                                msg.room_id, msg.id, msg.sender_account
                                            ),
                                        )
                                        .await;
                                }
                                self.to_room(
                                    msg.room_id,
                                    Ev::RoomMessageDeleted(nexus_proto::RoomMessageDeleted {
                                        room_id: msg.room_id,
                                        message_id: msg.id,
                                    }),
                                );
                                Ok(S::Ok(Empty {}))
                            }
                            Err(e) => Err(e),
                        }
                    }
                }
                Err(e) => Err(e),
            },
            C::RoomHistory(h) => {
                if !in_room(h.room_id) {
                    return ServerMsg::error(id, "chat_not_in_room", "вы не в этой комнате", 0);
                }
                chat.history(h.room_id, h.before_id, h.limit)
                    .await
                    .map(|v| {
                        S::RoomMessages(nexus_proto::RoomMessages {
                            messages: v.into_iter().map(proto_message).collect(),
                        })
                    })
            }
            _ => unreachable!("not a chat message"),
        };
        match r {
            Ok(b) => ServerMsg::new(id, b),
            Err(e) => {
                let code = match &e {
                    ChatError::NotFound => "chat_not_found",
                    ChatError::Forbidden => "forbidden",
                    ChatError::BadSize => "chat_bad_size",
                    ChatError::Db(err) => {
                        tracing::error!("chat db: {err}");
                        "internal"
                    }
                };
                ServerMsg::error(id, code, e.to_string(), 0)
            }
        }
    }
}

impl Gateway {
    async fn handle_moderate(&self, id: u64, a: Authed, m: nexus_proto::Moderate) -> ServerMsg {
        let me = Some(a.account_id);
        let target = m.target_account;
        let duration = (m.duration_s > 0).then_some(m.duration_s);
        let md = &self.moderation;
        let action = ModAction::try_from(m.action).unwrap_or(ModAction::Unspecified);
        let r: Result<(), ModError> = async {
            match action {
                ModAction::Mute => {
                    let until = md.mute(me, target, duration, &m.reason).await?;
                    self.apply_mute(target, true);
                    self.notice(target, action, m.reason, until.unwrap_or(0), 0);
                }
                ModAction::Unmute => {
                    md.unmute(me, target).await?;
                    self.apply_mute(target, false);
                    self.notice(target, action, String::new(), 0, 0);
                }
                ModAction::Move => {
                    md.check(me, target, Action::Move).await?;
                    let devices = self.rooms.devices_of(target);
                    if devices.is_empty() {
                        return Err(ModError::NotFound);
                    }
                    for (d, _) in devices {
                        let who = Authed {
                            account_id: target,
                            device_id: d,
                        };
                        match self.rooms.force_join(who, m.room_id).await {
                            Ok(prev) => {
                                if self.entered(who, m.room_id, prev).await.is_err() {
                                    tracing::warn!("move: device {d} state update failed");
                                }
                            }
                            Err(RoomError::NotFound) => return Err(ModError::NotFound),
                            Err(e) => {
                                tracing::warn!("move: {e}");
                                return Err(ModError::NotFound);
                            }
                        }
                    }
                    md.log_action(
                        a.account_id,
                        target,
                        "mod.move",
                        format!("room:{}", m.room_id),
                    )
                    .await?;
                    self.notice(target, action, m.reason, 0, m.room_id);
                }
                ModAction::Kick => {
                    md.check(me, target, Action::Kick).await?;
                    let devices = self.rooms.devices_of(target);
                    if devices.is_empty() {
                        return Err(ModError::NotFound);
                    }
                    let room = devices[0].1;
                    for (d, _) in devices {
                        self.leave_room(Authed {
                            account_id: target,
                            device_id: d,
                        });
                    }
                    md.log_action(a.account_id, target, "mod.kick", format!("room:{room}"))
                        .await?;
                    self.notice(target, action, m.reason, 0, room);
                }
                ModAction::Warn => {
                    md.warn(me, target, &m.reason).await?;
                    self.notice(target, action, m.reason, 0, 0);
                }
                ModAction::Ban => {
                    let until = md.ban(me, target, duration, m.devices, &m.reason).await?;
                    self.disconnect_banned(target, until, &m.reason);
                }
                ModAction::Unban => {
                    md.unban(me, target).await?;
                }
                ModAction::NoScreen | ModAction::AllowScreen => {
                    md.set_noscreen(me, target, action == ModAction::NoScreen)
                        .await?;
                    self.notice(target, action, m.reason, 0, 0);
                }
                ModAction::SetRole => {
                    let role = match m.role.as_str() {
                        "member" => Role::Member,
                        "moderator" => Role::Moderator,
                        "admin" => Role::Admin,
                        _ => return Err(ModError::Forbidden),
                    };
                    md.set_role(me, target, role).await?;
                    self.hub
                        .broadcast(&ServerMsg::event(Ev::RoomsChanged(Empty {})));
                }
                ModAction::Unspecified => return Err(ModError::Forbidden),
            }
            Ok(())
        }
        .await;
        match r {
            Ok(()) => ServerMsg::new(id, S::Ok(Empty {})),
            Err(e) => {
                let code = match &e {
                    ModError::Forbidden => "forbidden",
                    ModError::NotFound => "not_found",
                    ModError::TooLong => "ban_too_long",
                    ModError::BadReason => "bad_reason",
                    ModError::Db(err) => {
                        tracing::error!("moderation db: {err}");
                        "internal"
                    }
                };
                ServerMsg::error(id, code, e.to_string(), 0)
            }
        }
    }

    /// Забаненный выходит из комнат и отключается со всех устройств.
    pub fn disconnect_banned(&self, account: i64, until: Option<i64>, reason: &str) {
        for (d, _) in self.rooms.devices_of(account) {
            self.leave_room(Authed {
                account_id: account,
                device_id: d,
            });
        }
        let err = AuthError::Banned {
            until,
            reason: reason.to_string(),
        };
        let msg = ServerMsg::error(0, "banned", err.to_string(), 0);
        self.hub.send_many(self.hub.devices_of(account), &msg);
    }
}

fn user_info(u: crate::social::UserView) -> nexus_proto::UserInfo {
    nexus_proto::UserInfo {
        id: u.id,
        username: u.username,
        status: u.status,
        status_text: u.status_text,
    }
}

impl Gateway {
    async fn handle_social(&self, id: u64, a: Authed, body: C) -> ServerMsg {
        let me = a.account_id;
        let sc = &self.social;
        let hub = self.hub.clone();
        let online = move |x: i64| !hub.devices_of(x).is_empty();
        let users = |v: Vec<crate::social::UserView>| {
            S::Users(nexus_proto::Users {
                users: v.into_iter().map(user_info).collect(),
            })
        };
        let r: Result<S, SocialError> = async {
            Ok(match body {
                C::FindUser(f) => {
                    let uid = sc.find(&f.username).await?;
                    users(sc.view(me, vec![uid], &online).await?)
                }
                C::LookupUsers(l) => {
                    let mut ids = l.ids;
                    ids.truncate(200);
                    users(sc.view(me, ids, &online).await?)
                }
                C::FriendAction(f) => {
                    let t = f.account_id;
                    let touched = match FriendOp::try_from(f.op).unwrap_or(FriendOp::Unspecified) {
                        FriendOp::Request => sc.request(me, t).await?,
                        FriendOp::Accept => sc.respond(me, t, true).await?,
                        FriendOp::Decline => sc.respond(me, t, false).await?,
                        FriendOp::Cancel => sc.cancel(me, t).await?,
                        FriendOp::Remove => sc.remove_friend(me, t).await?,
                        // О блокировке заблокированный не узнаёт: уведомляем только себя, но у
                        // него пропадает дружба — тихо пересчитаем его список при следующем запросе.
                        FriendOp::Block => {
                            sc.block(me, t).await?;
                            crate::social::Touched(vec![me])
                        }
                        FriendOp::Unblock => sc.unblock(me, t).await?,
                        FriendOp::Unspecified => return Err(SocialError::NotAllowed),
                    };
                    self.social_changed(&touched.0);
                    // Новая дружба — сразу показать друг другу статусы.
                    for &x in &touched.0 {
                        self.push_presence(x);
                    }
                    S::Ok(Empty {})
                }
                C::ListSocial(_) => {
                    let l = sc.list(me, &online).await?;
                    let (st, text, fo) = sc.my_settings(me).await?;
                    let conv =
                        |v: Vec<crate::social::UserView>| v.into_iter().map(user_info).collect();
                    S::SocialList(nexus_proto::SocialList {
                        friends: conv(l.friends),
                        incoming: conv(l.incoming),
                        outgoing: conv(l.outgoing),
                        blocked: conv(l.blocked),
                        my_status: st,
                        my_status_text: text,
                        dm_friends_only: fo,
                    })
                }
                C::SetStatus(st) => {
                    let status = Status::parse(&st.status).ok_or(SocialError::BadStatus)?;
                    sc.set_status(me, status, &st.text).await?;
                    self.push_presence(me);
                    S::Ok(Empty {})
                }
                C::SetDmPrivacy(p) => {
                    sc.set_dm_friends_only(me, p.friends_only).await?;
                    S::Ok(Empty {})
                }
                _ => unreachable!("not a social message"),
            })
        }
        .await;
        match r {
            Ok(b) => ServerMsg::new(id, b),
            Err(e) => {
                let code = match &e {
                    SocialError::NotFound => "not_found",
                    SocialError::NotAllowed => "not_allowed",
                    SocialError::AlreadyFriends => "already_friends",
                    SocialError::AlreadyRequested => "already_requested",
                    SocialError::TooManyRequests => "too_many_requests",
                    SocialError::BadStatus => "bad_status",
                    SocialError::Db(err) => {
                        tracing::error!("social db: {err}");
                        "internal"
                    }
                };
                ServerMsg::error(id, code, e.to_string(), 0)
            }
        }
    }
}

fn dm_item(i: crate::dm::DmItem) -> nexus_proto::DmItem {
    nexus_proto::DmItem {
        id: i.id,
        peer_account: i.peer,
        from_account: i.from_account,
        from_device: i.from_device,
        kind: i.kind,
        epoch: i.epoch,
        data: i.data,
        created_at: i.created_at,
    }
}

impl Gateway {
    fn to_account(&self, account: i64, ev: Ev) {
        self.hub
            .send_many(self.hub.devices_of(account), &ServerMsg::event(ev));
    }

    /// Личные сообщения: только с подтверждённого устройства (оно участвует в E2EE).
    async fn handle_dm(&self, id: u64, a: Authed, body: C) -> ServerMsg {
        if matches!(
            body,
            C::BlobBegin(_) | C::BlobChunk(_) | C::BlobFinish(_) | C::BlobGet(_) | C::BlobDelete(_)
        ) {
            return self.handle_blob(id, a, body).await;
        }
        let Some(dm) = self.dm().cloned() else {
            return ServerMsg::error(id, "dm_unavailable", "личные сообщения не настроены", 5);
        };
        match self.auth.device_trusted(a).await {
            Ok(true) => {}
            Ok(false) => return error_reply(id, AuthError::NotTrusted),
            Err(e) => return error_reply(id, e),
        }
        let me = a.account_id;
        let r: Result<S, DmError> = async {
            Ok(match body {
                C::UploadKeyPackages(u) => {
                    let lr = (!u.last_resort.is_empty()).then_some(u.last_resort);
                    dm.upload_key_packages(a.device_id, u.packages, lr).await?;
                    S::KeyPackageCount(nexus_proto::KeyPackageCount {
                        count: dm.key_package_count(a.device_id).await? as u32,
                    })
                }
                C::ClaimKeyPackages(c) => {
                    let mut accs = c.account_ids;
                    accs.sort_unstable();
                    accs.dedup();
                    accs.truncate(2);
                    // Ключи чужих устройств — только тем, кому можно писать этому человеку.
                    for &acc in &accs {
                        if acc != me && !self.social.can_dm(me, acc).await.unwrap_or(false) {
                            return Err(DmError::NotAllowed);
                        }
                    }
                    let items = dm.claim_key_packages(a.device_id, accs).await?;
                    for (_, d, _) in &items {
                        if let Ok(n) = dm.key_package_count(*d).await
                            && n < 10
                        {
                            self.hub.send(
                                *d,
                                ServerMsg::event(Ev::KeyPackagesLow(
                                    nexus_proto::KeyPackageCount { count: n as u32 },
                                )),
                            );
                        }
                    }
                    S::KeyPackages(nexus_proto::KeyPackages {
                        items: items
                            .into_iter()
                            .map(
                                |(account_id, device_id, data)| nexus_proto::KeyPackageItem {
                                    account_id,
                                    device_id,
                                    data,
                                },
                            )
                            .collect(),
                    })
                }
                C::DmSend(m) => {
                    let kind = crate::dm::Kind::from_i32(m.kind).ok_or(DmError::BadSize)?;
                    if !self
                        .social
                        .can_dm(me, m.peer_account)
                        .await
                        .unwrap_or(false)
                    {
                        return Err(DmError::NotAllowed);
                    }
                    let sent = dm
                        .send(
                            me,
                            a.device_id,
                            m.peer_account,
                            kind,
                            m.epoch,
                            m.data,
                            m.to_devices,
                        )
                        .await?;
                    let reply = S::DmSent(nexus_proto::DmSent {
                        message_id: sent.item.id,
                        created_at: sent.item.created_at,
                    });
                    // Получателю собеседник — другая сторона; своим другим устройствам — peer.
                    let mine = self.hub.devices_of(me);
                    for d in sent.recipients {
                        let mut item = dm_item(sent.item.clone());
                        item.peer_account = if mine.contains(&d) {
                            m.peer_account
                        } else {
                            me
                        };
                        self.hub.send(d, ServerMsg::event(Ev::DmIncoming(item)));
                    }
                    reply
                }
                C::DmFetch(f) => S::DmBatch(nexus_proto::DmBatch {
                    items: dm
                        .fetch(a.device_id, f.after_id, f.limit)
                        .await?
                        .into_iter()
                        .map(dm_item)
                        .collect(),
                }),
                C::DmAck(k) => {
                    let mut ids = k.ids;
                    ids.truncate(500);
                    for (message_id, from, to) in dm.ack(a.device_id, ids).await? {
                        self.to_account(
                            from,
                            Ev::DmDelivered(nexus_proto::DmRef {
                                message_id,
                                peer_account: to,
                            }),
                        );
                    }
                    S::Ok(Empty {})
                }
                C::ArchivePut(p) => {
                    let mut items = p.items;
                    items.truncate(500);
                    dm.archive_put(
                        me,
                        items
                            .into_iter()
                            .map(|e| (e.message_id, e.peer_account, e.data))
                            .collect(),
                    )
                    .await?;
                    S::Ok(Empty {})
                }
                C::ArchiveFetch(f) => S::ArchiveEntries(nexus_proto::ArchiveEntries {
                    items: dm
                        .archive_fetch(me, f.peer_account, f.before_id, f.limit)
                        .await?
                        .into_iter()
                        .map(|i| nexus_proto::ArchiveEntry {
                            message_id: i.message_id,
                            peer_account: i.peer,
                            data: i.data,
                            created_at: i.created_at,
                        })
                        .collect(),
                }),
                C::DmDelete(d) => {
                    if d.for_all {
                        let peer = dm.delete_for_all(me, d.message_id).await?;
                        for (acc, other) in [(me, peer), (peer, me)] {
                            self.to_account(
                                acc,
                                Ev::DmDeleted(nexus_proto::DmRef {
                                    message_id: d.message_id,
                                    peer_account: other,
                                }),
                            );
                        }
                    } else {
                        dm.delete_for_me(me, d.message_id).await?;
                    }
                    S::Ok(Empty {})
                }
                _ => unreachable!("not a dm message"),
            })
        }
        .await;
        match r {
            Ok(b) => ServerMsg::new(id, b),
            Err(e) => {
                let code = match &e {
                    DmError::NotAllowed => "dm_not_allowed",
                    DmError::NotFound => "not_found",
                    DmError::StaleEpoch => "dm_stale_epoch",
                    DmError::BadSize => "dm_bad_size",
                    DmError::BadRecipients => "dm_bad_recipients",
                    DmError::TooManyKeyPackages => "too_many_key_packages",
                    DmError::QuotaExceeded => "quota_exceeded",
                    DmError::Db(err) => {
                        tracing::error!("dm db: {err}");
                        "internal"
                    }
                };
                ServerMsg::error(id, code, e.to_string(), 0)
            }
        }
    }
}

impl Gateway {
    async fn handle_blob(&self, id: u64, a: Authed, body: C) -> ServerMsg {
        let Some(bl) = self.blobs.get().cloned() else {
            return ServerMsg::error(id, "blobs_unavailable", "вложения не настроены", 5);
        };
        match self.auth.device_trusted(a).await {
            Ok(true) => {}
            Ok(false) => return error_reply(id, AuthError::NotTrusted),
            Err(e) => return error_reply(id, e),
        }
        let me = a.account_id;
        let r: Result<S, BlobError> = async {
            Ok(match body {
                C::BlobBegin(b) => S::BlobStarted(nexus_proto::BlobStarted {
                    blob_id: bl.begin(me, b.size).await?,
                    chunk_size: crate::blobs::CHUNK as u32,
                }),
                C::BlobChunk(c) => S::BlobProgress(nexus_proto::BlobProgress {
                    received: bl.chunk(me, &c.blob_id, c.offset, &c.data)?,
                }),
                C::BlobFinish(f) => {
                    bl.finish(me, &f.blob_id).await?;
                    S::Ok(Empty {})
                }
                C::BlobGet(g) => {
                    let total_size = bl.size(&g.blob_id).await?;
                    S::BlobData(nexus_proto::BlobData {
                        data: bl.read(&g.blob_id, g.offset, g.length).await?,
                        total_size,
                    })
                }
                C::BlobDelete(d) => {
                    bl.delete(me, &d.blob_id).await?;
                    S::Ok(Empty {})
                }
                _ => unreachable!("not a blob message"),
            })
        }
        .await;
        match r {
            Ok(b) => ServerMsg::new(id, b),
            Err(e) => {
                let code = match &e {
                    BlobError::TooLarge => "blob_too_large",
                    BlobError::UserQuota => "quota_exceeded",
                    BlobError::ServerFull => "server_storage_full",
                    BlobError::NotFound => "not_found",
                    BlobError::BadChunk => "blob_bad_chunk",
                    BlobError::Incomplete => "blob_incomplete",
                    BlobError::Io(err) => {
                        tracing::error!("blob io: {err}");
                        "internal"
                    }
                    BlobError::Db(err) => {
                        tracing::error!("blob db: {err}");
                        "internal"
                    }
                };
                ServerMsg::error(id, code, e.to_string(), 0)
            }
        }
    }
}

fn unauth(id: u64) -> ServerMsg {
    ServerMsg::error(id, "unauthenticated", "нужен вход", 0)
}

fn bin(m: ServerMsg) -> Message {
    Message::Binary(m.encode_to_vec().into())
}

fn session(s: crate::auth::NewSession) -> S {
    S::Session(Session {
        token: s.token,
        account_id: s.account_id,
        device_id: s.device_id,
        new_device: s.new_device,
    })
}

fn device(d: Option<nexus_proto::Device>) -> Option<DeviceInfo> {
    let d = d?;
    let alg = match d.alg.as_str() {
        "ed25519" => KeyAlg::Ed25519,
        _ => return None,
    };
    if d.name.chars().count() > 64 || d.hw_fingerprint.len() > 256 {
        return None;
    }
    Some(DeviceInfo {
        key: d.key,
        alg,
        hw_fingerprint: (!d.hw_fingerprint.is_empty()).then_some(d.hw_fingerprint),
        name: if d.name.is_empty() {
            "Компьютер".into()
        } else {
            d.name
        },
    })
}

fn error_reply(id: u64, e: AuthError) -> ServerMsg {
    let (code, retry) = match &e {
        AuthError::InvalidUsername => ("invalid_username", 0),
        AuthError::UsernameTaken => ("username_taken", 0),
        AuthError::Password(_) => ("weak_password", 0),
        AuthError::RateLimited => ("rate_limited", 60),
        AuthError::DraftNotFound => ("draft_not_found", 0),
        AuthError::TelegramAlreadyUsed => ("telegram_used", 0),
        AuthError::CodeNotSent => ("code_not_sent", 0),
        AuthError::CodeInvalid { .. } => ("code_invalid", 0),
        AuthError::CodeExpired => ("code_expired", 0),
        AuthError::CodeResendTooSoon(s) => ("code_resend_too_soon", *s),
        AuthError::NotVerified => ("not_verified", 0),
        AuthError::BadKey => ("bad_key", 0),
        AuthError::DeviceBoundToOtherAccount => ("device_bound", 0),
        AuthError::HardwareBoundToOtherAccount => ("hardware_bound", 0),
        AuthError::InvalidCredentials => ("invalid_credentials", 0),
        AuthError::AccountLocked { retry_after } => ("account_locked", *retry_after),
        AuthError::PendingApproval => ("pending_approval", 0),
        AuthError::SessionInvalid => ("session_invalid", 0),
        AuthError::BadSignature => ("bad_signature", 0),
        AuthError::NotTrusted => ("device_not_trusted", 0),
        AuthError::AlreadyTrusted => ("device_already_trusted", 0),
        AuthError::LinkNotFound => ("link_not_found", 0),
        AuthError::BadCertificate => ("bad_certificate", 0),
        AuthError::Banned { .. } => ("banned", 0),
        AuthError::Db(err) => {
            tracing::error!("db error: {err}");
            ("internal", 0)
        }
    };
    ServerMsg::error(id, code, e.to_string(), retry)
}
