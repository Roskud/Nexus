//! Гибрид P2P/SFU для трансляций (этап 2): виртуальная сеть с NAT + настоящий str0m.
//!
//! str0m — sans-IO, поэтому сеть и время здесь полностью виртуальные и детерминированные:
//! * NAT-роутеры по RFC 4787: отображение (endpoint-independent или зависимое от адресата — symmetric)
//!   и фильтрация (full cone / address-restricted / port-restricted);
//! * сервер NEXUS: SFU (ICE-lite) и встроенный STUN-ответчик на том же порту — клиенты узнают свой
//!   внешний адрес (server-reflexive кандидат). TURN не нужен: запасной путь — сам SFU;
//! * стример и зритель за своими NAT; трансляция идёт напрямую (P2P), если ICE соединился, иначе
//!   через SFU.
//!
//! Сценарии:
//!   matrix  — соединяется ли P2P для каждой пары типов NAT и за сколько;
//!   switch  — переход P2P → SFU (пришёл 5-й зритель): «сначала подключить» против «сначала отключить»;
//!   drop    — P2P-путь внезапно пропал (сменилась сеть / истёк NAT): автоматический переход на SFU.
//!
//! cargo run --release -- [matrix|switch|drop|all]

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use str0m::change::{SdpAnswer, SdpOffer};
use str0m::crypto::from_feature_flags;
use str0m::ice::{StunMessage, TransId};
use str0m::media::{Direction, KeyframeRequestKind, MediaKind, Mid, Pt};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{RtpWrite, SeqNo};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};

// ---------------------------------------------------------------- NAT и сеть

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NatType {
    /// Без NAT (публичный адрес).
    Open,
    FullCone,
    Restricted,
    PortRestricted,
    Symmetric,
}

impl NatType {
    const ALL: [NatType; 5] = [NatType::Open, NatType::FullCone, NatType::Restricted, NatType::PortRestricted, NatType::Symmetric];
    fn name(self) -> &'static str {
        match self {
            NatType::Open => "без NAT",
            NatType::FullCone => "full cone",
            NatType::Restricted => "restricted",
            NatType::PortRestricted => "port-restricted",
            NatType::Symmetric => "symmetric",
        }
    }
}

struct Nat {
    typ: NatType,
    public_ip: IpAddr,
    next_port: u16,
    map: HashMap<(SocketAddr, Option<SocketAddr>), u16>,
    rev: HashMap<u16, SocketAddr>,
    allowed: HashSet<(u16, SocketAddr)>,
    allowed_ip: HashSet<(u16, IpAddr)>,
}

impl Nat {
    fn new(typ: NatType, public_ip: IpAddr) -> Self {
        Self { typ, public_ip, next_port: 40000, map: HashMap::new(), rev: HashMap::new(), allowed: HashSet::new(), allowed_ip: HashSet::new() }
    }

    fn outbound(&mut self, src: SocketAddr, dst: SocketAddr) -> SocketAddr {
        let key = if self.typ == NatType::Symmetric { (src, Some(dst)) } else { (src, None) };
        let port = match self.map.get(&key) {
            Some(p) => *p,
            None => {
                let p = self.next_port;
                self.next_port += 1;
                self.map.insert(key, p);
                self.rev.insert(p, src);
                p
            }
        };
        self.allowed.insert((port, dst));
        self.allowed_ip.insert((port, dst.ip()));
        SocketAddr::new(self.public_ip, port)
    }

    fn inbound(&self, port: u16, from: SocketAddr) -> Option<SocketAddr> {
        let host = *self.rev.get(&port)?;
        let ok = match self.typ {
            NatType::Open | NatType::FullCone => true,
            NatType::Restricted => self.allowed_ip.contains(&(port, from.ip())),
            NatType::PortRestricted | NatType::Symmetric => self.allowed.contains(&(port, from)),
        };
        ok.then_some(host)
    }
}

struct Packet {
    from: SocketAddr,
    to: SocketAddr,
    data: Vec<u8>,
}

struct Net {
    nats: Vec<Nat>,
    /// Частный IP хоста → индекс его NAT.
    behind: HashMap<IpAddr, usize>,
    /// Публичный IP NAT → индекс.
    public: HashMap<IpAddr, usize>,
    server_ip: IpAddr,
    queue: BinaryHeap<Reverse<(u64, u64)>>,
    pkts: HashMap<u64, Packet>,
    seq: u64,
    /// Обрыв прямого пути: пакеты между клиентами (не через сервер) теряются.
    p2p_broken: bool,
    rng: u64,
}

impl Net {
    fn jitter(&mut self) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng % 3000
    }

    /// Отправка с хоста `from` (частный адрес) на адрес `to` в момент `now_us`.
    fn send(&mut self, now_us: u64, from: SocketAddr, to: SocketAddr, data: Vec<u8>) {
        let src_nat = self.behind.get(&from.ip()).copied();
        let dst_nat_private = self.behind.get(&to.ip()).copied();
        // Один и тот же NAT (одна квартира/офис): доставка напрямую по локальной сети.
        if src_nat.is_some() && src_nat == dst_nat_private {
            return self.push(now_us + 1000, Packet { from, to, data });
        }
        // Частный адрес другой сети недостижим.
        if dst_nat_private.is_some() {
            return;
        }
        let seen_src = match src_nat {
            Some(n) => self.nats[n].outbound(from, to),
            None => from,
        };
        let to_server = to.ip() == self.server_ip || from.ip() == self.server_ip;
        if !to_server && self.p2p_broken {
            return;
        }
        // Задержка в одну сторону: клиент↔сервер 25 мс, клиент↔клиент напрямую 15 мс (+ джиттер до 3 мс).
        let delay = if to_server { 25_000 } else { 15_000 } + self.jitter();
        let final_to = match self.public.get(&to.ip()) {
            Some(&n) => match self.nats[n].inbound(to.port(), seen_src) {
                Some(host) => host,
                None => return, // отфильтровано NAT-ом
            },
            None => to,
        };
        self.push(now_us + delay, Packet { from: seen_src, to: final_to, data });
    }

    fn push(&mut self, t: u64, p: Packet) {
        self.seq += 1;
        self.queue.push(Reverse((t, self.seq)));
        self.pkts.insert(self.seq, p);
    }
}

// ---------------------------------------------------------------- участники

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Link {
    /// Стример → сервер (публикация).
    Publish,
    /// Сервер ← стример (на сервере).
    SrvPublish,
    /// Сервер → зритель (на сервере).
    SrvSubscribe,
    /// Зритель ← сервер.
    Subscribe,
    /// Стример → зритель напрямую.
    P2pSend,
    /// Зритель ← стример напрямую.
    P2pRecv,
}

struct Peer {
    link: Link,
    rtc: Rtc,
    mid: Option<Mid>,
    next: Instant,
    connected_at: Option<u64>,
}

struct Host {
    addr: SocketAddr,
    peers: Vec<Peer>,
    stun_tx: Option<TransId>,
    srflx: Option<SocketAddr>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Strategy {
    /// Зритель принимает оба пути, P2P закрывается после первого ключевого кадра через SFU.
    MakeBeforeBreak,
    /// Сначала закрыть P2P, затем начать через SFU.
    BreakBeforeMake,
}

#[derive(Default, Debug)]
struct Report {
    p2p_connected_ms: Option<u64>,
    sfu_connected_ms: Option<u64>,
    frames_sent: u64,
    frames_played: u64,
    played_p2p: u64,
    played_sfu: u64,
    duplicates: u64,
    waiting_key_dropped: u64,
    max_gap_ms: u64,
    frozen_ms: u64,
    switch_done_ms: Option<u64>,
    switch_started_ms: Option<u64>,
}

struct World {
    base: Instant,
    now: u64,
    net: Net,
    server: Host,
    streamer: Host,
    viewer: Host,
    // логика приложения
    p2p_sending: bool,
    sfu_publishing: bool,
    force_key: bool,
    frame_id: u64,
    next_frame: u64,
    // зритель
    last_id: Option<u64>,
    need_key: bool,
    last_play_us: Option<u64>,
    last_rx_us: u64,
    switching_to_sfu: bool,
    /// Непрерывная цепочка кадров через SFU от ключевого: (последний номер, длина).
    sfu_chain: Option<(u64, u32)>,
    /// Порог сторожа: нет кадров по P2P столько мс — переходим на SFU.
    watchdog_ms: u64,
    #[allow(dead_code)]
    strategy: Strategy,
    r: Report,
}

const SERVER: &str = "198.51.100.10:3478";
/// Учётные данные запроса внешнего адреса: в продукте выдаются сервером через signaling на сессию,
/// поэтому встроенный STUN-ответчик не работает как открытый отражатель для посторонних.
const STUN_USER: &str = "nexus-stun:session-1";
const STUN_KEY: &[u8] = b"per-session-secret-from-signaling";

fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    use hmac::{Hmac, Mac};
    let mut m = Hmac::<sha1::Sha1>::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}
const FRAME_US: u64 = 33_333;
const PT: u8 = 102;

fn ts(base: Instant, us: u64) -> Instant {
    base + Duration::from_micros(us)
}

impl World {
    fn new(streamer_nat: NatType, viewer_nat: NatType, strategy: Strategy) -> Self {
        let server_addr: SocketAddr = SERVER.parse().unwrap();
        let mut nats = Vec::new();
        let mut behind = HashMap::new();
        let mut public = HashMap::new();
        let mut host_addr = |nat: NatType, private: &str, public_ip: Ipv4Addr| -> SocketAddr {
            if nat == NatType::Open {
                return SocketAddr::new(IpAddr::V4(public_ip), 5000);
            }
            let p: SocketAddr = private.parse().unwrap();
            nats.push(Nat::new(nat, IpAddr::V4(public_ip)));
            behind.insert(p.ip(), nats.len() - 1);
            public.insert(IpAddr::V4(public_ip), nats.len() - 1);
            p
        };
        let s_addr = host_addr(streamer_nat, "10.0.0.2:5000", Ipv4Addr::new(203, 0, 113, 1));
        let v_addr = host_addr(viewer_nat, "10.1.0.2:5000", Ipv4Addr::new(203, 0, 113, 2));
        let host = |addr| Host { addr, peers: Vec::new(), stun_tx: None, srflx: None };
        World {
            base: Instant::now(),
            now: 0,
            net: Net {
                nats,
                behind,
                public,
                server_ip: server_addr.ip(),
                queue: BinaryHeap::new(),
                pkts: HashMap::new(),
                seq: 0,
                p2p_broken: false,
                rng: 0x1234_5678_9abc_def1,
            },
            server: host(server_addr),
            streamer: host(s_addr),
            viewer: host(v_addr),
            p2p_sending: false,
            sfu_publishing: false,
            force_key: true,
            frame_id: 0,
            next_frame: 0,
            last_id: None,
            need_key: true,
            last_play_us: None,
            last_rx_us: 0,
            switching_to_sfu: false,
            sfu_chain: None,
            watchdog_ms: 300,
            strategy,
            r: Report::default(),
        }
    }

    fn host_mut(&mut self, h: u8) -> &mut Host {
        match h {
            0 => &mut self.server,
            1 => &mut self.streamer,
            _ => &mut self.viewer,
        }
    }

    // ---------- STUN: узнать свой внешний адрес у сервера
    fn stun_discover(&mut self, h: u8) {
        let tx = TransId::new();
        let msg = StunMessage::binding_request(STUN_USER, tx, false, 0, 0, false);
        let mut buf = vec![0u8; 512];
        let n = msg.to_bytes(Some(STUN_KEY), &mut buf, hmac_sha1).unwrap();
        buf.truncate(n);
        let host = self.host_mut(h);
        host.stun_tx = Some(tx);
        let from = host.addr;
        let to: SocketAddr = SERVER.parse().unwrap();
        let now = self.now;
        self.net.send(now, from, to, buf);
    }

    // ---------- соединения
    fn new_rtc(lite: bool) -> Rtc {
        Rtc::builder().set_rtp_mode(true).set_ice_lite(lite).enable_h264(true).build(Instant::now())
    }

    fn connect(&mut self, a: u8, a_link: Link, b: u8, b_link: Link, dir_a: Direction) {
        let now = ts(self.base, self.now);
        let a_lite = a == 0;
        let b_lite = b == 0;
        let mut ra = Self::new_rtc(a_lite);
        let mut rb = Self::new_rtc(b_lite);
        for (rtc, h) in [(&mut ra, a), (&mut rb, b)] {
            let host = self.host_mut(h);
            rtc.add_local_candidate(Candidate::host(host.addr, "udp").unwrap()).unwrap();
            if let Some(s) = host.srflx {
                // Без NAT внешний адрес совпадает с локальным — str0m отклонит дубликат, это нормально.
                let _ = rtc.add_local_candidate(Candidate::server_reflexive(s, host.addr, "udp").unwrap());
            }
        }
        let mut api = ra.sdp_api();
        let mid = api.add_media(MediaKind::Video, dir_a, None, None, None);
        let (offer, pending) = api.apply().unwrap();
        let offer = SdpOffer::from_sdp_string(&offer.to_sdp_string()).unwrap();
        let answer = rb.sdp_api().accept_offer(offer).unwrap();
        let answer = SdpAnswer::from_sdp_string(&answer.to_sdp_string()).unwrap();
        ra.sdp_api().accept_answer(pending, answer).unwrap();
        self.host_mut(a).peers.push(Peer { link: a_link, rtc: ra, mid: Some(mid), next: now, connected_at: None });
        self.host_mut(b).peers.push(Peer { link: b_link, rtc: rb, mid: Some(mid), next: now, connected_at: None });
        self.drive_all();
    }

    fn close(&mut self, link_a: Link, link_b: Link) {
        self.streamer.peers.retain(|p| p.link != link_a && p.link != link_b);
        self.viewer.peers.retain(|p| p.link != link_a && p.link != link_b);
    }

    // ---------- цикл
    fn drive_all(&mut self) {
        for h in 0..3u8 {
            let n = self.host_mut(h).peers.len();
            for i in 0..n {
                self.drive(h, i);
            }
        }
    }

    fn drive(&mut self, h: u8, i: usize) {
        loop {
            let out = {
                let host = self.host_mut(h);
                let Some(p) = host.peers.get_mut(i) else { return };
                if !p.rtc.is_alive() {
                    p.next = p.next.max(Instant::now()) + Duration::from_secs(3600);
                    return;
                }
                match p.rtc.poll_output() {
                    Ok(o) => o,
                    Err(_) => {
                        p.rtc.disconnect();
                        p.next += Duration::from_secs(3600);
                        return;
                    }
                }
            };
            match out {
                Output::Timeout(t) => {
                    self.host_mut(h).peers[i].next = t;
                    return;
                }
                Output::Transmit(t) => {
                    let now = self.now;
                    self.net.send(now, t.source, t.destination, t.contents.to_vec());
                }
                Output::Event(e) => self.on_event(h, i, e),
            }
        }
    }

    fn on_event(&mut self, h: u8, i: usize, e: Event) {
        let now = self.now;
        let link = self.host_mut(h).peers[i].link;
        match e {
            Event::Connected => {
                self.host_mut(h).peers[i].connected_at = Some(now);
                match link {
                    Link::P2pRecv => self.r.p2p_connected_ms = Some(now / 1000),
                    Link::Subscribe => self.r.sfu_connected_ms = Some(now / 1000),
                    _ => {}
                }
            }
            Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {}
            Event::KeyframeRequest(_) => match h {
                1 => self.force_key = true,
                0 => {
                    // Сервер пересылает запрос ключевого кадра стримеру.
                    if let Some(p) = self.server.peers.iter_mut().find(|p| p.link == Link::SrvPublish) {
                        let mid = p.mid.unwrap();
                        if let Some(rx) = p.rtc.direct_api().stream_rx_by_mid(mid, None) {
                            rx.request_keyframe(KeyframeRequestKind::Pli);
                        }
                    }
                }
                _ => {}
            },
            Event::RtpPacket(pkt) => match (h, link) {
                (0, Link::SrvPublish) => {
                    // SFU: переслать зрителю.
                    if let Some(p) = self.server.peers.iter_mut().find(|p| p.link == Link::SrvSubscribe && p.connected_at.is_some()) {
                        let mid = p.mid.unwrap();
                        if let Some(tx) = p.rtc.direct_api().stream_tx_by_mid(mid, None) {
                            tx.write_rtp(RtpWrite::new(pkt.header.payload_type, pkt.seq_no, pkt.header.timestamp, pkt.timestamp, pkt.payload.clone()));
                        }
                        let t = ts(self.base, now);
                        let _ = p.rtc.handle_input(Input::Timeout(t));
                        let idx = self.server.peers.iter().position(|p| p.link == Link::SrvSubscribe).unwrap();
                        self.drive(0, idx);
                    }
                }
                (2, Link::P2pRecv) | (2, Link::Subscribe) => self.on_frame(&pkt.payload, link),
                _ => {}
            },
            _ => {}
        }
    }

    // ---------- зритель: воспроизведение по номеру кадра, дубликаты отбрасываются
    fn on_frame(&mut self, payload: &[u8], link: Link) {
        let id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
        let key = payload[8] == 1;
        if link == Link::P2pRecv || !self.viewer.peers.iter().any(|p| p.link == Link::P2pRecv) {
            self.last_rx_us = self.now;
        }
        // «Сначала подключить»: путь через SFU готов, когда сам выдал ключевой кадр и 3 кадра подряд,
        // даже если эти кадры уже сыграны с P2P (путь через сервер длиннее, они приходят дубликатами).
        if link == Link::Subscribe && self.switching_to_sfu {
            self.sfu_chain = match self.sfu_chain {
                _ if key => Some((id, 1)),
                Some((last, n)) if id == last + 1 => Some((id, n + 1)),
                _ => None,
            };
            if self.sfu_chain.is_some_and(|(_, n)| n >= 3) {
                self.switching_to_sfu = false;
                self.p2p_sending = false;
                self.close(Link::P2pSend, Link::P2pRecv);
                self.r.switch_done_ms = Some(self.now / 1000);
            }
        }
        if self.last_id.is_some_and(|l| id <= l) {
            self.r.duplicates += 1;
            return;
        }
        let gap = self.last_id.is_some_and(|l| id != l + 1);
        if (self.need_key || gap) && !key {
            self.need_key = true;
            self.r.waiting_key_dropped += 1;
            self.request_key(link);
            return;
        }
        self.need_key = false;
        if let Some(lp) = self.last_play_us {
            let g = (self.now - lp) / 1000;
            self.r.max_gap_ms = self.r.max_gap_ms.max(g);
            if g > 100 {
                self.r.frozen_ms += g - 33;
            }
        }
        self.last_play_us = Some(self.now);
        self.last_id = Some(id);
        self.r.frames_played += 1;
        if link == Link::P2pRecv {
            self.r.played_p2p += 1;
        } else {
            self.r.played_sfu += 1;
        }
    }

    fn request_key(&mut self, link: Link) {
        if let Some(p) = self.viewer.peers.iter_mut().find(|p| p.link == link) {
            let mid = p.mid.unwrap();
            if let Some(rx) = p.rtc.direct_api().stream_rx_by_mid(mid, None) {
                rx.request_keyframe(KeyframeRequestKind::Pli);
            }
        }
    }

    // ---------- стример: кадр 30 к/с в оба активных пути
    fn send_frame(&mut self) {
        self.frame_id += 1;
        let key = self.force_key || self.frame_id.is_multiple_of(60);
        self.force_key = false;
        let mut payload = vec![0u8; 1000];
        payload[0..8].copy_from_slice(&self.frame_id.to_be_bytes());
        payload[8] = key as u8;
        self.r.frames_sent += 1;
        let t = ts(self.base, self.now);
        let n = self.streamer.peers.len();
        for i in 0..n {
            let p = &mut self.streamer.peers[i];
            let active = match p.link {
                Link::P2pSend => self.p2p_sending,
                Link::Publish => self.sfu_publishing,
                _ => false,
            };
            if !active || p.connected_at.is_none() {
                continue;
            }
            let mid = p.mid.unwrap();
            if let Some(tx) = p.rtc.direct_api().stream_tx_by_mid(mid, None) {
                tx.write_rtp(RtpWrite::new(Pt::from(PT), SeqNo::from(self.frame_id), (self.frame_id * 3000) as u32, t, payload.clone()).marker(true));
            }
            let _ = p.rtc.handle_input(Input::Timeout(t));
            self.drive(1, i);
        }
    }

    fn deliver(&mut self, pkt: Packet) {
        let t = ts(self.base, self.now);
        let h = if pkt.to == self.server.addr {
            0
        } else if pkt.to == self.streamer.addr {
            1
        } else if pkt.to == self.viewer.addr {
            2
        } else {
            return;
        };
        // Встроенный STUN-ответчик сервера и ответы STUN для клиентов.
        let parsed = StunMessage::parse(&pkt.data);
        if let Ok(msg) = parsed {
            if h == 0 && msg.is_binding_request() && msg.username() == Some(STUN_USER) {
                if !msg.verify(STUN_KEY, hmac_sha1) {
                    return; // чужой или подделанный запрос
                }
                let reply = StunMessage::binding_reply(msg.trans_id(), pkt.from);
                let mut buf = vec![0u8; 512];
                let n = reply.to_bytes(Some(STUN_KEY), &mut buf, hmac_sha1).unwrap();
                buf.truncate(n);
                let now = self.now;
                let from = self.server.addr;
                self.net.send(now, from, pkt.from, buf);
                return;
            }
            let host = self.host_mut(h);
            if host.stun_tx == Some(msg.trans_id()) {
                host.srflx = msg.mapped_address();
                host.stun_tx = None;
                return;
            }
        }
        let Ok(contents) = pkt.data.as_slice().try_into() else { return };
        let input = Input::Receive(t, Receive { proto: Protocol::Udp, source: pkt.from, destination: pkt.to, contents });
        let host = self.host_mut(h);
        let Some(i) = host.peers.iter().position(|p| p.rtc.accepts(&input)) else { return };
        let _ = host.peers[i].rtc.handle_input(input);
        self.drive(h, i);
    }

    /// Прогнать время до `until_us`, обрабатывая пакеты, таймеры и кадры.
    fn run_until(&mut self, until_us: u64) {
        let mut iters = 0u64;
        loop {
            iters += 1;
            if std::env::var("LAB_DEBUG").is_ok() && iters.is_multiple_of(200_000) {
                eprintln!("now={} us queue={} iters={}", self.now, self.net.queue.len(), iters);
            }
            let next_pkt = self.net.queue.peek().map(|Reverse((t, _))| *t).unwrap_or(u64::MAX);
            let mut next_timer = u64::MAX;
            for h in [&self.server, &self.streamer, &self.viewer] {
                for p in &h.peers {
                    let us = p.next.saturating_duration_since(self.base).as_nanos().div_ceil(1000) as u64;
                    next_timer = next_timer.min(us.max(self.now));
                }
            }
            let next = next_pkt.min(next_timer).min(self.next_frame);
            if next > until_us {
                self.now = until_us;
                return;
            }
            self.now = next;
            if next == next_pkt {
                let Reverse((_, id)) = self.net.queue.pop().unwrap();
                let p = self.net.pkts.remove(&id).unwrap();
                self.deliver(p);
            } else if next == self.next_frame {
                self.send_frame();
                self.next_frame += FRAME_US;
                self.watchdog();
            } else {
                let t = ts(self.base, self.now);
                for h in 0..3u8 {
                    let n = self.host_mut(h).peers.len();
                    for i in 0..n {
                        let due = self.host_mut(h).peers[i].next <= t;
                        if due {
                            let _ = self.host_mut(h).peers[i].rtc.handle_input(Input::Timeout(t));
                            self.drive(h, i);
                            // Защита от зацикливания: таймер обязан уйти в будущее.
                            let p = &mut self.host_mut(h).peers[i];
                            if p.next <= t {
                                p.next = t + Duration::from_millis(1);
                            }
                        }
                    }
                }
            }
        }
    }

    /// Зритель: на P2P нет кадров 300 мс — просим трансляцию через сервер.
    fn watchdog(&mut self) {
        let p2p_active = self.viewer.peers.iter().any(|p| p.link == Link::P2pRecv);
        if p2p_active && !self.sfu_publishing && self.last_play_us.is_some() && self.now.saturating_sub(self.last_rx_us) > self.watchdog_ms * 1000 {
            self.start_sfu_path();
        }
    }

    fn start_sfu_path(&mut self) {
        self.r.switch_started_ms = Some(self.now / 1000);
        self.sfu_publishing = true;
        self.force_key = true;
        self.switching_to_sfu = true;
    }
}

// ---------------------------------------------------------------- сценарии

fn setup(w: &mut World) -> bool {
    w.stun_discover(1);
    w.stun_discover(2);
    w.run_until(150_000);
    if std::env::var("LAB_DEBUG").is_ok() {
        eprintln!("srflx: streamer {:?} viewer {:?}", w.streamer.srflx, w.viewer.srflx);
    }
    // Соединения с сервером есть всегда (через них идёт голос).
    w.connect(1, Link::Publish, 0, Link::SrvPublish, Direction::SendOnly);
    w.connect(2, Link::Subscribe, 0, Link::SrvSubscribe, Direction::RecvOnly);
    // Попытка P2P: стример предлагает, зритель отвечает; ждём до 5 с.
    w.connect(1, Link::P2pSend, 2, Link::P2pRecv, Direction::SendOnly);
    let t0 = w.now;
    w.run_until(t0 + 5_000_000);
    let p2p_ok = w.viewer.peers.iter().any(|p| p.link == Link::P2pRecv && p.connected_at.is_some())
        && w.streamer.peers.iter().any(|p| p.link == Link::P2pSend && p.connected_at.is_some());
    if p2p_ok {
        w.p2p_sending = true;
    } else {
        w.close(Link::P2pSend, Link::P2pRecv);
        w.sfu_publishing = true;
    }
    w.force_key = true;
    p2p_ok
}

fn matrix() {
    println!("### P2P через NAT (строки — стример, столбцы — зритель): время установления P2P или «→ SFU»\n");
    print!("| стример \\ зритель |");
    for v in NatType::ALL {
        print!(" {} |", v.name());
    }
    println!();
    println!("|---|{}", "---|".repeat(NatType::ALL.len()));
    for s in NatType::ALL {
        print!("| {} |", s.name());
        for v in NatType::ALL {
            let mut w = World::new(s, v, Strategy::MakeBeforeBreak);
            let ok = setup(&mut w);
            w.run_until(w.now + 2_000_000);
            let cell = match (ok, w.r.p2p_connected_ms) {
                (true, Some(ms)) => format!("P2P, {} мс", ms.saturating_sub(150)),
                _ => format!("→ SFU (кадров {})", w.r.played_sfu),
            };
            print!(" {cell} |");
        }
        println!();
    }
}

fn report_line(name: &str, w: &World) {
    let r = &w.r;
    println!(
        "| {} | {} | {} / {} | {} | {} | {} | {} | {} |",
        name,
        r.frames_played,
        r.played_p2p,
        r.played_sfu,
        r.duplicates,
        r.waiting_key_dropped,
        r.max_gap_ms,
        r.frozen_ms,
        match (r.switch_started_ms, r.switch_done_ms) {
            (Some(a), Some(b)) => format!("за {} мс", b - a),
            _ => "—".into(),
        }
    );
}

fn switch_and_drop() {
    println!("### Переключение путей (стример и зритель за port-restricted NAT, 30 к/с, ключевой кадр раз в 2 с)\n");
    println!("| Сценарий | Сыграно кадров | Через P2P / через SFU | Дубликатов отброшено | Отброшено в ожидании ключевого | Макс. пауза, мс | Замирание всего, мс | Переключение завершено |");
    println!("|---|---|---|---|---|---|---|---|---|");

    // 1) Переход P2P → SFU (пришёл 5-й зритель), «сначала подключить».
    for (name, strategy) in [
        ("P2P → SFU, сначала подключить (выбрано)", Strategy::MakeBeforeBreak),
        ("P2P → SFU, сначала отключить", Strategy::BreakBeforeMake),
    ] {
        let mut w = World::new(NatType::PortRestricted, NatType::PortRestricted, strategy);
        assert!(setup(&mut w));
        let t = w.now;
        w.next_frame = t;
        w.run_until(t + 3_000_000);
        // Момент переключения выбран посреди GOP (не на ключевом кадре).
        let t_sw = w.now + 1_000_000;
        w.run_until(t_sw);
        match strategy {
            Strategy::MakeBeforeBreak => w.start_sfu_path(),
            Strategy::BreakBeforeMake => {
                w.p2p_sending = false;
                w.close(Link::P2pSend, Link::P2pRecv);
                w.sfu_publishing = true;
                w.force_key = false; // без явного запроса: зритель сам попросит ключевой кадр
            }
        }
        w.run_until(t_sw + 4_000_000);
        report_line(name, &w);
    }

    // 2) Внезапный обрыв P2P: сторож 300 и 150 мс.
    for wd in [300u64, 150] {
        let mut w = World::new(NatType::PortRestricted, NatType::PortRestricted, Strategy::MakeBeforeBreak);
        w.watchdog_ms = wd;
        assert!(setup(&mut w));
        let t = w.now;
        w.next_frame = t;
        w.run_until(t + 4_000_000);
        w.net.p2p_broken = true;
        let t_b = w.now;
        w.run_until(t_b + 4_000_000);
        report_line(&format!("обрыв P2P → автоматически SFU (сторож {wd} мс)"), &w);
    }

    // 3) Без NAT-проблем, но P2P недоступен изначально (symmetric ↔ symmetric).
    let mut w = World::new(NatType::Symmetric, NatType::Symmetric, Strategy::MakeBeforeBreak);
    let ok = setup(&mut w);
    let t = w.now;
    w.next_frame = t;
    w.run_until(t + 4_000_000);
    report_line(if ok { "symmetric ↔ symmetric: P2P" } else { "symmetric ↔ symmetric: сразу SFU" }, &w);
}

fn main() {
    from_feature_flags().install_process_default();
    let arg = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    if arg == "matrix" || arg == "all" {
        matrix();
        println!();
    }
    if arg == "switch" || arg == "drop" || arg == "all" {
        switch_and_drop();
    }
}
