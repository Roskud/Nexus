//! Цикл медиа SFU (отдельный поток). Перенос пакетного цикла из bench/sfu/sfu-str0m.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use str0m::change::SdpOffer;
use str0m::media::{Direction, Mid};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{ExtensionValues, RtpPacket, RtpWrite, SeqNo};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};
use tokio::sync::mpsc::Sender;

use crate::{Cmd, PeerId, SfuError, SfuEvent};

/// Пачка приёма за один проход.
const BATCH: usize = 128;
/// Шаг метки времени Opus 20 мс при 48 кГц — для стыка потоков при смене говорящего в слоте.
const TS_STEP: u32 = 960;

/// Счётчики для метрик и тестов.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub peers: usize,
    pub connected: usize,
    pub rx_packets: u64,
    pub tx_packets: u64,
    /// Пакеты, не пересланные кому-то из-за нехватки слотов у получателя.
    pub dropped_no_slot: u64,
}

#[derive(Default, Clone)]
struct Slot {
    origin: Option<PeerId>,
    seq_off: u64,
    ts_off: u32,
    last_seq: Option<u64>,
    last_ts: u32,
    rebase: bool,
}

struct Peer {
    rtc: Rtc,
    room: i64,
    muted: bool,
    connected: bool,
    /// Отправляющие со стороны сервера m-line (принимающие слоты клиента), по порядку.
    mids: Vec<Mid>,
    slots: Vec<Slot>,
    slot_of: HashMap<PeerId, usize>,
    next_timeout: Instant,
}

struct Fwd {
    room: i64,
    origin: PeerId,
    pkt: RtpPacket,
}

struct Engine {
    socket: UdpSocket,
    local: SocketAddr,
    public: SocketAddr,
    peers: HashMap<PeerId, Peer>,
    by_addr: HashMap<SocketAddr, PeerId>,
    queue: Vec<Fwd>,
    events: Sender<SfuEvent>,
    stats: Stats,
}

pub(crate) fn run(
    socket: UdpSocket,
    public: SocketAddr,
    rx: Receiver<Cmd>,
    events: Sender<SfuEvent>,
) {
    let local = socket.local_addr().expect("local addr");
    let mut e = Engine {
        socket,
        local,
        public,
        peers: HashMap::new(),
        by_addr: HashMap::new(),
        queue: Vec::new(),
        events,
        stats: Stats::default(),
    };
    let mut buf = vec![0u8; 2000];
    loop {
        loop {
            match rx.try_recv() {
                Ok(Cmd::Stop) | Err(TryRecvError::Disconnected) => return,
                Ok(c) => e.command(c),
                Err(TryRecvError::Empty) => break,
            }
        }
        e.reap();

        let now = Instant::now();
        let next = e
            .peers
            .values()
            .map(|p| p.next_timeout)
            .min()
            .unwrap_or(now + Duration::from_millis(100));
        let wait = next
            .saturating_duration_since(now)
            .clamp(Duration::from_micros(500), Duration::from_millis(100));
        let _ = e.socket.set_read_timeout(Some(wait));
        let _ = e.socket.set_nonblocking(false);

        // Пакетный приём: одно блокирующее чтение с таймаутом, затем всё, что уже в очереди.
        let mut got = 0usize;
        loop {
            match e.socket.recv_from(&mut buf) {
                Ok((n, source)) => {
                    got += 1;
                    e.receive(&buf[..n], source);
                    if got == 1 {
                        let _ = e.socket.set_nonblocking(true);
                    }
                    if got >= BATCH {
                        break;
                    }
                }
                Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    break;
                }
                // ICMP «порт недоступен» от ушедшего клиента (Windows/Linux) — не ошибка цикла.
                Err(err) if err.kind() == ErrorKind::ConnectionReset => continue,
                Err(err) => {
                    tracing::warn!("sfu recv: {err}");
                    break;
                }
            }
        }
        e.forward();

        let now = Instant::now();
        let due: Vec<PeerId> = e
            .peers
            .iter()
            .filter(|(_, p)| p.next_timeout <= now)
            .map(|(&id, _)| id)
            .collect();
        for id in due {
            e.timeout(id, now);
        }
        e.forward();
    }
}

impl Engine {
    fn emit(&self, ev: SfuEvent) {
        if self.events.try_send(ev).is_err() {
            tracing::debug!("sfu event dropped");
        }
    }

    fn command(&mut self, c: Cmd) {
        match c {
            Cmd::Join {
                peer,
                room,
                offer,
                reply,
            } => {
                let r = self.join(peer, room, &offer);
                let _ = reply.send(r);
            }
            Cmd::Move { peer, room } => {
                if self.peers.get(&peer).is_some_and(|p| p.room != room) {
                    self.detach(peer);
                    if let Some(p) = self.peers.get_mut(&peer) {
                        p.room = room;
                    }
                }
            }
            Cmd::Leave { peer } => {
                if self.peers.contains_key(&peer) {
                    self.remove(peer);
                }
            }
            Cmd::Mute { peer, muted } => {
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.muted = muted;
                }
                if muted {
                    self.free_slots_of(peer);
                }
            }
            Cmd::Stats { reply } => {
                let mut s = self.stats.clone();
                s.peers = self.peers.len();
                s.connected = self.peers.values().filter(|p| p.connected).count();
                let _ = reply.send(s);
            }
            Cmd::Stop => {}
        }
    }

    fn join(&mut self, peer: PeerId, room: i64, offer: &str) -> Result<String, SfuError> {
        let offer =
            SdpOffer::from_sdp_string(offer).map_err(|e| SfuError::BadOffer(e.to_string()))?;
        let mut rtc = Rtc::builder()
            .set_rtp_mode(true)
            .set_ice_lite(true)
            .build(Instant::now());
        let cand =
            Candidate::host(self.public, "udp").map_err(|e| SfuError::BadOffer(e.to_string()))?;
        rtc.add_local_candidate(cand);
        let answer = rtc
            .sdp_api()
            .accept_offer(offer)
            .map_err(|e| SfuError::BadOffer(e.to_string()))?;
        if self.peers.contains_key(&peer) {
            self.remove(peer);
        }
        self.peers.insert(
            peer,
            Peer {
                rtc,
                room,
                muted: false,
                connected: false,
                mids: Vec::new(),
                slots: Vec::new(),
                slot_of: HashMap::new(),
                next_timeout: Instant::now(),
            },
        );
        self.drive(peer);
        Ok(answer.to_sdp_string())
    }

    fn receive(&mut self, data: &[u8], source: SocketAddr) {
        let Ok(contents) = data.try_into() else {
            return;
        };
        let input = Input::Receive(
            Instant::now(),
            Receive {
                proto: Protocol::Udp,
                source,
                destination: self.local,
                contents,
            },
        );
        let id = match self.by_addr.get(&source) {
            Some(&id) if self.peers.contains_key(&id) => Some(id),
            _ => {
                let found = self
                    .peers
                    .iter()
                    .find(|(_, p)| p.rtc.accepts(&input))
                    .map(|(&id, _)| id);
                if let Some(id) = found {
                    self.by_addr.insert(source, id);
                }
                found
            }
        };
        let Some(id) = id else { return };
        let p = self.peers.get_mut(&id).expect("peer");
        if p.rtc.handle_input(input).is_err() {
            p.rtc.disconnect();
        }
        self.drive(id);
    }

    fn timeout(&mut self, id: PeerId, now: Instant) {
        if let Some(p) = self.peers.get_mut(&id) {
            if p.rtc.handle_input(Input::Timeout(now)).is_err() {
                p.rtc.disconnect();
            }
            self.drive(id);
        }
    }

    /// Опросить участника до запроса таймаута: отправить исходящее, собрать события.
    fn drive(&mut self, id: PeerId) {
        let mut connected = false;
        let Some(p) = self.peers.get_mut(&id) else {
            return;
        };
        loop {
            if !p.rtc.is_alive() {
                break;
            }
            match p.rtc.poll_output() {
                Ok(Output::Transmit(t)) => {
                    if self.socket.send_to(&t.contents, t.destination).is_ok() {
                        self.stats.tx_packets += 1;
                    }
                }
                Ok(Output::Timeout(t)) => {
                    p.next_timeout = t;
                    break;
                }
                Ok(Output::Event(ev)) => match ev {
                    Event::Connected => {
                        p.connected = true;
                        connected = true;
                    }
                    Event::MediaAdded(m) => {
                        if m.direction == Direction::SendOnly {
                            p.mids.push(m.mid);
                            p.slots.push(Slot::default());
                        }
                    }
                    Event::RtpPacket(pkt) => {
                        self.stats.rx_packets += 1;
                        if !p.muted {
                            self.queue.push(Fwd {
                                room: p.room,
                                origin: id,
                                pkt,
                            });
                        }
                    }
                    Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                        p.rtc.disconnect();
                    }
                    _ => {}
                },
                Err(_) => {
                    p.rtc.disconnect();
                    break;
                }
            }
        }
        if connected {
            self.emit(SfuEvent::Connected { peer: id });
        }
    }

    /// Пересылка накопленных пакетов; один `Timeout(now)` на затронутого получателя.
    fn forward(&mut self) {
        let mut dirty: Vec<PeerId> = Vec::new();
        while !self.queue.is_empty() {
            let batch = std::mem::take(&mut self.queue);
            for Fwd { room, origin, pkt } in batch {
                let targets: Vec<PeerId> = self
                    .peers
                    .iter()
                    .filter(|(id, p)| p.room == room && **id != origin && p.connected)
                    .map(|(&id, _)| id)
                    .collect();
                for t in targets {
                    if self.write(t, origin, &pkt) && !dirty.contains(&t) {
                        dirty.push(t);
                    }
                }
            }
            let now = Instant::now();
            for t in dirty.drain(..) {
                self.timeout(t, now);
            }
        }
    }

    fn write(&mut self, to: PeerId, origin: PeerId, pkt: &RtpPacket) -> bool {
        let p = self.peers.get_mut(&to).expect("peer");
        let idx = match p.slot_of.get(&origin) {
            Some(&i) => i,
            None => {
                let Some(i) = p.slots.iter().position(|s| s.origin.is_none()) else {
                    self.stats.dropped_no_slot += 1;
                    return false;
                };
                p.slots[i].origin = Some(origin);
                p.slots[i].rebase = true;
                p.slot_of.insert(origin, i);
                let mid = p.mids[i].to_string();
                self.emit(SfuEvent::Slot {
                    receiver: to,
                    mid,
                    origin: Some(origin),
                });
                i
            }
        };
        let p = self.peers.get_mut(&to).expect("peer");
        let s = &mut p.slots[idx];
        let in_seq: u64 = *pkt.seq_no;
        let in_ts = pkt.header.timestamp;
        if s.rebase {
            let next_seq = s.last_seq.map_or(1, |l| l + 1);
            s.seq_off = next_seq.wrapping_sub(in_seq);
            s.ts_off = s.last_ts.wrapping_add(TS_STEP).wrapping_sub(in_ts);
            s.rebase = false;
        }
        let out_seq = in_seq.wrapping_add(s.seq_off);
        let out_ts = in_ts.wrapping_add(s.ts_off);
        // Пакет из прошлого (переупорядочивание до перебазирования) не должен уйти «назад».
        if s.last_seq.is_some_and(|l| out_seq > l + 1000) {
            return false;
        }
        s.last_seq = Some(s.last_seq.map_or(out_seq, |l| l.max(out_seq)));
        s.last_ts = out_ts;
        let mid = p.mids[idx];
        let mut api = p.rtc.direct_api();
        let Some(tx) = api.stream_tx_by_mid(mid, None) else {
            return false;
        };
        let ext = ExtensionValues {
            audio_level: pkt.header.ext_vals.audio_level,
            voice_activity: pkt.header.ext_vals.voice_activity,
            ..Default::default()
        };
        tx.write_rtp(
            RtpWrite::new(
                pkt.header.payload_type,
                SeqNo::from(out_seq),
                out_ts,
                pkt.timestamp,
                pkt.payload.clone(),
            )
            .marker(pkt.header.marker)
            .ext_vals(ext),
        );
        true
    }

    /// Освободить у всех получателей слоты, занятые говорящим `origin`.
    fn free_slots_of(&mut self, origin: PeerId) {
        let mut evs = Vec::new();
        for (&id, p) in self.peers.iter_mut() {
            if let Some(i) = p.slot_of.remove(&origin) {
                p.slots[i].origin = None;
                evs.push(SfuEvent::Slot {
                    receiver: id,
                    mid: p.mids[i].to_string(),
                    origin: None,
                });
            }
        }
        for e in evs {
            self.emit(e);
        }
    }

    /// Участник покидает текущую комнату: его голос никому не идёт, его слоты свободны.
    fn detach(&mut self, peer: PeerId) {
        self.free_slots_of(peer);
        let mut evs = Vec::new();
        if let Some(p) = self.peers.get_mut(&peer) {
            for (_, i) in p.slot_of.drain() {
                p.slots[i].origin = None;
                evs.push(SfuEvent::Slot {
                    receiver: peer,
                    mid: p.mids[i].to_string(),
                    origin: None,
                });
            }
        }
        for e in evs {
            self.emit(e);
        }
    }

    fn remove(&mut self, peer: PeerId) {
        self.free_slots_of(peer);
        if let Some(mut p) = self.peers.remove(&peer) {
            p.rtc.disconnect();
            self.by_addr.retain(|_, id| *id != peer);
            self.emit(SfuEvent::Disconnected { peer });
        }
    }

    /// Убрать погибшие соединения (таймаут ICE, ошибка DTLS).
    fn reap(&mut self) {
        let dead: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, p)| !p.rtc.is_alive())
            .map(|(&id, _)| id)
            .collect();
        for id in dead {
            self.remove(id);
        }
    }
}
