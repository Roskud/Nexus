//! Тестовый голосовой клиент на str0m (для тестов и нагрузочного примера, не для продукта).
//! Своя нить и свой UDP-сокет; говорящий шлёт пакет каждые 20 мс, полезная нагрузка —
//! [id отправителя u64][номер u32][время отправки, нс u64] + добивка до 120 байт (Opus + SFrame).

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use str0m::change::{SdpAnswer, SdpPendingOffer};
use str0m::format::Codec;
use str0m::media::{Direction, MediaKind, Mid, Pt};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{ExtensionValues, RtpWrite, SeqNo};
use str0m::{Candidate, Event, Input, Output, Rtc};

pub const PAYLOAD_LEN: usize = 120;

/// Что получил клиент.
#[derive(Default, Debug)]
pub struct Received {
    /// отправитель → число пакетов
    pub from: HashMap<u64, u64>,
    /// задержки отправитель → SFU → получатель, мкс
    pub latency_us: Vec<u32>,
    /// mid → последний номер пакета; число нарушений монотонности
    pub last_seq: HashMap<String, u64>,
    pub seq_backwards: u64,
}

pub struct TestClient {
    pub id: u64,
    pub received: Arc<Mutex<Received>>,
    pub connected: Arc<AtomicBool>,
    pub talking: Arc<AtomicBool>,
    /// Громкость в audio level, дБов (по умолчанию −30).
    pub level: Arc<std::sync::atomic::AtomicI32>,
    pub sent: Arc<Mutex<u64>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

fn epoch_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

/// Подготовить предложение: 1 отправляющая дорожка + `slots` принимающих.
pub fn offer(slots: usize) -> (Rtc, UdpSocket, String, SdpPendingOffer, Mid) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let local = socket.local_addr().unwrap();
    let mut rtc = Rtc::builder().set_rtp_mode(true).build(Instant::now());
    rtc.add_local_candidate(Candidate::host(local, "udp").unwrap());
    let mut api = rtc.sdp_api();
    let send = api.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
    for _ in 0..slots {
        api.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
    }
    let (o, pending) = api.apply().unwrap();
    (rtc, socket, o.to_sdp_string(), pending, send)
}

impl TestClient {
    /// Запустить клиента по ответу SFU.
    pub fn start(
        id: u64,
        prepared: (Rtc, UdpSocket, String, SdpPendingOffer, Mid),
        answer: &str,
        talking: bool,
    ) -> TestClient {
        let (mut rtc, socket, _, pending, send_mid) = prepared;
        rtc.sdp_api()
            .accept_answer(pending, SdpAnswer::from_sdp_string(answer).unwrap())
            .unwrap();
        let received = Arc::new(Mutex::new(Received::default()));
        let connected = Arc::new(AtomicBool::new(false));
        let talking = Arc::new(AtomicBool::new(talking));
        let stop = Arc::new(AtomicBool::new(false));
        let sent = Arc::new(Mutex::new(0));
        let level = Arc::new(std::sync::atomic::AtomicI32::new(-30));
        let join = {
            let (received, connected, talking, stop, sent, level) = (
                received.clone(),
                connected.clone(),
                talking.clone(),
                stop.clone(),
                sent.clone(),
                level.clone(),
            );
            thread::spawn(move || {
                run(
                    id, rtc, socket, send_mid, received, connected, talking, stop, sent, level,
                )
            })
        };
        TestClient {
            id,
            received,
            connected,
            talking,
            level,
            sent,
            stop,
            join: Some(join),
        }
    }

    pub fn count_from(&self, origin: u64) -> u64 {
        self.received
            .lock()
            .unwrap()
            .from
            .get(&origin)
            .copied()
            .unwrap_or(0)
    }

    pub fn reset(&self) {
        let mut r = self.received.lock().unwrap();
        r.from.clear();
        r.latency_us.clear();
    }
}

impl Drop for TestClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    id: u64,
    mut rtc: Rtc,
    socket: UdpSocket,
    send_mid: Mid,
    received: Arc<Mutex<Received>>,
    connected: Arc<AtomicBool>,
    talking: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    sent: Arc<Mutex<u64>>,
    level: Arc<std::sync::atomic::AtomicI32>,
) {
    let local = socket.local_addr().unwrap();
    let mut buf = vec![0u8; 2000];
    let mut next_timeout: Instant;
    let mut next_send = Instant::now();
    let mut seq: u64 = 0;
    let mut pt: Option<Pt> = None;
    while !stop.load(Ordering::Relaxed) {
        loop {
            match rtc.poll_output() {
                Ok(Output::Transmit(t)) => {
                    let _ = socket.send_to(&t.contents, t.destination);
                }
                Ok(Output::Timeout(t)) => {
                    next_timeout = t;
                    break;
                }
                Ok(Output::Event(Event::Connected)) => {
                    connected.store(true, Ordering::Relaxed);
                    next_send = Instant::now();
                }
                Ok(Output::Event(Event::RtpPacket(p))) => {
                    let mut r = received.lock().unwrap();
                    if p.payload.len() >= 20 {
                        let origin = u64::from_be_bytes(p.payload[0..8].try_into().unwrap());
                        let sent_ns = u64::from_be_bytes(p.payload[12..20].try_into().unwrap());
                        *r.from.entry(origin).or_default() += 1;
                        r.latency_us
                            .push((epoch_ns().saturating_sub(sent_ns) / 1000) as u32);
                    }
                    let mid = p
                        .header
                        .ext_vals
                        .mid
                        .map(|m| m.to_string())
                        .unwrap_or_default();
                    let s = *p.seq_no;
                    if let Some(&last) = r.last_seq.get(&mid)
                        && s <= last
                    {
                        r.seq_backwards += 1;
                    }
                    r.last_seq.insert(mid, s);
                }
                Ok(Output::Event(_)) => {}
                Err(_) => return,
            }
        }
        let now = Instant::now();
        if connected.load(Ordering::Relaxed) && talking.load(Ordering::Relaxed) && now >= next_send
        {
            let pt = *pt.get_or_insert_with(|| {
                rtc.codec_config()
                    .params()
                    .iter()
                    .find(|p| p.spec().codec == Codec::Opus)
                    .map(|p| p.pt())
                    .unwrap_or(111.into())
            });
            let mut payload = vec![0u8; PAYLOAD_LEN];
            payload[0..8].copy_from_slice(&id.to_be_bytes());
            payload[8..12].copy_from_slice(&(seq as u32).to_be_bytes());
            payload[12..20].copy_from_slice(&epoch_ns().to_be_bytes());
            if let Some(tx) = rtc.direct_api().stream_tx_by_mid(send_mid, None) {
                let ext = ExtensionValues {
                    audio_level: Some(level.load(Ordering::Relaxed) as i8),
                    voice_activity: Some(true),
                    ..Default::default()
                };
                tx.write_rtp(
                    RtpWrite::new(
                        pt,
                        SeqNo::from(seq),
                        (seq as u32).wrapping_mul(960),
                        now,
                        payload,
                    )
                    .ext_vals(ext),
                );
                seq += 1;
                *sent.lock().unwrap() += 1;
            }
            if rtc.handle_input(Input::Timeout(Instant::now())).is_err() {
                return;
            }
            next_send += Duration::from_millis(20);
            continue;
        }
        let mut deadline = next_timeout;
        if talking.load(Ordering::Relaxed) && connected.load(Ordering::Relaxed) {
            deadline = deadline.min(next_send);
        }
        let wait = deadline
            .saturating_duration_since(Instant::now())
            .clamp(Duration::from_micros(200), Duration::from_millis(20));
        socket.set_read_timeout(Some(wait)).unwrap();
        match socket.recv_from(&mut buf) {
            Ok((n, source)) => {
                if let Ok(contents) = buf[..n].try_into() {
                    let input = Input::Receive(
                        Instant::now(),
                        Receive {
                            proto: Protocol::Udp,
                            source,
                            destination: local,
                            contents,
                        },
                    );
                    if rtc.handle_input(input).is_err() {
                        return;
                    }
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => {}
        }
        let now = Instant::now();
        if now >= next_timeout && rtc.handle_input(Input::Timeout(now)).is_err() {
            return;
        }
    }
}

/// Адрес SFU для теста по сокету.
pub fn sfu_addr(local: SocketAddr) -> SocketAddr {
    if local.ip().is_unspecified() {
        SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), local.port())
    } else {
        local
    }
}
