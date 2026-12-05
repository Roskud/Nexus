//! Нагрузочный генератор для сравнительного теста SFU.
//!
//! Каждый синтетический клиент — отдельный поток со своим str0m `Rtc` и UDP-сокетом.
//! Говорящие клиенты отправляют пакет каждые 20 мс (Opus 40 кбит/с + SFrame ≈ 120 байт полезной нагрузки).
//! Во время окна замера считаются потери и задержка (отправка → SFU → получатель), а также
//! CPU и RSS процесса SFU (по /proc/<pid>).
//!
//! loadgen --signal 127.0.0.1:7000 --rooms 8,5,3 --talkers 3,2,1 --slots 7 --warmup 3 --duration 30 --pid <sfu pid> --label A

use std::io::{BufReader, ErrorKind};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use common::{Answer, Join, PAYLOAD_LEN, make_payload_len, parse_payload, read_json, write_json};
use str0m::change::SdpAnswer;
use str0m::crypto::from_feature_flags;
use str0m::media::{Direction, MediaKind, Mid, Pt};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{Extension, RtpWrite, SeqNo};
use str0m::{Candidate, Event, Input, Output, Rtc};

static EPOCH: OnceLock<Instant> = OnceLock::new();
static START_NS: AtomicU64 = AtomicU64::new(u64::MAX);
static END_NS: AtomicU64 = AtomicU64::new(u64::MAX);
static STOP: AtomicBool = AtomicBool::new(false);
static CONNECTED: AtomicUsize = AtomicUsize::new(0);
static FAILED: AtomicUsize = AtomicUsize::new(0);
/// Emulated packet loss in 1/10000 (applied to both outgoing and incoming UDP), since tc/netem is unavailable.
static LOSS_BP: AtomicU64 = AtomicU64::new(0);

fn drop_packet(rng: &mut u64) -> bool {
    let bp = LOSS_BP.load(Ordering::Relaxed);
    if bp == 0 {
        return false;
    }
    *rng ^= *rng << 13;
    *rng ^= *rng >> 7;
    *rng ^= *rng << 17;
    (*rng % 10_000) < bp
}

fn now_ns() -> u64 {
    EPOCH.get().unwrap().elapsed().as_nanos() as u64
}

fn in_window(ns: u64) -> bool {
    ns >= START_NS.load(Ordering::Relaxed) && ns < END_NS.load(Ordering::Relaxed)
}

#[derive(Default)]
struct Totals {
    sent_in_window: Vec<(u32, u64)>, // (room, packets) per talker
    received_in_window: u64,
    latencies_us: Vec<u32>,
    connect_ms: Vec<u32>,
}

struct Cfg {
    signal: SocketAddr,
    rooms: Vec<u32>,
    talkers: Vec<u32>,
    slots: usize,
    warmup: u64,
    duration: u64,
    pid: Option<u32>,
    label: String,
    stagger_ms: u64,
    /// "room:count:pps:bytes" — first `count` talkers of `room` send a heavy (video-like) stream.
    big: Option<(u32, u32, u32, usize)>,
}

fn parse_args() -> Cfg {
    let mut c = Cfg {
        signal: "127.0.0.1:7000".parse().unwrap(),
        rooms: vec![8, 5, 3],
        talkers: vec![3, 2, 1],
        slots: 0,
        warmup: 3,
        duration: 30,
        pid: None,
        label: "run".into(),
        stagger_ms: 20,
        big: None,
    };
    let a: Vec<String> = std::env::args().collect();
    let list = |s: &str| s.split(',').map(|x| x.parse().unwrap()).collect::<Vec<u32>>();
    let mut i = 1;
    while i + 1 < a.len() {
        let v = &a[i + 1];
        match a[i].as_str() {
            "--signal" => c.signal = v.parse().unwrap(),
            "--rooms" => c.rooms = list(v),
            "--talkers" => c.talkers = list(v),
            "--slots" => c.slots = v.parse().unwrap(),
            "--warmup" => c.warmup = v.parse().unwrap(),
            "--duration" => c.duration = v.parse().unwrap(),
            "--pid" => c.pid = Some(v.parse().unwrap()),
            "--label" => c.label = v.clone(),
            "--stagger-ms" => c.stagger_ms = v.parse().unwrap(),
            "--loss" => LOSS_BP.store((v.parse::<f64>().unwrap() * 100.0) as u64, Ordering::Relaxed),
            "--big" => {
                let f: Vec<&str> = v.split(':').collect();
                c.big = Some((f[0].parse().unwrap(), f[1].parse().unwrap(), f[2].parse().unwrap(), f[3].parse().unwrap()));
            }
            other => panic!("unknown arg {other}"),
        }
        i += 2;
    }
    if c.slots == 0 {
        c.slots = (*c.rooms.iter().max().unwrap() as usize).saturating_sub(1).max(1);
    }
    c
}

fn main() {
    EPOCH.set(Instant::now()).unwrap();
    if std::env::var("RUST_LOG").is_ok() {
        tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_writer(std::io::stderr).init();
    }
    from_feature_flags().install_process_default();
    let cfg = parse_args();
    let totals = Arc::new(Mutex::new(Totals::default()));

    let mut handles = Vec::new();
    let mut id = 0u32;
    let total_clients: u32 = cfg.rooms.iter().sum();
    for (r, &size) in cfg.rooms.iter().enumerate() {
        for k in 0..size {
            let talker = k < cfg.talkers.get(r).copied().unwrap_or(0);
            let (signal, slots, totals) = (cfg.signal, cfg.slots, totals.clone());
            let room = r as u32 + 1;
            let cid = id;
            let stream = match cfg.big {
                Some((br, count, pps, bytes)) if br == room && k < count => (Duration::from_micros(1_000_000 / pps as u64), bytes),
                _ => (Duration::from_millis(20), PAYLOAD_LEN),
            };
            handles.push(thread::spawn(move || {
                if let Err(e) = client(signal, room, cid, talker, slots, stream, totals) {
                    eprintln!("client {cid}: {e}");
                    FAILED.fetch_add(1, Ordering::Relaxed);
                }
            }));
            id += 1;
            thread::sleep(Duration::from_millis(cfg.stagger_ms));
        }
    }

    let t0 = Instant::now();
    while CONNECTED.load(Ordering::Relaxed) + FAILED.load(Ordering::Relaxed) < total_clients as usize {
        if t0.elapsed() > Duration::from_secs(30) {
            eprintln!("timeout waiting for connections");
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    thread::sleep(Duration::from_secs(cfg.warmup));
    let cpu0 = cfg.pid.and_then(proc_cpu_ticks);
    let start = now_ns();
    START_NS.store(start, Ordering::Relaxed);
    let wall0 = Instant::now();

    let mut rss = Vec::new();
    while wall0.elapsed() < Duration::from_secs(cfg.duration) {
        if let Some(r) = cfg.pid.and_then(proc_rss_kb) {
            rss.push(r);
        }
        thread::sleep(Duration::from_millis(250));
    }
    let cpu1 = cfg.pid.and_then(proc_cpu_ticks);
    let wall = wall0.elapsed().as_secs_f64();
    END_NS.store(now_ns(), Ordering::Relaxed);
    thread::sleep(Duration::from_millis(500)); // drain in-flight packets
    STOP.store(true, Ordering::Relaxed);
    for h in handles {
        let _ = h.join();
    }

    let t = totals.lock().unwrap();
    let mut expected = 0u64;
    for (room, sent) in &t.sent_in_window {
        let size = cfg.rooms[*room as usize - 1] as u64;
        expected += sent * (size - 1);
    }
    let mut lat = t.latencies_us.clone();
    lat.sort_unstable();
    let pct = |p: f64| if lat.is_empty() { 0 } else { lat[((lat.len() - 1) as f64 * p) as usize] };
    let tick = 100.0; // CLK_TCK
    let cpu = match (cpu0, cpu1) {
        (Some(a), Some(b)) => (b - a) as f64 / tick / wall * 100.0,
        _ => f64::NAN,
    };
    let rss_avg = if rss.is_empty() { 0 } else { rss.iter().sum::<u64>() / rss.len() as u64 };
    let rss_max = rss.iter().copied().max().unwrap_or(0);
    let rss_first = rss.first().copied().unwrap_or(0);
    let rss_last = rss.last().copied().unwrap_or(0);
    let hwm = cfg.pid.and_then(|p| proc_status_kb(p, "VmHWM:")).unwrap_or(0);
    let loss = if expected == 0 { 0.0 } else { 1.0 - t.received_in_window as f64 / expected as f64 };
    let pps_out = expected as f64 / wall;
    let mut cm = t.connect_ms.clone();
    cm.sort_unstable();
    let cmax = cm.last().copied().unwrap_or(0);

    println!(
        "{{\"label\":\"{}\",\"clients\":{},\"failed\":{},\"expected\":{},\"received\":{},\"loss_pct\":{:.3},\"pps_out\":{:.0},\"lat_p50_us\":{},\"lat_p99_us\":{},\"lat_max_us\":{},\"cpu_pct\":{:.1},\"rss_avg_kb\":{},\"rss_max_kb\":{},\"rss_hwm_kb\":{},\"rss_first_kb\":{},\"rss_last_kb\":{},\"connect_max_ms\":{}}}",
        cfg.label,
        total_clients,
        FAILED.load(Ordering::Relaxed),
        expected,
        t.received_in_window,
        loss * 100.0,
        pps_out,
        pct(0.5),
        pct(0.99),
        lat.last().copied().unwrap_or(0),
        cpu,
        rss_avg,
        rss_max,
        hwm,
        rss_first,
        rss_last,
        cmax
    );
}

fn client(
    signal: SocketAddr,
    room: u32,
    id: u32,
    talker: bool,
    slots: usize,
    (interval, len): (Duration, usize),
    totals: Arc<Mutex<Totals>>,
) -> Result<(), String> {
    let t_join = Instant::now();
    let socket = UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let local = socket.local_addr().unwrap();

    // RTP extension ids chosen to match mediasoup's fixed ids (mediasoup does not adopt ids from the offer);
    // str0m and webrtc-rs answer with the offered ids, so this keeps all three SFUs comparable.
    let mut rtc = Rtc::builder()
        .set_rtp_mode(true)
        .clear_extension_map()
        .set_extension(1, Extension::RtpMid)
        .set_extension(4, Extension::AbsoluteSendTime)
        .set_extension(5, Extension::TransportSequenceNumber)
        .set_extension(6, Extension::AudioLevel)
        .build(Instant::now());
    rtc.add_local_candidate(Candidate::host(local, "udp").unwrap()).unwrap();

    let mut api = rtc.sdp_api();
    let send_mid: Mid = api.add_media(MediaKind::Audio, Direction::SendOnly, None, None, None);
    for _ in 0..slots {
        api.add_media(MediaKind::Audio, Direction::RecvOnly, None, None, None);
    }
    let (offer, pending) = api.apply().ok_or("no offer")?;

    let mut tcp = TcpStream::connect(signal).map_err(|e| e.to_string())?;
    write_json(&mut tcp, &Join { room, client: id, sdp: offer.to_sdp_string() }).map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(tcp.try_clone().unwrap());
    let ans: Answer = read_json(&mut reader).map_err(|e| e.to_string())?;
    let answer = SdpAnswer::from_sdp_string(&ans.sdp).map_err(|e| e.to_string())?;
    rtc.sdp_api().accept_answer(pending, answer).map_err(|e| e.to_string())?;

    let mut buf = vec![0u8; 2000];
    let mut next_timeout;
    let mut connected = false;
    let mut next_send = Instant::now();
    let mut seq: u64 = 0;
    let pt: Pt = 111.into();
    let mut sent_in_window = 0u64;
    let mut received_in_window = 0u64;
    let mut lat: Vec<u32> = Vec::new();
    let mut connect_ms = 0u32;
    let mut rng: u64 = 0x9E37_79B9_7F4A_7C15 ^ ((id as u64 + 1) << 17);

    while !STOP.load(Ordering::Relaxed) {
        // Drain output.
        loop {
            match rtc.poll_output().map_err(|e| e.to_string())? {
                Output::Transmit(t) => {
                    if !(connected && drop_packet(&mut rng)) {
                        let _ = socket.send_to(&t.contents, t.destination);
                    }
                }
                Output::Timeout(t) => {
                    next_timeout = t;
                    break;
                }
                Output::Event(Event::Connected) => {
                    connected = true;
                    connect_ms = t_join.elapsed().as_millis() as u32;
                    CONNECTED.fetch_add(1, Ordering::Relaxed);
                    next_send = Instant::now();
                }
                Output::Event(Event::RtpPacket(p)) => {
                    if let Some((_, _, sent_ns)) = parse_payload(&p.payload) {
                        if in_window(sent_ns) {
                            received_in_window += 1;
                            lat.push(((now_ns().saturating_sub(sent_ns)) / 1000) as u32);
                        }
                    }
                }
                Output::Event(_) => {}
            }
        }

        let now = Instant::now();
        if connected && talker && now >= next_send {
            let ns = now_ns();
            let payload = make_payload_len(id, seq as u32, ns, len);
            if let Some(tx) = rtc.direct_api().stream_tx_by_mid(send_mid, None) {
                tx.write_rtp(RtpWrite::new(pt, SeqNo::from(seq), (seq as u32).wrapping_mul(960), now, payload));
                seq += 1;
                if in_window(ns) {
                    sent_in_window += 1;
                }
            }
            rtc.handle_input(Input::Timeout(Instant::now())).map_err(|e| e.to_string())?;
            next_send += interval;
            continue; // poll output to transmit immediately
        }

        let mut deadline = next_timeout;
        if connected && talker {
            deadline = deadline.min(next_send);
        }
        let wait = deadline.saturating_duration_since(Instant::now()).clamp(Duration::from_micros(200), Duration::from_millis(50));
        socket.set_read_timeout(Some(wait)).unwrap();
        match socket.recv_from(&mut buf) {
            Ok((n, source)) => {
                if connected && drop_packet(&mut rng) {
                    continue;
                }
                if let Ok(contents) = buf[..n].try_into() {
                    let input = Input::Receive(Instant::now(), Receive { proto: Protocol::Udp, source, destination: local, contents });
                    rtc.handle_input(input).map_err(|e| e.to_string())?;
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return Err(e.to_string()),
        }
        let now = Instant::now();
        if now >= next_timeout {
            rtc.handle_input(Input::Timeout(now)).map_err(|e| e.to_string())?;
        }
    }

    let mut t = totals.lock().unwrap();
    if talker {
        t.sent_in_window.push((room, sent_in_window));
    }
    t.received_in_window += received_in_window;
    t.latencies_us.extend(lat);
    t.connect_ms.push(connect_ms);
    Ok(())
}

fn proc_cpu_ticks(pid: u32) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = &s[s.rfind(')')? + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // fields after ")" start at index 3 (state); utime=14, stime=15 → idx 11, 12
    Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
}

fn proc_status_kb(pid: u32, key: &str) -> Option<u64> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    s.lines().find(|l| l.starts_with(key))?.split_whitespace().nth(1)?.parse().ok()
}

fn proc_rss_kb(pid: u32) -> Option<u64> {
    proc_status_kb(pid, "VmRSS:")
}
