//! Минимальный SFU на mediasoup (C++ worker, Rust API) для сравнительного теста (этап 2).
//!
//! У mediasoup нет SDP, поэтому здесь тонкий мост: offer клиента разбирается вручную
//! (mid-ы, направления, SSRC, id расширения MID, DTLS-отпечаток), answer собирается из
//! параметров WebRtcTransport. Каждый говорящий попадает в свободный «слот» получателя через
//! `ConsumerOptions::mid`, поэтому перестройка SDP при входе новых участников не нужна.
//! Один WebRtcServer на один UDP-порт — как у sfu-str0m.
//!
//! Запуск: sfu-mediasoup <signal_addr> <media_addr>

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroU8};
use std::sync::Arc;

use common::{Answer, Join};
use mediasoup::prelude::*;
use mediasoup::types::data_structures::{DtlsFingerprint, DtlsRole};
use mediasoup::types::rtp_parameters::{RtpHeaderExtension, RtpHeaderExtensionDirection};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

struct Peer {
    id: u32,
    transport: WebRtcTransport,
    producer: Producer,
    free_slots: VecDeque<String>,
    caps: RtpCapabilities,
    _consumers: Vec<Consumer>,
}

struct Room {
    router: Router,
    peers: Vec<Peer>,
}

struct State {
    worker: Worker,
    server: WebRtcServer,
    rooms: HashMap<u32, Room>,
}

#[derive(Default, Debug)]
struct ParsedOffer {
    /// (mid, direction, ssrc)
    media: Vec<(String, String, Option<u32>)>,
    mid_ext_id: u16,
    fingerprint: Vec<u8>,
}

fn parse_offer(sdp: &str) -> ParsedOffer {
    let mut o = ParsedOffer::default();
    for raw in sdp.lines() {
        let l = raw.trim();
        if l.starts_with("m=") {
            o.media.push((String::new(), String::new(), None));
        } else if let Some(v) = l.strip_prefix("a=mid:") {
            if let Some(m) = o.media.last_mut() {
                m.0 = v.to_string();
            }
        } else if matches!(l, "a=sendonly" | "a=recvonly" | "a=sendrecv" | "a=inactive") {
            if let Some(m) = o.media.last_mut() {
                m.1 = l[2..].to_string();
            }
        } else if let Some(v) = l.strip_prefix("a=ssrc:") {
            if let Some(m) = o.media.last_mut() {
                if m.2.is_none() {
                    m.2 = v.split_whitespace().next().and_then(|s| s.parse().ok());
                }
            }
        } else if let Some(v) = l.strip_prefix("a=extmap:") {
            let mut it = v.split_whitespace();
            if let (Some(id), Some(uri)) = (it.next(), it.next()) {
                if uri == "urn:ietf:params:rtp-hdrext:sdes:mid" {
                    o.mid_ext_id = id.split('/').next().unwrap().parse().unwrap();
                }
            }
        } else if let Some(v) = l.strip_prefix("a=fingerprint:sha-256 ") {
            o.fingerprint = v.split(':').map(|h| u8::from_str_radix(h, 16).unwrap()).collect();
        }
    }
    o
}

fn opus_params() -> RtpCodecParametersParameters {
    let mut p = RtpCodecParametersParameters::default();
    p.insert("minptime", 10u32);
    p.insert("useinbandfec", 1u32);
    p
}

fn opus_cap() -> RtpCodecCapability {
    RtpCodecCapability::Audio {
        mime_type: MimeTypeAudio::Opus,
        preferred_payload_type: Some(111),
        clock_rate: NonZeroU32::new(48000).unwrap(),
        channels: NonZeroU8::new(2).unwrap(),
        parameters: opus_params(),
        rtcp_feedback: vec![],
    }
}

fn hex_fp(fp: &DtlsFingerprint) -> String {
    match fp {
        DtlsFingerprint::Sha256 { value } => value.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"),
        _ => String::new(),
    }
}

fn build_answer(offer: &ParsedOffer, t: &WebRtcTransport) -> String {
    let ice = t.ice_parameters();
    let fp = t.dtls_parameters().fingerprints.iter().find(|f| matches!(f, DtlsFingerprint::Sha256 { .. })).map(hex_fp).unwrap();
    let mids: Vec<&str> = offer.media.iter().map(|m| m.0.as_str()).collect();
    let mut s = String::new();
    s += "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n";
    s += &format!("a=group:BUNDLE {}\r\n", mids.join(" "));
    s += "a=ice-lite\r\na=msid-semantic: WMS *\r\n";
    for (mid, dir, _) in &offer.media {
        let my_dir = match dir.as_str() {
            "sendonly" => "recvonly",
            "recvonly" => "sendonly",
            _ => "inactive",
        };
        s += "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\n";
        s += &format!("a=ice-ufrag:{}\r\na=ice-pwd:{}\r\n", ice.username_fragment, ice.password);
        s += &format!("a=fingerprint:sha-256 {fp}\r\na=setup:passive\r\n");
        s += &format!("a=mid:{mid}\r\na={my_dir}\r\na=rtcp-mux\r\n");
        s += &format!("a=extmap:{} urn:ietf:params:rtp-hdrext:sdes:mid\r\n", offer.mid_ext_id);
        s += "a=rtpmap:111 opus/48000/2\r\na=fmtp:111 minptime=10;useinbandfec=1\r\n";
        for c in t.ice_candidates() {
            s += &format!("a=candidate:{} 1 udp {} {} {} typ host\r\n", c.foundation, c.priority, c.address, c.port);
        }
        s += "a=end-of-candidates\r\n";
    }
    s
}

async fn join(j: Join, state: Arc<Mutex<State>>) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let offer = parse_offer(&j.sdp);
    let mut st = state.lock().await;
    if !st.rooms.contains_key(&j.room) {
        let router = st.worker.create_router(RouterOptions::new(vec![opus_cap()])).await?;
        st.rooms.insert(j.room, Room { router, peers: Vec::new() });
    }
    let server = st.server.clone();
    let room = st.rooms.get_mut(&j.room).unwrap();

    let transport = room.router.create_webrtc_transport(WebRtcTransportOptions::new_with_server(server)).await?;
    let answer = build_answer(&offer, &transport);

    let mut value = [0u8; 32];
    value.copy_from_slice(&offer.fingerprint);
    transport
        .connect(WebRtcTransportRemoteParameters {
            dtls_parameters: DtlsParameters { role: DtlsRole::Client, fingerprints: vec![DtlsFingerprint::Sha256 { value }] },
        })
        .await?;

    let (send_mid, _, send_ssrc) = offer.media.iter().find(|m| m.1 == "sendonly").cloned().ok_or("no sendonly m-line")?;
    let mut rtp = RtpParameters::default();
    rtp.mid = Some(send_mid);
    rtp.codecs = vec![RtpCodecParameters::Audio {
        mime_type: MimeTypeAudio::Opus,
        payload_type: 111,
        clock_rate: NonZeroU32::new(48000).unwrap(),
        channels: NonZeroU8::new(2).unwrap(),
        parameters: opus_params(),
        rtcp_feedback: vec![],
    }];
    rtp.header_extensions = vec![RtpHeaderExtensionParameters { uri: RtpHeaderExtensionUri::Mid, id: offer.mid_ext_id, encrypt: false }];
    rtp.encodings = vec![RtpEncodingParameters { ssrc: send_ssrc, ..Default::default() }];
    rtp.rtcp = RtcpParameters { cname: Some(format!("c{}", j.client)), reduced_size: true };
    let producer = transport.produce(ProducerOptions::new(MediaKind::Audio, rtp)).await?;

    let caps = RtpCapabilities {
        codecs: vec![opus_cap()],
        header_extensions: vec![RtpHeaderExtension {
            kind: MediaKind::Audio,
            uri: RtpHeaderExtensionUri::Mid,
            preferred_id: offer.mid_ext_id,
            preferred_encrypt: false,
            direction: RtpHeaderExtensionDirection::SendRecv,
        }],
    };
    let mut me = Peer {
        id: j.client,
        transport,
        producer,
        free_slots: offer.media.iter().filter(|m| m.1 == "recvonly").map(|m| m.0.clone()).collect(),
        caps,
        _consumers: Vec::new(),
    };

    for p in room.peers.iter_mut() {
        // Existing peer hears the newcomer.
        if let Some(mid) = p.free_slots.pop_front() {
            let mut o = ConsumerOptions::new(me.producer.id(), p.caps.clone());
            o.mid = Some(mid);
            p._consumers.push(p.transport.consume(o).await?);
        }
        // Newcomer hears the existing peer.
        if let Some(mid) = me.free_slots.pop_front() {
            let mut o = ConsumerOptions::new(p.producer.id(), me.caps.clone());
            o.mid = Some(mid);
            me._consumers.push(me.transport.consume(o).await?);
        }
    }
    let _ = me.id;
    room.peers.push(me);
    Ok(answer)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let signal = args.get(1).cloned().unwrap_or("127.0.0.1:7000".into());
    let media: SocketAddr = args.get(2).cloned().unwrap_or("127.0.0.1:7001".into()).parse().unwrap();

    let wm = WorkerManager::new();
    let worker = wm.create_worker(WorkerSettings::default()).await.expect("worker");
    let server = worker
        .create_webrtc_server(WebRtcServerOptions::new(WebRtcServerListenInfos::new(ListenInfo {
            protocol: Protocol::Udp,
            ip: media.ip(),
            announced_address: None,
            expose_internal_ip: false,
            port: Some(media.port()),
            port_range: None,
            flags: None,
            send_buffer_size: None,
            recv_buffer_size: None,
        })))
        .await
        .expect("webrtc server");
    let state = Arc::new(Mutex::new(State { worker, server, rooms: HashMap::new() }));
    if std::env::var("MS_DEBUG").is_ok() {
        let st = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                let st = st.lock().await;
                for room in st.rooms.values() {
                    for p in &room.peers {
                        let ps = p.producer.get_stats().await.map(|v| format!("{v:?}")).unwrap_or_default();
                        eprintln!("peer {} producer: {}", p.id, &ps[..ps.len().min(2000)]);
                        for c in &p._consumers {
                            let cs = c.get_stats().await.map(|v| format!("{v:?}")).unwrap_or_default();
                            eprintln!("  consumer: {}", &cs[..cs.len().min(2000)]);
                        }
                    }
                }
            }
        });
    }

    let listener = TcpListener::bind(&signal).await.unwrap();
    eprintln!("sfu-mediasoup: signal {signal}, media {media}");
    loop {
        let (sock, _) = listener.accept().await.unwrap();
        let state = state.clone();
        tokio::spawn(async move {
            let (r, mut w) = sock.into_split();
            let mut line = String::new();
            if BufReader::new(r).read_line(&mut line).await.is_err() {
                return;
            }
            let Ok(j) = serde_json::from_str::<Join>(&line) else { return };
            match join(j, state).await {
                Ok(sdp) => {
                    let mut s = serde_json::to_string(&Answer { sdp }).unwrap();
                    s.push('\n');
                    let _ = w.write_all(s.as_bytes()).await;
                }
                Err(e) => eprintln!("join failed: {e}"),
            }
        });
    }
}
