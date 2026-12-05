//! Минимальный SFU на webrtc-rs 0.21 для сравнительного теста (этап 2).
//!
//! Обычное использование API в стиле Pion: один PeerConnection на клиента (со своим UDP-сокетом),
//! входящие треки читаются задачей tokio, пакеты пишутся в TrackLocalStaticRTP-слоты получателей
//! той же комнаты. Поведение (слоты, комнаты) совпадает с sfu-str0m.
//!
//! Запуск: sfu-webrtcrs <signal_addr> <media_ip>

use std::collections::HashMap;
use std::sync::Arc;

use common::{Answer, Join};
use rtc::interceptor::Registry;
use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::interceptor_registry::register_default_interceptors;
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_OPUS, MediaEngine};
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::rtp_transceiver::rtp_sender::{RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::track_local::static_rtp::TrackLocalStaticRTP;
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::peer_connection::{PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCIceGatheringState};
use webrtc::runtime::{Sender, channel, default_runtime};

struct Peer {
    id: u32,
    room: u32,
    slots: Vec<(Arc<TrackLocalStaticRTP>, u32)>,
    slot_of: HashMap<u32, usize>,
}

type State = Arc<Mutex<Vec<Peer>>>;

struct Handler {
    id: u32,
    room: u32,
    state: State,
    gather_tx: Sender<()>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_gathering_state_change(&self, s: RTCIceGatheringState) {
        if s == RTCIceGatheringState::Complete {
            let _ = self.gather_tx.try_send(());
        }
    }

    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        let (origin, room, state) = (self.id, self.room, self.state.clone());
        tokio::spawn(async move {
            // Cache of targets for this origin; refreshed when the room membership changes.
            while let Some(evt) = track.poll().await {
                let TrackRemoteEvent::OnRtpPacket(packet) = evt else { continue };
                let targets: Vec<(Arc<TrackLocalStaticRTP>, u32)> = {
                    let mut peers = state.lock().await;
                    let mut out = Vec::new();
                    for p in peers.iter_mut() {
                        if p.room != room || p.id == origin {
                            continue;
                        }
                        let next = p.slot_of.len();
                        let idx = *p.slot_of.entry(origin).or_insert(next);
                        if let Some(t) = p.slots.get(idx) {
                            out.push(t.clone());
                        }
                    }
                    out
                };
                for (t, ssrc) in targets {
                    let mut pkt = packet.clone();
                    pkt.header.ssrc = ssrc;
                    let _ = t.write_rtp(pkt).await;
                }
            }
        });
    }
}

fn opus() -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: MIME_TYPE_OPUS.to_owned(),
            clock_rate: 48000,
            channels: 2,
            sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
            rtcp_feedback: vec![],
        },
        payload_type: 111,
        ..Default::default()
    }
}

async fn join(j: Join, media_ip: String, state: State) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let mut me = MediaEngine::default();
    me.register_codec(opus(), RtpCodecKind::Audio)?;
    let registry = register_default_interceptors(Registry::new(), &mut me)?;
    let (gather_tx, mut gather_rx) = channel::<()>(1);
    let handler = Arc::new(Handler { id: j.client, room: j.room, state: state.clone(), gather_tx });

    let pc = PeerConnectionBuilder::new()
        .with_configuration(RTCConfigurationBuilder::new().build())
        .with_media_engine(me)
        .with_interceptor_registry(registry)
        .with_handler(handler)
        .with_runtime(default_runtime().unwrap())
        .with_udp_addrs(vec![format!("{media_ip}:0")])
        .build()
        .await?;

    pc.set_remote_description(RTCSessionDescription::offer(j.sdp)?).await?;

    let recv_slots = pc.get_transceivers().await.len().saturating_sub(1);
    let mut slots = Vec::new();
    for i in 0..recv_slots {
        let ssrc = rand::random::<u32>();
        let t = Arc::new(TrackLocalStaticRTP::new(MediaStreamTrack::new(
            format!("s{}", j.client),
            format!("t{}-{i}", j.client),
            format!("l{}-{i}", j.client),
            RtpCodecKind::Audio,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters { ssrc: Some(ssrc), ..Default::default() },
                codec: opus().rtp_codec,
                ..Default::default()
            }],
        )));
        pc.add_track(t.clone() as Arc<dyn TrackLocal>).await?;
        slots.push((t, ssrc));
    }

    let answer = pc.create_answer(None).await?;
    pc.set_local_description(answer).await?;
    let _ = gather_rx.recv().await;
    let sdp = pc.local_description().await.ok_or("no local description")?.sdp;

    state.lock().await.push(Peer { id: j.client, room: j.room, slots, slot_of: HashMap::new() });
    // Keep the PeerConnection alive for the process lifetime (benchmark).
    Box::leak(Box::new(pc));
    Ok(sdp)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let signal = args.get(1).cloned().unwrap_or("127.0.0.1:7000".into());
    let media_ip = args.get(2).cloned().unwrap_or("127.0.0.1".into());
    let state: State = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind(&signal).await.unwrap();
    eprintln!("sfu-webrtcrs: signal {signal}, media {media_ip}");
    loop {
        let (sock, _) = listener.accept().await.unwrap();
        let (state, media_ip) = (state.clone(), media_ip.clone());
        tokio::spawn(async move {
            let (r, mut w) = sock.into_split();
            let mut line = String::new();
            if BufReader::new(r).read_line(&mut line).await.is_err() {
                return;
            }
            let Ok(j) = serde_json::from_str::<Join>(&line) else { return };
            match join(j, media_ip, state).await {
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
