//! Минимальный SFU на str0m для сравнительного теста (этап 2).
//!
//! Один поток медиа, один UDP-порт, RTP-режим str0m (пакеты пересылаются без разборки на кадры).
//! Голос участника пересылается только участникам той же комнаты.
//!
//! Запуск: sfu-str0m <signal_addr> <media_addr>, например 127.0.0.1:7000 127.0.0.1:7001

use std::collections::HashMap;
use std::io::{BufReader, ErrorKind};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

use common::{Answer, Join, read_json, write_json};
use str0m::change::SdpOffer;
use str0m::crypto::from_feature_flags;
use str0m::media::{Direction, Mid};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{RtpPacket, RtpWrite};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc};

struct Client {
    id: u32,
    room: u32,
    rtc: Rtc,
    /// Server-side sending m-lines (client's recvonly slots), in order.
    slots: Vec<Mid>,
    /// origin client id -> slot mid
    slot_of: HashMap<u32, Mid>,
    next_timeout: Instant,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let signal: SocketAddr = args.get(1).map(String::as_str).unwrap_or("127.0.0.1:7000").parse().unwrap();
    let media: SocketAddr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:7001").parse().unwrap();

    from_feature_flags().install_process_default();

    let socket = UdpSocket::bind(media).expect("bind media");
    let media_addr = socket.local_addr().unwrap();
    let (tx, rx) = mpsc::sync_channel::<(u32, u32, Rtc)>(64);

    thread::spawn(move || signaling(signal, media_addr, tx));
    eprintln!("sfu-str0m: signal {signal}, media {media_addr}");
    run(socket, rx);
}

fn signaling(addr: SocketAddr, media_addr: SocketAddr, tx: SyncSender<(u32, u32, Rtc)>) {
    let listener = TcpListener::bind(addr).expect("bind signal");
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let Ok(join) = read_json::<Join>(&mut reader) else { continue };

        let mut rtc = Rtc::builder().set_rtp_mode(true).set_ice_lite(true).build(Instant::now());
        rtc.add_local_candidate(Candidate::host(media_addr, "udp").unwrap()).unwrap();
        let offer = SdpOffer::from_sdp_string(&join.sdp).expect("offer");
        let answer = rtc.sdp_api().accept_offer(offer).expect("accept offer");

        tx.send((join.room, join.client, rtc)).unwrap();
        // Wake the media loop so it picks up the new client before the first STUN arrives.
        if let Ok(w) = UdpSocket::bind("127.0.0.1:0") {
            let _ = w.send_to(&[0u8], media_addr);
        }
        let _ = write_json(&mut stream, &Answer { sdp: answer.to_sdp_string() });
    }
}

enum Fwd {
    Packet { room: u32, origin: u32, pkt: RtpPacket },
}

fn run(socket: UdpSocket, rx: Receiver<(u32, u32, Rtc)>) {
    let mut clients: Vec<Client> = Vec::new();
    let mut by_addr: HashMap<SocketAddr, usize> = HashMap::new();
    let mut queue: Vec<Fwd> = Vec::new();
    let mut buf = vec![0u8; 2000];
    let local = socket.local_addr().unwrap();

    loop {
        while let Ok((room, id, rtc)) = rx.try_recv() {
            clients.push(Client { id, room, rtc, slots: Vec::new(), slot_of: HashMap::new(), next_timeout: Instant::now() });
            by_addr.clear(); // indices may be stale after retain; rebuild lazily
        }

        let before = clients.len();
        clients.retain(|c| c.rtc.is_alive());
        if clients.len() != before {
            by_addr.clear();
        }

        let now = Instant::now();
        let next = clients.iter().map(|c| c.next_timeout).min().unwrap_or(now + Duration::from_millis(100));
        let wait = next.saturating_duration_since(now).clamp(Duration::from_micros(500), Duration::from_millis(100));
        socket.set_read_timeout(Some(wait)).unwrap();

        // Batch receive: one blocking read (with timeout), then drain what is already queued.
        socket.set_nonblocking(false).unwrap();
        let mut got = 0usize;
        loop {
            match socket.recv_from(&mut buf) {
                Ok((n, source)) => {
                    got += 1;
                    let now = Instant::now();
                    if let Ok(contents) = buf[..n].try_into() {
                        let input = Input::Receive(now, Receive { proto: Protocol::Udp, source, destination: local, contents });
                        let idx = match by_addr.get(&source) {
                            Some(&i) if i < clients.len() => Some(i),
                            _ => {
                                let found = clients.iter().position(|c| c.rtc.accepts(&input));
                                if let Some(i) = found {
                                    by_addr.insert(source, i);
                                }
                                found
                            }
                        };
                        if let Some(i) = idx {
                            if clients[i].rtc.handle_input(input).is_err() {
                                clients[i].rtc.disconnect();
                            }
                            drive(&mut clients[i], &socket, &mut queue);
                        }
                    }
                    if got == 1 {
                        socket.set_nonblocking(true).unwrap();
                    }
                    if got >= 128 {
                        break;
                    }
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
                Err(e) => panic!("recv: {e}"),
            }
        }

        forward(&mut clients, &socket, &mut queue);

        let now = Instant::now();
        for c in clients.iter_mut() {
            if c.next_timeout <= now {
                if c.rtc.handle_input(Input::Timeout(now)).is_err() {
                    c.rtc.disconnect();
                }
                drive(c, &socket, &mut queue);
            }
        }
        forward(&mut clients, &socket, &mut queue);
    }
}

/// Poll the client until it asks for a timeout; transmit and collect forwarded packets.
fn drive(c: &mut Client, socket: &UdpSocket, queue: &mut Vec<Fwd>) {
    loop {
        if !c.rtc.is_alive() {
            return;
        }
        match c.rtc.poll_output() {
            Ok(Output::Transmit(t)) => {
                let _ = socket.send_to(&t.contents, t.destination);
            }
            Ok(Output::Timeout(t)) => {
                c.next_timeout = t;
                return;
            }
            Ok(Output::Event(e)) => match e {
                Event::MediaAdded(m) => {
                    if m.direction == Direction::SendOnly {
                        c.slots.push(m.mid);
                    }
                }
                Event::RtpPacket(pkt) => queue.push(Fwd::Packet { room: c.room, origin: c.id, pkt }),
                Event::IceConnectionStateChange(IceConnectionState::Disconnected) => c.rtc.disconnect(),
                _ => {}
            },
            Err(_) => {
                c.rtc.disconnect();
                return;
            }
        }
    }
}

fn forward(clients: &mut [Client], socket: &UdpSocket, queue: &mut Vec<Fwd>) {
    let mut dirty = vec![false; clients.len()];
    while !queue.is_empty() {
        let batch: Vec<Fwd> = std::mem::take(queue);
        for Fwd::Packet { room, origin, pkt } in batch {
            for (i, c) in clients.iter_mut().enumerate() {
                if c.room != room || c.id == origin {
                    continue;
                }
                let mid = match c.slot_of.get(&origin) {
                    Some(m) => *m,
                    None => {
                        let used = c.slot_of.len();
                        let Some(m) = c.slots.get(used).copied() else { continue };
                        c.slot_of.insert(origin, m);
                        m
                    }
                };
                let mut api = c.rtc.direct_api();
                let Some(tx) = api.stream_tx_by_mid(mid, None) else { continue };
                tx.write_rtp(
                    RtpWrite::new(pkt.header.payload_type, pkt.seq_no, pkt.header.timestamp, pkt.timestamp, pkt.payload.clone())
                        .marker(pkt.header.marker),
                );
                dirty[i] = true;
            }
        }
        // str0m schedules written packets on the next time input: one "now" per touched client sends the whole batch.
        let now = Instant::now();
        for (i, c) in clients.iter_mut().enumerate() {
            if std::mem::take(&mut dirty[i]) {
                if c.rtc.handle_input(Input::Timeout(now)).is_err() {
                    c.rtc.disconnect();
                }
                drive(c, socket, queue);
            }
        }
    }
}
