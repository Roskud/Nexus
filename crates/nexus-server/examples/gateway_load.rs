//! Нагрузка на шлюз: N TLS-подключений с keepalive и «буря» входов (Argon2id на сервере).
//! cargo run --release -p nexus-server --example gateway_load -- <addr> <pin-hex> [клиентов=32] [секунд=60]

use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use nexus_client_core::net::{ServerPin, connect};
use nexus_proto::{
    Device, Empty, Hello, Login, PROTOCOL_VERSION, client_msg::Body as C, server_msg::Body as S,
};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let addr = a.get(1).expect("addr").parse().unwrap();
    let pin: [u8; 32] = hex::decode(a.get(2).expect("pin").trim_start_matches("sha256:"))
        .unwrap()
        .try_into()
        .unwrap();
    let n: usize = a.get(3).and_then(|x| x.parse().ok()).unwrap_or(32);
    let secs: u64 = a.get(4).and_then(|x| x.parse().ok()).unwrap_or(60);
    let server = ServerPin {
        addr,
        pins: vec![pin],
    };

    let t0 = Instant::now();
    let mut conns = Vec::new();
    for _ in 0..n {
        let mut c = connect(&server).await.expect("connect");
        let r = c
            .request(C::Hello(Hello {
                protocol_version: PROTOCOL_VERSION,
                client_version: "load".into(),
            }))
            .await
            .unwrap();
        assert!(matches!(r, S::HelloOk(_)));
        conns.push(c);
    }
    println!(
        "{} connections (TLS 1.3 + WS + Hello) in {} ms",
        n,
        t0.elapsed().as_millis()
    );

    // Параллельная буря: все клиенты отправляют вход одновременно (пиковая память Argon2id).
    if a.get(5).map(String::as_str) == Some("parallel") {
        let t = Instant::now();
        let mut hs = Vec::new();
        for (i, mut c) in conns.drain(..).enumerate() {
            hs.push(tokio::spawn(async move {
                let k = SigningKey::from_bytes(&[i as u8 + 1; 32]);
                let r = c
                    .request(C::Login(Login {
                        username: format!("nobody{i}"),
                        password: "wrong password".into(),
                        device: Some(Device {
                            key: k.verifying_key().to_bytes().to_vec(),
                            alg: "ed25519".into(),
                            hw_fingerprint: vec![],
                            name: "load".into(),
                        }),
                    }))
                    .await
                    .unwrap();
                assert!(matches!(r, S::Error(_)));
                c
            }));
        }
        for h in hs {
            conns.push(h.await.unwrap());
        }
        println!(
            "{} parallel logins: total {} ms",
            n,
            t.elapsed().as_millis()
        );
    }

    // Буря входов: каждый клиент — одна попытка входа (на сервере — Argon2id, не более 2 одновременно).
    let t1 = Instant::now();
    let mut lat = Vec::new();
    for (i, c) in conns.iter_mut().enumerate() {
        let k = SigningKey::from_bytes(&[i as u8 + 1; 32]);
        let t = Instant::now();
        let r = c
            .request(C::Login(Login {
                username: format!("nobody{i}"),
                password: "wrong password".into(),
                device: Some(Device {
                    key: k.verifying_key().to_bytes().to_vec(),
                    alg: "ed25519".into(),
                    hw_fingerprint: vec![],
                    name: "load".into(),
                }),
            }))
            .await
            .unwrap();
        assert!(matches!(r, S::Error(_)));
        lat.push(t.elapsed().as_millis());
    }
    lat.sort();
    println!(
        "{} sequential logins: total {} ms, p50 {} ms, max {} ms",
        n,
        t1.elapsed().as_millis(),
        lat[lat.len() / 2],
        lat[lat.len() - 1]
    );

    // Keepalive: Ping каждые 5 с от каждого клиента.
    let end = Instant::now() + Duration::from_secs(secs);
    let mut pings = 0u64;
    while Instant::now() < end {
        for c in conns.iter_mut() {
            let r = c.request(C::Ping(Empty {})).await.unwrap();
            assert!(matches!(r, S::Pong(_)));
            pings += 1;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    println!("keepalive: {pings} pings over {secs} s, all answered");
}
