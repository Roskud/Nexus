//! Нагрузка «N говорят одновременно» на SFU (регрессия этапа 2a, сценарий B).
//!
//! cargo run --release -p nexus-sfu --features test-client --example talkers -- 32 0 20
//! аргументы: число говорящих, voice_top_n (0 — пересылать всех), длительность, с.
//! Печатает долю ядра потока SFU (Linux), пакеты/с, задержку и сколько получил каждый слушатель.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use nexus_sfu::test_client::{TestClient, offer};
use nexus_sfu::{SfuConfig, SfuHandle};

#[cfg(target_os = "linux")]
fn sfu_thread_cpu_ticks() -> Option<u64> {
    for e in std::fs::read_dir("/proc/self/task").ok()? {
        let p = e.ok()?.path();
        if std::fs::read_to_string(p.join("comm")).ok()?.trim() == "nexus-sfu" {
            let stat = std::fs::read_to_string(p.join("stat")).ok()?;
            let rest = &stat[stat.rfind(')')? + 2..];
            let f: Vec<&str> = rest.split_whitespace().collect();
            return Some(f[11].parse::<u64>().ok()? + f[12].parse::<u64>().ok()?);
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn sfu_thread_cpu_ticks() -> Option<u64> {
    None
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<usize> = std::env::args()
        .skip(1)
        .map(|a| a.parse().expect("number"))
        .collect();
    let n = *args.first().unwrap_or(&32);
    let top_n = *args.get(1).unwrap_or(&0);
    let secs = *args.get(2).unwrap_or(&20) as u64;
    let slots = if top_n == 0 { n - 1 } else { top_n + 2 };

    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel(65536);
    tokio::spawn(async move { while ev_rx.recv().await.is_some() {} });
    let (sfu, _t) = SfuHandle::start(
        SfuConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            public: "127.0.0.1:0".parse().unwrap(),
            voice_top_n: top_n,
        },
        ev_tx,
    )
    .unwrap();
    let mut clients = Vec::new();
    for id in 0..n {
        let prepared = offer(slots);
        let answer = sfu.join(id as i64, 1, prepared.2.clone()).await.unwrap();
        let c = TestClient::start(id as u64, prepared, &answer, true);
        // Разная громкость, как в живом разговоре.
        c.level.store(-20 - (id as i32 % 30), Ordering::Relaxed);
        clients.push(c);
    }
    let t = Instant::now();
    while !clients.iter().all(|c| c.connected.load(Ordering::Relaxed)) {
        assert!(t.elapsed() < Duration::from_secs(20), "not all connected");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    println!("{n} talkers connected in {} ms", t.elapsed().as_millis());
    tokio::time::sleep(Duration::from_secs(2)).await;
    for c in &clients {
        c.reset();
    }
    let s0 = sfu.stats().await.unwrap();
    let cpu0 = sfu_thread_cpu_ticks();
    let t0 = Instant::now();
    tokio::time::sleep(Duration::from_secs(secs)).await;
    let el = t0.elapsed().as_secs_f64();
    let cpu1 = sfu_thread_cpu_ticks();
    let s1 = sfu.stats().await.unwrap();
    let ticks = 100.0; // USER_HZ
    let cpu = match (cpu0, cpu1) {
        (Some(a), Some(b)) => format!("{:.1} %", (b - a) as f64 / ticks / el * 100.0),
        _ => "n/a".into(),
    };
    let mut lat: Vec<u32> = Vec::new();
    let mut per_rx: Vec<f64> = Vec::new();
    for c in &clients {
        let r = c.received.lock().unwrap();
        lat.extend(&r.latency_us);
        per_rx.push(r.from.values().sum::<u64>() as f64 / el);
    }
    lat.sort_unstable();
    let q = |p: f64| {
        lat.get(((lat.len() as f64 - 1.0) * p) as usize)
            .copied()
            .unwrap_or(0) as f64
            / 1000.0
    };
    // Слушатель получает N громких, а говорящий из этих N — остальных N−1 (себя он не слышит).
    let ideal = if top_n == 0 || top_n >= n {
        50.0 * (n - 1) as f64
    } else {
        let k = top_n as f64;
        50.0 * (k * (k - 1.0) + (n as f64 - k) * k) / n as f64
    };
    let avg_rx = per_rx.iter().sum::<f64>() / per_rx.len() as f64;
    println!(
        "top_n={top_n}: SFU CPU {cpu} of one core, rx {:.0} pkt/s, tx {:.0} pkt/s, latency p50 {:.2} ms / p99 {:.2} ms, per listener {:.0} pkt/s (ideal {ideal:.0}, {:.2} % short), dropped by top-N {:.0}/s, no slot {}",
        (s1.rx_packets - s0.rx_packets) as f64 / el,
        (s1.tx_packets - s0.tx_packets) as f64 / el,
        q(0.5),
        q(0.99),
        avg_rx,
        (1.0 - avg_rx / ideal) * 100.0,
        (s1.dropped_top_n - s0.dropped_top_n) as f64 / el,
        s1.dropped_no_slot - s0.dropped_no_slot,
    );
}
