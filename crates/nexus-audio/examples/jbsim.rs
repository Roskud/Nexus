//! Сравнение jitter buffer-ов на моделях сети (этап 2b).
//!
//! cargo run --release -p nexus-audio --example jbsim [секунд=300] [сидов=3]

use nexus_audio::jitter::JitterConfig;
use nexus_audio::sim::{NetModel, SimResult, run};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let secs: u64 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(300);
    let seeds: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(3);
    let buffers: Vec<(&str, JitterConfig)> = vec![
        ("adaptive", JitterConfig::default()),
        (
            "adaptive-q95",
            JitterConfig {
                quantile: 0.95,
                ..Default::default()
            },
        ),
        (
            "adaptive-q80",
            JitterConfig {
                quantile: 0.80,
                ..Default::default()
            },
        ),
        (
            "fixed-40",
            JitterConfig {
                fixed_delay_ms: Some(40),
                ..Default::default()
            },
        ),
        (
            "fixed-80",
            JitterConfig {
                fixed_delay_ms: Some(80),
                ..Default::default()
            },
        ),
        (
            "fixed-120",
            JitterConfig {
                fixed_delay_ms: Some(120),
                ..Default::default()
            },
        ),
    ];
    println!(
        "| Сеть | Буфер | Потеряно в сети, % | Не услышано (после FEC/PLC), % | Восстановлено FEC, % | Задержка сеть+буфер, сред. / p95, мс | Цель буфера, сред. мс | Ускорений / растяжений / кадров ожидания посреди речи в мин |"
    );
    println!("|---|---|---|---|---|---|---|---|");
    for name in NetModel::PRESETS {
        let net = NetModel::preset(name).unwrap();
        for (bname, cfg) in &buffers {
            let rs: Vec<SimResult> = (0..seeds)
                .map(|s| run(&net, cfg, bname, secs, 1000 + s))
                .collect();
            let m = |f: &dyn Fn(&SimResult) -> f64| rs.iter().map(f).sum::<f64>() / rs.len() as f64;
            println!(
                "| {} | {} | {:.2} | {:.2} | {:.2} | {:.0} / {:.0} | {:.0} | {:.1} / {:.1} / {:.1} |",
                name,
                bname,
                m(&|r| r.lost_in_net as f64 * 100.0 / r.sent.max(1) as f64),
                m(&|r| r.concealed_pct),
                m(&|r| r.fec_pct),
                m(&|r| r.delay_mean_ms),
                m(&|r| r.delay_p95_ms),
                m(&|r| r.target_mean_ms),
                m(&|r| r.accelerate_per_min),
                m(&|r| r.expand_per_min),
                m(&|r| r.wait_per_min),
            );
        }
    }
}
