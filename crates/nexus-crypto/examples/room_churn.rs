//! Смена участников комнаты во время разговора: обрывы голоса и безопасность (этап 2c).
//! cargo run --release -p nexus-crypto --example room_churn

use nexus_crypto::room::KeyPolicy;
use nexus_crypto::room_sim::{SimCfg, SimReport, run};

fn main() {
    println!(
        "| Сценарий | Схема | Входов / удалений | Кадров законным слушателям | Обрывы, % | Удержано и спасено / p95 удержания, мс | Удалённый ещё слышит: кадров / макс. мс после удаления | Нарушения секретности | Вход: сред. / макс. мс |"
    );
    println!("|---|---|---|---|---|---|---|---|---|");
    let scenarios: [(&str, u64, (u64, u64)); 3] = [
        (
            "обычный: смена раз в 700 мс, служебные 20–150 мс",
            700,
            (20, 150),
        ),
        ("частая смена: раз в 300 мс", 300, (20, 150)),
        ("медленный канал: служебные 50–400 мс", 700, (50, 400)),
    ];
    for (name, churn, sig) in scenarios {
        for (label, delay, hold) in [
            ("переключение 0 мс", 0u64, 0u64),
            ("переключение 150 мс", 150, 0),
            ("переключение 300 мс", 300, 0),
            ("0 мс + удержание 500 мс", 0, 500),
            ("50 мс + удержание 500 мс", 50, 500),
        ] {
            let rs: Vec<SimReport> = (1..=3)
                .map(|seed| {
                    run(SimCfg {
                        churn_ms: churn,
                        signal_delay_ms: sig,
                        duration_ms: 120_000,
                        policy: KeyPolicy {
                            switch_delay_ms: delay,
                            ..Default::default()
                        },
                        hold_ms: hold,
                        seed,
                        ..Default::default()
                    })
                })
                .collect();
            let sum = |f: &dyn Fn(&SimReport) -> u64| rs.iter().map(f).sum::<u64>();
            let legit = sum(&|r| r.legit_rx);
            let gl = sum(&|r| r.glitches);
            println!(
                "| {} | {} | {} / {} | {} | {:.3} | {} / {} | {} / {} | {} | {:.0} / {} |",
                name,
                label,
                sum(&|r| r.joins),
                sum(&|r| r.removes),
                legit,
                gl as f64 * 100.0 / legit.max(1) as f64,
                sum(&|r| r.held_recovered),
                rs.iter().map(|r| r.hold_p95_ms).max().unwrap(),
                sum(&|r| r.leaks),
                rs.iter().map(|r| r.leak_max_ms).max().unwrap(),
                sum(&|r| r.backward_violations),
                rs.iter().map(|r| r.join_latency_ms_avg).sum::<f64>() / rs.len() as f64,
                rs.iter().map(|r| r.join_latency_ms_max).max().unwrap(),
            );
        }
    }
    let r = run(SimCfg {
        duration_ms: 120_000,
        ..Default::default()
    });
    println!();
    println!(
        "Стоимость (комната до 16 устройств): Commit {:.0} байт, GroupInfo с деревом {:.0} байт; обработка Commit участником {:.0} мкс (макс. {} мкс); построение External Commit {:.0} мкс; SFrame 120 байт: шифрование {:.2} мкс, расшифровка {:.2} мкс",
        r.commit_bytes_avg,
        r.group_info_bytes_avg,
        r.commit_process_us_avg,
        r.commit_process_us_max,
        r.join_build_us_avg,
        r.sframe_enc_us,
        r.sframe_dec_us
    );
}
