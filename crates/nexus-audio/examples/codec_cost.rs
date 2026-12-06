//! Стоимость Opus на один кадр 20 мс (кодирование и декодирование), complexity 10.
use nexus_audio::FRAME_SAMPLES;
use nexus_audio::codec::{EncoderConfig, FrameDecoder, VoiceDecoder, VoiceEncoder};
use nexus_audio::sim::SpeechGen;
use std::time::Instant;

fn main() {
    let n = 15_000; // 5 минут голоса
    let mut g = SpeechGen::new(1);
    let frames: Vec<Vec<f32>> = (0..n)
        .map(|_| {
            let mut f = vec![0.0; FRAME_SAMPLES];
            g.frame(&mut f);
            f
        })
        .collect();
    let mut enc = VoiceEncoder::new(&EncoderConfig::default()).unwrap();
    let t = Instant::now();
    let pkts: Vec<Option<Vec<u8>>> = frames
        .iter()
        .map(|f| enc.encode(f).unwrap().map(|p| p.to_vec()))
        .collect();
    let te = t.elapsed();
    let mut dec = VoiceDecoder::new().unwrap();
    let mut out = vec![0.0; FRAME_SAMPLES];
    let t = Instant::now();
    for p in &pkts {
        match p {
            Some(p) => dec.decode(p, &mut out),
            None => dec.conceal(&mut out),
        }
    }
    let td = t.elapsed();
    let sent = pkts.iter().filter(|p| p.is_some()).count();
    let bytes: usize = pkts.iter().flatten().map(|p| p.len()).sum();
    println!(
        "encode: {:.1} us/frame ({:.2} % of one core in real time)",
        te.as_micros() as f64 / n as f64,
        te.as_secs_f64() / (n as f64 * 0.02) * 100.0
    );
    println!(
        "decode: {:.1} us/frame ({:.2} % of one core per speaker)",
        td.as_micros() as f64 / n as f64,
        td.as_secs_f64() / (n as f64 * 0.02) * 100.0
    );
    println!(
        "sent {} of {} frames (DTX), avg payload {} bytes",
        sent,
        n,
        bytes / sent.max(1)
    );
}
