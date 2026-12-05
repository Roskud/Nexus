//! Общее для стенда SFU: протокол signaling и формат тестовой полезной нагрузки.
//!
//! Signaling: TCP, по одной JSON-строке в каждую сторону.
//!   клиент → сервер: {"room":1,"client":7,"sdp":"<offer>"}
//!   сервер → клиент: {"sdp":"<answer>"}
//!
//! Клиент предлагает 1 m-line audio sendonly (свой «микрофон») и K m-line audio recvonly
//! («слоты» для остальных участников комнаты). Сервер закрепляет каждого говорящего за
//! свободным слотом получателя. Так перестройка SDP при входе новых участников не нужна,
//! и все три SFU сравниваются в одинаковых условиях.

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;

#[derive(Serialize, Deserialize, Debug)]
pub struct Join {
    pub room: u32,
    pub client: u32,
    pub sdp: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Answer {
    pub sdp: String,
}

pub fn read_json<T: for<'de> Deserialize<'de>>(r: &mut BufReader<TcpStream>) -> std::io::Result<T> {
    let mut line = String::new();
    r.read_line(&mut line)?;
    serde_json::from_str(&line).map_err(std::io::Error::other)
}

pub fn write_json<T: Serialize>(w: &mut TcpStream, v: &T) -> std::io::Result<()> {
    let mut s = serde_json::to_string(v).map_err(std::io::Error::other)?;
    s.push('\n');
    w.write_all(s.as_bytes())
}

/// Размер тестовой полезной нагрузки: Opus 40 кбит/с (100 байт) + SFrame (~20 байт).
pub const PAYLOAD_LEN: usize = 120;

/// Полезная нагрузка: [0..4) id отправителя, [4..8) номер пакета, [8..16) время отправки, нс.
pub fn make_payload(client: u32, seq: u32, send_ns: u64) -> Vec<u8> {
    make_payload_len(client, seq, send_ns, PAYLOAD_LEN)
}

/// То же с произвольным размером (для «тяжёлых» потоков, имитирующих видео).
pub fn make_payload_len(client: u32, seq: u32, send_ns: u64, len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len.max(16)];
    p[0..4].copy_from_slice(&client.to_be_bytes());
    p[4..8].copy_from_slice(&seq.to_be_bytes());
    p[8..16].copy_from_slice(&send_ns.to_be_bytes());
    p
}

pub fn parse_payload(p: &[u8]) -> Option<(u32, u32, u64)> {
    if p.len() < 16 {
        return None;
    }
    Some((
        u32::from_be_bytes(p[0..4].try_into().ok()?),
        u32::from_be_bytes(p[4..8].try_into().ok()?),
        u64::from_be_bytes(p[8..16].try_into().ok()?),
    ))
}
