//! Маршрутизация голоса через настоящий SFU на UDP: комнаты, переход, mute, уход.

use std::time::{Duration, Instant};

use nexus_sfu::test_client::{TestClient, offer};
use nexus_sfu::{SfuConfig, SfuEvent, SfuHandle};

async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(10), "timeout: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn client(sfu: &SfuHandle, id: i64, room: i64, slots: usize) -> TestClient {
    let prepared = offer(slots);
    let answer = sfu.join(id, room, prepared.2.clone()).await.unwrap();
    TestClient::start(id as u64, prepared, &answer, true)
}

#[tokio::test(flavor = "current_thread")]
async fn voice_is_routed_by_room_mute_and_move() {
    let (ev_tx, mut ev_rx) = tokio::sync::mpsc::channel(1024);
    let (sfu, thread) = SfuHandle::start(
        SfuConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            public: "127.0.0.1:0".parse().unwrap(),
        },
        ev_tx,
    )
    .unwrap();
    let a = client(&sfu, 1, 100, 4).await;
    let b = client(&sfu, 2, 100, 4).await;
    let c = client(&sfu, 3, 100, 4).await;
    let d = client(&sfu, 4, 200, 4).await;
    wait_until("all connected", || {
        [&a, &b, &c, &d]
            .iter()
            .all(|c| c.connected.load(std::sync::atomic::Ordering::Relaxed))
    })
    .await;
    wait_until("b hears a and c", || {
        b.count_from(1) > 10 && b.count_from(3) > 10
    })
    .await;
    assert_eq!(b.count_from(4), 0, "другая комната не слышна");
    assert_eq!(d.count_from(1) + d.count_from(2) + d.count_from(3), 0);
    assert_eq!(b.count_from(2), 0, "себя не слышно");

    // C переходит в комнату D.
    sfu.move_to(3, 200).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    b.reset();
    d.reset();
    wait_until("d hears c", || d.count_from(3) > 10).await;
    assert_eq!(b.count_from(3), 0, "ушедший в другую комнату не слышен");
    assert!(b.count_from(1) > 0);

    // Серверный mute A.
    sfu.mute(1, true).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    b.reset();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(b.count_from(1), 0, "заглушённый не слышен");
    sfu.mute(1, false).unwrap();
    wait_until("a unmuted", || b.count_from(1) > 5).await;

    // Номера пакетов в каждом слоте не идут назад, даже когда в слот попадает другой говорящий.
    assert_eq!(b.received.lock().unwrap().seq_backwards, 0);
    assert_eq!(d.received.lock().unwrap().seq_backwards, 0);

    let st = sfu.stats().await.unwrap();
    assert_eq!((st.peers, st.connected), (4, 4));
    let lat = {
        let mut l = b.received.lock().unwrap().latency_us.clone();
        l.sort_unstable();
        l[l.len() * 99 / 100]
    };
    assert!(lat < 50_000, "p99 задержки пересылки {lat} мкс");

    // Уход: слоты освобождаются, событие Disconnected.
    sfu.leave(2).unwrap();
    let mut saw = (false, false, false);
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(3) && !(saw.0 && saw.1 && saw.2) {
        match tokio::time::timeout(Duration::from_millis(200), ev_rx.recv()).await {
            Ok(Some(SfuEvent::Disconnected { peer: 2 })) => saw.0 = true,
            Ok(Some(SfuEvent::Slot {
                receiver: 1,
                origin: None,
                ..
            })) => saw.1 = true,
            Ok(Some(SfuEvent::Connected { .. })) | Ok(Some(SfuEvent::Slot { .. })) => saw.2 = true,
            _ => {}
        }
    }
    assert!(saw.0 && saw.1 && saw.2, "{saw:?}");
    sfu.stop();
    thread.join().unwrap();
}
