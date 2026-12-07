//! Маршрутизация голоса через настоящий SFU на UDP: комнаты, переход, mute, уход.

use std::time::{Duration, Instant};

use nexus_sfu::test_client::{TestClient, offer};
use nexus_sfu::{SfuConfig, SfuEvent, SfuHandle};

/// Тесты файла нагружают CPU (десятки клиентов в отладочной сборке) — по одному за раз.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(10), "timeout: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn sfu(
    top_n: usize,
) -> (
    SfuHandle,
    std::thread::JoinHandle<()>,
    tokio::sync::mpsc::Receiver<SfuEvent>,
) {
    let (ev_tx, ev_rx) = tokio::sync::mpsc::channel(4096);
    let (h, t) = SfuHandle::start(
        SfuConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            public: "127.0.0.1:0".parse().unwrap(),
            voice_top_n: top_n,
        },
        ev_tx,
    )
    .unwrap();
    (h, t, ev_rx)
}

async fn client(sfu: &SfuHandle, id: i64, room: i64, slots: usize) -> TestClient {
    let prepared = offer(slots);
    let answer = sfu.join(id, room, prepared.2.clone()).await.unwrap();
    TestClient::start(id as u64, prepared, &answer, true)
}

#[tokio::test(flavor = "current_thread")]
async fn voice_is_routed_by_room_mute_and_move() {
    let _serial = SERIAL.lock().await;
    let (sfu, thread, mut ev_rx) = sfu(6);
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

/// «N самых громких»: из 8 говорящих слышны 3 самых громких; замолчал один — его место
/// занимает следующий, слотов у слушателя хватает (освободившийся слот переиспользуется).
#[tokio::test(flavor = "current_thread")]
async fn only_loudest_n_are_forwarded() {
    let _serial = SERIAL.lock().await;
    use std::sync::atomic::Ordering;
    let (sfu, thread, _ev) = sfu(3);
    let mut talkers = Vec::new();
    for id in 1..=8 {
        let c = client(&sfu, id, 1, 3).await;
        c.level
            .store(if id <= 3 { -10 } else { -50 }, Ordering::Relaxed);
        talkers.push(c);
    }
    let listener = {
        let prepared = offer(3);
        let answer = sfu.join(99, 1, prepared.2.clone()).await.unwrap();
        TestClient::start(99, prepared, &answer, false)
    };
    wait_until("connected", || {
        talkers.iter().all(|c| c.connected.load(Ordering::Relaxed))
            && listener.connected.load(Ordering::Relaxed)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    listener.reset();
    tokio::time::sleep(Duration::from_millis(600)).await;
    let heard: Vec<u64> = (1..=8).filter(|&o| listener.count_from(o) > 5).collect();
    assert_eq!(heard, vec![1, 2, 3], "слышны только трое самых громких");

    // Первый замолчал: через пересчёт слышен кто-то из тихих, но всего по-прежнему трое.
    talkers[0].talking.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(800)).await;
    listener.reset();
    tokio::time::sleep(Duration::from_millis(600)).await;
    let heard: Vec<u64> = (1..=8).filter(|&o| listener.count_from(o) > 5).collect();
    assert_eq!(heard.len(), 3, "{heard:?}");
    assert!(
        heard.contains(&2) && heard.contains(&3) && !heard.contains(&1),
        "{heard:?}"
    );
    assert_eq!(listener.received.lock().unwrap().seq_backwards, 0);
    let st = sfu.stats().await.unwrap();
    assert!(st.dropped_top_n > 0);
    sfu.stop();
    thread.join().unwrap();
}

/// Регрессия «32 говорят одновременно» (сценарий B этапа 2a) при «6 самых громких»:
/// никто не теряет пакеты выбранных говорящих, задержка пересылки в норме.
/// Цифры CPU — в примере `talkers` (release); здесь — только корректность под нагрузкой.
#[tokio::test(flavor = "current_thread")]
async fn thirty_two_talkers_regression() {
    let _serial = SERIAL.lock().await;
    use std::sync::atomic::Ordering;
    let (sfu, thread, mut ev) = sfu(6);
    tokio::spawn(async move { while ev.recv().await.is_some() {} });
    let mut clients = Vec::new();
    for id in 0..32 {
        let c = client(&sfu, id, 1, 8).await;
        c.level.store(-20 - (id as i32 % 30), Ordering::Relaxed);
        clients.push(c);
    }
    wait_until("32 connected", || {
        clients.iter().all(|c| c.connected.load(Ordering::Relaxed))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    for c in &clients {
        c.reset();
    }
    let t = Instant::now();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let el = t.elapsed().as_secs_f64();
    let total: u64 = clients
        .iter()
        .map(|c| c.received.lock().unwrap().from.values().sum::<u64>())
        .sum();
    // 6 громких: 26 слушателей × 6 + 6 × 5 потоков по 50 пакетов/с.
    let ideal = (26.0 * 6.0 + 6.0 * 5.0) * 50.0 * el;
    let ratio = total as f64 / ideal;
    assert!(
        ratio > 0.95,
        "получено {:.1} % от ожидаемого",
        ratio * 100.0
    );
    let mut lat: Vec<u32> = clients
        .iter()
        .flat_map(|c| c.received.lock().unwrap().latency_us.clone())
        .collect();
    lat.sort_unstable();
    let p99 = lat[lat.len() * 99 / 100];
    // Отладочная сборка str0m в разы медленнее; настоящие цифры — пример `talkers` (release).
    let limit = if cfg!(debug_assertions) {
        300_000
    } else {
        50_000
    };
    assert!(p99 < limit, "p99 {p99} мкс");
    let back: u64 = clients
        .iter()
        .map(|c| c.received.lock().unwrap().seq_backwards)
        .sum();
    assert_eq!(back, 0, "номера пакетов пошли назад");
    sfu.stop();
    thread.join().unwrap();
}
