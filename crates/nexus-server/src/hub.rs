//! Исходящие события сервера к подключённым устройствам (push по тому же WebSocket).
//! У каждого устройства — ограниченная очередь: медленный клиент не может съесть память сервера,
//! при переполнении событие отбрасывается (клиент переспросит состояние при следующем запросе).

use std::collections::HashMap;
use std::sync::Mutex;

use nexus_proto::ServerMsg;
use tokio::sync::mpsc;

pub const QUEUE: usize = 256;

#[derive(Default)]
pub struct Hub {
    /// устройство → (аккаунт, очередь)
    conns: Mutex<HashMap<i64, (i64, mpsc::Sender<ServerMsg>)>>,
}

impl Hub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Новое подключение устройства (прежнее подключение того же устройства вытесняется).
    pub fn register(
        &self,
        device_id: i64,
        account_id: i64,
    ) -> (mpsc::Sender<ServerMsg>, mpsc::Receiver<ServerMsg>) {
        let (tx, rx) = mpsc::channel(QUEUE);
        self.conns
            .lock()
            .unwrap()
            .insert(device_id, (account_id, tx.clone()));
        (tx, rx)
    }

    /// Снять регистрацию, только если это всё ещё то же подключение.
    pub fn unregister(&self, device_id: i64, mine: &mpsc::Sender<ServerMsg>) {
        let mut m = self.conns.lock().unwrap();
        if m.get(&device_id).is_some_and(|(_, s)| s.same_channel(mine)) {
            m.remove(&device_id);
        }
    }

    pub fn is_online(&self, device_id: i64) -> bool {
        self.conns.lock().unwrap().contains_key(&device_id)
    }

    /// Сколько пользователей в сети (разных аккаунтов), для счётчика «в сети».
    pub fn online_accounts(&self) -> usize {
        let m = self.conns.lock().unwrap();
        let mut v: Vec<i64> = m.values().map(|(a, _)| *a).collect();
        v.sort_unstable();
        v.dedup();
        v.len()
    }

    /// Подключённые устройства аккаунта.
    pub fn devices_of(&self, account_id: i64) -> Vec<i64> {
        let m = self.conns.lock().unwrap();
        let mut v: Vec<i64> = m
            .iter()
            .filter(|(_, (a, _))| *a == account_id)
            .map(|(&d, _)| d)
            .collect();
        v.sort_unstable();
        v
    }

    pub fn send(&self, device_id: i64, msg: ServerMsg) -> bool {
        let s = self
            .conns
            .lock()
            .unwrap()
            .get(&device_id)
            .map(|(_, s)| s.clone());
        match s {
            Some(s) => s.try_send(msg).is_ok(),
            None => false,
        }
    }

    pub fn send_many(&self, devices: impl IntoIterator<Item = i64>, msg: &ServerMsg) {
        for d in devices {
            if !self.send(d, msg.clone()) {
                tracing::debug!("event to device {d} dropped (offline or queue full)");
            }
        }
    }

    pub fn broadcast(&self, msg: &ServerMsg) {
        let all: Vec<mpsc::Sender<ServerMsg>> = self
            .conns
            .lock()
            .unwrap()
            .values()
            .map(|(_, s)| s.clone())
            .collect();
        for s in all {
            let _ = s.try_send(msg.clone());
        }
    }
}
