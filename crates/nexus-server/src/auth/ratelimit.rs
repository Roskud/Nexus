//! Лимиты частоты: скользящее окно на ключ (IP, подсеть /24, аккаунт, весь сервер).
//! В памяти: после перезапуска счётчики обнуляются — это допустимо для 1 сервера.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;

pub struct RateLimiter {
    inner: Mutex<HashMap<String, VecDeque<i64>>>,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Разрешить событие `key`, если за последние `window_s` секунд их было меньше `limit`.
    /// При разрешении событие засчитывается.
    pub fn allow(&self, key: &str, limit: u32, window_s: i64, now: i64) -> bool {
        let mut m = self.inner.lock().unwrap();
        let q = m.entry(key.to_string()).or_default();
        while q.front().is_some_and(|&t| t <= now - window_s) {
            q.pop_front();
        }
        if q.len() as u32 >= limit {
            return false;
        }
        q.push_back(now);
        true
    }

    /// Сколько событий `key` за окно (без засчитывания).
    pub fn count(&self, key: &str, window_s: i64, now: i64) -> u32 {
        let m = self.inner.lock().unwrap();
        m.get(key).map_or(0, |q| {
            q.iter().filter(|&&t| t > now - window_s).count() as u32
        })
    }

    pub fn record(&self, key: &str, now: i64) {
        self.inner
            .lock()
            .unwrap()
            .entry(key.to_string())
            .or_default()
            .push_back(now);
    }

    pub fn clear(&self, key: &str) {
        self.inner.lock().unwrap().remove(key);
    }

    /// Периодическая очистка старых ключей (из jobs).
    pub fn gc(&self, max_window_s: i64, now: i64) {
        self.inner
            .lock()
            .unwrap()
            .retain(|_, q| q.back().is_some_and(|&t| t > now - max_window_s));
    }
}

/// Подсеть: /24 для IPv4, /48 для IPv6.
pub fn subnet(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliding_window() {
        let r = RateLimiter::new();
        for i in 0..3 {
            assert!(r.allow("k", 3, 60, i));
        }
        assert!(!r.allow("k", 3, 60, 10));
        assert!(r.allow("k", 3, 60, 61));
    }

    #[test]
    fn subnets() {
        assert_eq!(subnet("203.0.113.77".parse().unwrap()), "203.0.113.0/24");
        assert_eq!(
            subnet("2001:db8:1:2::5".parse().unwrap()),
            "2001:db8:1::/48"
        );
    }
}
