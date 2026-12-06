//! systemd: готовность, статус, сторожевой таймер (Type=notify). На других ОС — без действий.

use std::time::Duration;

#[cfg(unix)]
fn send(state: &[sd_notify::NotifyState]) {
    let _ = sd_notify::notify(state);
}

pub fn ready() {
    #[cfg(unix)]
    send(&[sd_notify::NotifyState::Ready]);
}

pub fn stopping() {
    #[cfg(unix)]
    send(&[sd_notify::NotifyState::Stopping]);
}

pub fn status(_text: &str) {
    #[cfg(unix)]
    send(&[sd_notify::NotifyState::Status(_text)]);
}

pub fn watchdog_ping() {
    #[cfg(unix)]
    send(&[sd_notify::NotifyState::Watchdog]);
}

/// Период сторожевого таймера, если systemd его включил (`WatchdogSec`).
pub fn watchdog_period() -> Option<Duration> {
    #[cfg(unix)]
    {
        sd_notify::watchdog_enabled()
    }
    #[cfg(not(unix))]
    {
        None
    }
}
