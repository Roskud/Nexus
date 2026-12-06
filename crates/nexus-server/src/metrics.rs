//! Метрики процесса и VPS (Linux /proc, statvfs) и пороговые предупреждения.
//! Снимок раз в минуту; доступен через `nexus-admin status` и STATUS systemd.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use serde::Serialize;

use crate::config::Admin;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Snapshot {
    pub uptime_s: u64,
    pub rss_mb: f64,
    pub cpu_pct: f64,
    pub threads: u64,
    pub mem_total_mb: u64,
    pub mem_available_mb: u64,
    pub load1: f64,
    pub disk_total_gb: f64,
    pub disk_used_pct: f64,
    pub connections: u32,
    pub warnings: Vec<String>,
}

pub struct Metrics {
    started: Instant,
    data_dir: PathBuf,
    thresholds: Admin,
    last_cpu: Mutex<Option<(Instant, u64)>>,
    last: Mutex<Snapshot>,
}

fn read(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn kb_field(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find(|l| l.starts_with(key))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// CPU-время процесса в тиках (utime + stime).
fn cpu_ticks() -> Option<u64> {
    let s = read("/proc/self/stat");
    let rest = &s[s.rfind(')')? + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    Some(f.get(11)?.parse::<u64>().ok()? + f.get(12)?.parse::<u64>().ok()?)
}

#[cfg(unix)]
fn disk(path: &Path) -> Option<(f64, f64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: корректный C-путь и указатель на инициализированную структуру.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    let total = st.f_blocks as f64 * st.f_frsize as f64;
    let avail = st.f_bavail as f64 * st.f_frsize as f64;
    if total <= 0.0 {
        return None;
    }
    Some((total / 1e9, (1.0 - avail / total) * 100.0))
}

#[cfg(not(unix))]
fn disk(_: &Path) -> Option<(f64, f64)> {
    None
}

impl Metrics {
    pub fn new(data_dir: &Path, thresholds: Admin) -> Self {
        Self {
            started: Instant::now(),
            data_dir: data_dir.into(),
            thresholds,
            last_cpu: Mutex::new(None),
            last: Mutex::new(Snapshot::default()),
        }
    }

    pub fn sample(&self, connections: u32) -> Snapshot {
        let status = read("/proc/self/status");
        let meminfo = read("/proc/meminfo");
        let now = Instant::now();
        let ticks = cpu_ticks().unwrap_or(0);
        let cpu_pct = {
            let mut last = self.last_cpu.lock().unwrap();
            let pct = match *last {
                Some((t, prev)) => {
                    let dt = now.duration_since(t).as_secs_f64();
                    if dt > 0.0 {
                        (ticks.saturating_sub(prev)) as f64 / 100.0 / dt * 100.0
                    } else {
                        0.0
                    }
                }
                None => 0.0,
            };
            *last = Some((now, ticks));
            pct
        };
        let (disk_total_gb, disk_used_pct) = disk(&self.data_dir).unwrap_or((0.0, 0.0));
        let mut s = Snapshot {
            uptime_s: self.started.elapsed().as_secs(),
            rss_mb: kb_field(&status, "VmRSS:").unwrap_or(0) as f64 / 1024.0,
            cpu_pct,
            threads: kb_field(&status, "Threads:").unwrap_or(0),
            mem_total_mb: kb_field(&meminfo, "MemTotal:").unwrap_or(0) / 1024,
            mem_available_mb: kb_field(&meminfo, "MemAvailable:").unwrap_or(0) / 1024,
            load1: read("/proc/loadavg")
                .split_whitespace()
                .next()
                .and_then(|x| x.parse().ok())
                .unwrap_or(0.0),
            disk_total_gb,
            disk_used_pct,
            connections,
            warnings: Vec::new(),
        };
        let t = &self.thresholds;
        if s.rss_mb > t.warn_rss_mb as f64 {
            s.warnings.push(format!(
                "nexus-server использует {:.0} МБ RAM (порог {} МБ)",
                s.rss_mb, t.warn_rss_mb
            ));
        }
        if s.mem_total_mb > 0
            && s.mem_available_mb * 100 / s.mem_total_mb < t.warn_mem_available_pct
        {
            s.warnings.push(format!(
                "на сервере мало свободной RAM: {} из {} МБ",
                s.mem_available_mb, s.mem_total_mb
            ));
        }
        if s.disk_used_pct > t.warn_disk_used_pct as f64 {
            s.warnings
                .push(format!("диск занят на {:.0} %", s.disk_used_pct));
        }
        if s.load1 > 1.5 {
            s.warnings.push(format!(
                "высокая нагрузка CPU: load average {:.2} на 1 vCPU",
                s.load1
            ));
        }
        *self.last.lock().unwrap() = s.clone();
        s
    }

    pub fn last(&self) -> Snapshot {
        self.last.lock().unwrap().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_reads_proc() {
        let m = Metrics::new(Path::new("."), Admin::default());
        let s = m.sample(3);
        if cfg!(target_os = "linux") {
            assert!(
                s.rss_mb > 0.0 && s.mem_total_mb > 0 && s.threads >= 1,
                "{s:?}"
            );
            assert!(s.disk_total_gb > 0.0);
        }
        assert_eq!(s.connections, 3);
        // Пороги срабатывают.
        let m = Metrics::new(
            Path::new("."),
            Admin {
                warn_rss_mb: 0,
                ..Admin::default()
            },
        );
        if cfg!(target_os = "linux") {
            assert!(!m.sample(0).warnings.is_empty());
        }
    }
}
