//! Global transfer limits and a small leaky-bucket pacer.
//!
//! Limits are stored in bytes per second (`0` = unlimited) in atomics so the
//! settings screen can change them live while workers keep running.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::killswitch::Killswitch;

pub struct Limits {
    download_bps: AtomicU64,
    upload_bps: AtomicU64,
}

impl Limits {
    pub fn new(download_bps: u64, upload_bps: u64) -> Self {
        Self {
            download_bps: AtomicU64::new(download_bps),
            upload_bps: AtomicU64::new(upload_bps),
        }
    }

    pub fn download_bps(&self) -> u64 {
        self.download_bps.load(Ordering::Relaxed)
    }

    pub fn upload_bps(&self) -> u64 {
        self.upload_bps.load(Ordering::Relaxed)
    }

    pub fn set(&self, download_bps: u64, upload_bps: u64) {
        self.download_bps.store(download_bps, Ordering::Relaxed);
        self.upload_bps.store(upload_bps, Ordering::Relaxed);
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

/// Reserves transmission slots so that long-run throughput does not exceed
/// `limit_bps`. The first chunk after idle is sent immediately; following
/// chunks are spaced according to their size.
pub struct Pacer {
    next: Mutex<Instant>,
}

impl Pacer {
    pub fn new() -> Self {
        Self {
            next: Mutex::new(Instant::now()),
        }
    }

    pub fn reset(&self) {
        *self.next.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
    }

    /// Blocks until the next chunk of `bytes` may be sent. Returns an error if
    /// the killswitch becomes active or the application stops while waiting.
    pub fn wait(
        &self,
        bytes: u64,
        limit_bps: u64,
        kill: &Arc<Killswitch>,
        stop: &AtomicBool,
    ) -> Result<(), String> {
        if stop.load(Ordering::Relaxed) {
            return Err("остановка приложения".into());
        }
        if kill.is_active() {
            return Err("killswitch активен".into());
        }
        if limit_bps == 0 || bytes == 0 {
            self.reset();
            return Ok(());
        }

        let now = Instant::now();
        let (slot, next_slot) = {
            let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
            if *next < now {
                *next = now;
            }
            let slot = *next;
            let gap = Duration::from_secs_f64(bytes as f64 / limit_bps as f64);
            *next = slot
                .checked_add(gap)
                .unwrap_or_else(|| slot + Duration::from_secs(3600));
            (slot, *next)
        };

        let mut remaining = slot.saturating_duration_since(Instant::now());
        while !remaining.is_zero() {
            if stop.load(Ordering::Relaxed) {
                self.reset();
                return Err("остановка приложения".into());
            }
            if kill.is_active() {
                self.reset();
                return Err("killswitch активен".into());
            }
            thread::sleep(remaining.min(Duration::from_millis(25)));
            remaining = slot.saturating_duration_since(Instant::now());
        }
        // If the caller wakes up very late (e.g. was paused), avoid letting
        // accumulated credit burst past the configured rate later.
        let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        if *next < Instant::now() {
            *next = Instant::now();
        } else if *next > next_slot {
            *next = next_slot;
        }
        Ok(())
    }
}

impl Default for Pacer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_store_bytes_per_second() {
        let limits = Limits::new(1024, 2048);
        assert_eq!(limits.download_bps(), 1024);
        assert_eq!(limits.upload_bps(), 2048);
        limits.set(0, 64);
        assert_eq!(limits.download_bps(), 0);
        assert_eq!(limits.upload_bps(), 64);
    }

    #[test]
    fn pacer_spaces_chunks_and_respects_kill() {
        let kill = Arc::new(Killswitch::new());
        let stop = AtomicBool::new(false);
        let pacer = Pacer::new();
        // 1 KiB at 20 KiB/s = 50 ms per chunk.
        let start = Instant::now();
        for _ in 0..4 {
            pacer.wait(1024, 20 * 1024, &kill, &stop).unwrap();
        }
        // First chunk is immediate; three follow-up slots take ~150 ms.
        assert!(start.elapsed() >= Duration::from_millis(120));
        assert!(start.elapsed() < Duration::from_secs(2));

        // Unlimited never blocks.
        let start = Instant::now();
        for _ in 0..100 {
            pacer.wait(1024 * 1024, 0, &kill, &stop).unwrap();
        }
        assert!(start.elapsed() < Duration::from_millis(500));

        // Active killswitch blocks before reserving a slot.
        kill.activate();
        let err = pacer.wait(1024, 10, &kill, &stop).unwrap_err();
        assert!(err.contains("killswitch"));
        kill.clear();

        // Very low rate and a pending slot must be interruptible.
        let slow = Arc::new(Pacer::new());
        let kill2 = Arc::new(Killswitch::new());
        slow.wait(16 * 1024, 1024, &kill2, &stop).unwrap();
        let killer = {
            let kill2 = Arc::clone(&kill2);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(80));
                kill2.activate();
            })
        };
        let start = Instant::now();
        let err = slow.wait(16 * 1024, 1024, &kill2, &stop).unwrap_err();
        assert!(err.contains("killswitch"));
        assert!(start.elapsed() < Duration::from_secs(3));
        killer.join().unwrap();
    }
}
