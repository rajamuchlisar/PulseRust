//! Monotonic suspend-inclusive clock and wall-clock jump detector.
//! On Windows, `GetTickCount64` advances monotonically AND includes time spent in
//! system sleep/hibernation, satisfying SES-002, SES-009, and LIF-011 without ever
//! depending on mutable wall-clock time for deadlines.

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub trait Clock: Send + Sync + std::fmt::Debug {
    /// Monotonic milliseconds including system suspend/sleep duration.
    fn now_monotonic_ms(&self) -> u64;
    /// Current UTC epoch milliseconds (for reporting/display only; NEVER for deadlines).
    fn now_utc_ms(&self) -> i64;
    /// Local timezone offset in minutes if known (`-840..=840`).
    fn local_offset_min(&self) -> Option<i32> {
        let off = chrono::Local::now().offset().local_minus_utc() / 60;
        if (-840..=840).contains(&off) {
            Some(off)
        } else {
            None
        }
    }
}

/// Production Windows clock using `GetTickCount64` (monotonic + suspend-inclusive).
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_monotonic_ms(&self) -> u64 {
        #[cfg(windows)]
        {
            // SAFETY: Win32 `GetTickCount64` takes no arguments, has no preconditions,
            // and returns elapsed milliseconds since system boot including suspend time.
            unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() }
        }
        #[cfg(not(windows))]
        {
            use std::sync::OnceLock;
            use std::time::Instant;
            static EPOCH: OnceLock<Instant> = OnceLock::new();
            EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
        }
    }

    fn now_utc_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}

/// Deterministic fake clock for unit and fault tests (F-02, F-03, TEST-002, BBX-024).
#[derive(Debug)]
pub struct FakeClock {
    mono_ms: AtomicU64,
    utc_ms: AtomicI64,
}

impl FakeClock {
    pub fn new(start_mono_ms: u64, start_utc_ms: i64) -> Arc<Self> {
        Arc::new(Self {
            mono_ms: AtomicU64::new(start_mono_ms),
            utc_ms: AtomicI64::new(start_utc_ms),
        })
    }

    /// Advances both monotonic and UTC clocks by `delta_ms`.
    pub fn advance_ms(&self, delta_ms: u64) {
        self.mono_ms.fetch_add(delta_ms, Ordering::SeqCst);
        self.utc_ms.fetch_add(delta_ms as i64, Ordering::SeqCst);
    }

    /// Simulates system suspend/sleep of `sleep_ms` (suspend-inclusive monotonic clock advances).
    pub fn simulate_suspend_ms(&self, sleep_ms: u64) {
        self.advance_ms(sleep_ms);
    }

    /// Simulates a wall-clock jump (forward or backward) without changing monotonic elapsed time.
    pub fn jump_wall_clock_ms(&self, delta_utc_ms: i64) {
        self.utc_ms.fetch_add(delta_utc_ms, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now_monotonic_ms(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst)
    }

    fn now_utc_ms(&self) -> i64 {
        self.utc_ms.load(Ordering::SeqCst)
    }

    fn local_offset_min(&self) -> Option<i32> {
        Some(0)
    }
}

/// Detects wall-clock jumps and suspend gaps between consecutive ticks (BBX-024, SES-009).
#[derive(Debug, Clone)]
pub struct ClockAnomaly {
    pub kind: ClockAnomalyKind,
    pub from_utc_ms: i64,
    pub to_utc_ms: i64,
    pub mono_delta_ms: u64,
    pub utc_delta_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockAnomalyKind {
    WallClockJumpBackward,
    WallClockJumpForward,
    SuspendGap,
}

#[derive(Debug)]
pub struct ClockDriftTracker {
    last_mono_ms: u64,
    last_utc_ms: i64,
    expected_interval_ms: u64,
}

impl ClockDriftTracker {
    pub fn new(mono_ms: u64, utc_ms: i64, expected_interval_ms: u64) -> Self {
        Self {
            last_mono_ms: mono_ms,
            last_utc_ms: utc_ms,
            expected_interval_ms: expected_interval_ms.max(1000),
        }
    }

    pub fn observe(&mut self, mono_ms: u64, utc_ms: i64) -> Vec<ClockAnomaly> {
        let mut anomalies = Vec::new();
        let mono_delta = mono_ms.saturating_sub(self.last_mono_ms);
        let utc_delta = utc_ms - self.last_utc_ms;

        // Detect suspend/stall gap if monotonic jump is significantly larger than cadence (>= max(5s, 3x interval))
        let suspend_threshold = (self.expected_interval_ms * 3).max(5_000);
        if mono_delta >= suspend_threshold {
            anomalies.push(ClockAnomaly {
                kind: ClockAnomalyKind::SuspendGap,
                from_utc_ms: self.last_utc_ms,
                to_utc_ms: utc_ms,
                mono_delta_ms: mono_delta,
                utc_delta_ms: utc_delta,
            });
        }

        // Detect wall clock jump relative to monotonic delta (> 2000ms divergence)
        let drift = utc_delta - (mono_delta as i64);
        if drift < -2_000 {
            anomalies.push(ClockAnomaly {
                kind: ClockAnomalyKind::WallClockJumpBackward,
                from_utc_ms: self.last_utc_ms,
                to_utc_ms: utc_ms,
                mono_delta_ms: mono_delta,
                utc_delta_ms: utc_delta,
            });
        } else if drift > 2_000 {
            anomalies.push(ClockAnomaly {
                kind: ClockAnomalyKind::WallClockJumpForward,
                from_utc_ms: self.last_utc_ms,
                to_utc_ms: utc_ms,
                mono_delta_ms: mono_delta,
                utc_delta_ms: utc_delta,
            });
        }

        self.last_mono_ms = mono_ms;
        self.last_utc_ms = utc_ms;
        anomalies
    }
}
