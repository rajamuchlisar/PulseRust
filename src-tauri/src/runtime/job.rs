//! Normative job state machine, atomic single-acquisition lease, deadline-gated
//! AcquisitionPermit, live RAM ring buffer, and active-only alert evaluator.
//! Requirements: STATE-001, SES-001..011, BBX-001, BBX-006, ALT-001..003, F-01..F-08, F-16, F-26.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;

use crate::contracts::{
    CommandError, JobKind, JobState, JobStatusResult, LIVE_MAX_EVENTS, LIVE_MAX_SAMPLES_PER_METRIC,
};
use crate::runtime::clock::Clock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermitError {
    DeadlineReached,
    Cancelled,
    Revoked,
}

/// Gated permit required for EVERY source read (hardware, Event Log, dump, ETW).
/// Guarantees zero source reads at/after deadline, after cancel, or when idle (SES-002, F-02, F-07).
#[derive(Debug, Clone)]
pub struct AcquisitionPermit {
    job_id: String,
    generation: u64,
    start_mono_ms: u64,
    duration_ms: u64,
    cancelled: Arc<AtomicBool>,
    revoked: Arc<AtomicBool>,
    source_calls: Arc<AtomicU32>,
    clock: Arc<dyn Clock>,
}

impl AcquisitionPermit {
    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn start_mono_ms(&self) -> u64 {
        self.start_mono_ms
    }

    pub fn duration_ms(&self) -> u64 {
        self.duration_ms
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.clock
            .now_monotonic_ms()
            .saturating_sub(self.start_mono_ms)
    }

    pub fn remaining_ms(&self) -> u64 {
        self.duration_ms.saturating_sub(self.elapsed_ms())
    }

    pub fn is_expired(&self) -> bool {
        self.elapsed_ms() >= self.duration_ms
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::SeqCst)
    }

    /// Gate checked immediately before every native/provider API read.
    /// Increments `source_calls` ONLY if the permit is active, uncancelled, unrevoked,
    /// and strictly before deadline (`elapsed_ms < duration_ms`).
    pub fn acquire_read(&self) -> Result<u64, PermitError> {
        if self.revoked.load(Ordering::SeqCst) {
            return Err(PermitError::Revoked);
        }
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(PermitError::Cancelled);
        }
        let elapsed = self.elapsed_ms();
        if elapsed >= self.duration_ms {
            self.revoked.store(true, Ordering::SeqCst);
            return Err(PermitError::DeadlineReached);
        }
        self.source_calls.fetch_add(1, Ordering::SeqCst);
        Ok(elapsed)
    }

    /// Validates whether a late/asynchronous callback reading acquired at `sample_elapsed_ms`
    /// is admissible (must have occurred strictly before deadline).
    pub fn accept_predeadline_sample(&self, sample_elapsed_ms: u64) -> bool {
        sample_elapsed_ms < self.duration_ms
    }

    pub fn source_calls(&self) -> u32 {
        self.source_calls.load(Ordering::SeqCst)
    }

    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }
}

/// Bounded in-memory sample for Live mode (RAM only, zero durable persistence — SES-005, F-16).
#[derive(Debug, Clone, Serialize)]
pub struct LiveMetricPoint {
    pub sensor_id: String,
    pub metric: String,
    pub unit: String,
    pub quality: String,
    pub value: Option<f64>,
    pub utc_ms: i64,
    pub elapsed_ms: u64,
    pub provider: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveEventSummary {
    pub id: String,
    pub channel: String,
    pub provider: String,
    pub event_id: u32,
    pub severity: String,
    pub utc_ms: i64,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveAlert {
    pub id: String,
    pub rule: String,
    pub severity: String,
    pub utc_ms: i64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveSnapshot {
    pub job_id: Option<String>,
    pub state: JobState,
    pub metrics: HashMap<String, Vec<LiveMetricPoint>>,
    pub events: Vec<LiveEventSummary>,
    pub alerts: Vec<LiveAlert>,
    pub evicted_samples: u64,
    pub evicted_events: u64,
}

/// Bounded RAM ring for Live mode (120 samples/metric, 2048 events, <= 32 MiB — BLACK_BOX_ENGINE.md).
#[derive(Debug, Default)]
pub struct LiveMemoryRing {
    metrics: HashMap<String, VecDeque<LiveMetricPoint>>,
    events: VecDeque<LiveEventSummary>,
    alerts: VecDeque<LiveAlert>,
    evicted_samples: u64,
    evicted_events: u64,
    approx_bytes: usize,
}

impl LiveMemoryRing {
    pub fn clear(&mut self) {
        self.metrics.clear();
        self.events.clear();
        self.alerts.clear();
        self.evicted_samples = 0;
        self.evicted_events = 0;
        self.approx_bytes = 0;
    }

    pub fn push_sample(&mut self, point: LiveMetricPoint) {
        let entry = self.metrics.entry(point.sensor_id.clone()).or_default();
        if entry.len() >= LIVE_MAX_SAMPLES_PER_METRIC {
            entry.pop_front();
            self.evicted_samples += 1;
        }
        entry.push_back(point);
        self.recompute_approx_bytes();
    }

    pub fn push_event(&mut self, ev: LiveEventSummary) {
        if self.events.len() >= LIVE_MAX_EVENTS {
            self.events.pop_front();
            self.evicted_events += 1;
        }
        self.events.push_back(ev);
        self.recompute_approx_bytes();
    }

    pub fn push_alert(&mut self, alert: LiveAlert) {
        if self.alerts.len() >= 256 {
            self.alerts.pop_front();
        }
        self.alerts.push_back(alert);
    }

    pub fn approx_bytes(&self) -> usize {
        self.approx_bytes
    }

    pub fn snapshot(&self, job_id: Option<String>, state: JobState) -> LiveSnapshot {
        let metrics = self
            .metrics
            .iter()
            .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
            .collect();
        LiveSnapshot {
            job_id,
            state,
            metrics,
            events: self.events.iter().cloned().collect(),
            alerts: self.alerts.iter().cloned().collect(),
            evicted_samples: self.evicted_samples,
            evicted_events: self.evicted_events,
        }
    }

    fn recompute_approx_bytes(&mut self) {
        let sample_count: usize = self.metrics.values().map(|v| v.len()).sum();
        self.approx_bytes = sample_count * 192 + self.events.len() * 256 + self.alerts.len() * 192;
    }
}

/// Active-only alert evaluator with cooldown and deduplication (ALT-001, ALT-002, ALT-003).
#[derive(Debug, Default)]
pub struct AlertEvaluator {
    last_fired_mono_ms: HashMap<String, u64>,
    cooldown_ms: u64,
}

impl AlertEvaluator {
    pub fn new(cooldown_ms: u64) -> Self {
        Self {
            last_fired_mono_ms: HashMap::new(),
            cooldown_ms,
        }
    }

    pub fn reset(&mut self) {
        self.last_fired_mono_ms.clear();
    }

    pub fn maybe_fire(
        &mut self,
        permit: &AcquisitionPermit,
        dedup_key: &str,
        rule: &str,
        severity: &str,
        message: String,
    ) -> Option<LiveAlert> {
        // Never emit alerts after stop/expiry (ALT-001, ALT-003)
        if permit.is_revoked() || permit.is_cancelled() || permit.is_expired() {
            return None;
        }
        let now_mono = permit.clock().now_monotonic_ms();
        if let Some(&prev) = self.last_fired_mono_ms.get(dedup_key) {
            if now_mono.saturating_sub(prev) < self.cooldown_ms {
                return None;
            }
        }
        self.last_fired_mono_ms
            .insert(dedup_key.to_string(), now_mono);
        Some(LiveAlert {
            id: format!("alt_{}", uuid::Uuid::new_v4().simple()),
            rule: rule.to_string(),
            severity: severity.to_string(),
            utc_ms: permit.clock().now_utc_ms(),
            message,
        })
    }
}

#[derive(Debug, Clone)]
struct ActiveLease {
    job_id: String,
    kind: JobKind,
    generation: u64,
    state: JobState,
    start_mono_ms: u64,
    duration_ms: u64,
    cancelled: Arc<AtomicBool>,
    revoked: Arc<AtomicBool>,
    source_calls: Arc<AtomicU32>,
    bytes: Arc<AtomicU32>,
    gaps: Arc<AtomicU32>,
    last_commit_ms: Arc<Mutex<Option<i64>>>,
    stop_reason: Option<String>,
    auto_close: bool,
}

#[derive(Debug, Clone)]
pub struct JobSummary {
    pub id: String,
    pub kind: JobKind,
    pub state: JobState,
    pub stop_reason: Option<String>,
    pub source_calls: u32,
    pub bytes: u32,
    pub last_commit_ms: Option<i64>,
    pub gaps: u32,
}

/// Authoritative Rust Job Controller owning the single acquisition lease and state machine.
pub struct JobController {
    clock: Arc<dyn Clock>,
    generation_seq: AtomicU64,
    /// Atomic single-acquisition lock flag (`false` = idle/no acquisition job, `true` = claimed).
    acquisition_claimed: AtomicBool,
    /// Atomic local maintenance/export/import lock flag.
    local_job_claimed: AtomicBool,
    inner: Mutex<JobControllerState>,
    pub live_ring: Mutex<LiveMemoryRing>,
}

struct JobControllerState {
    active: Option<ActiveLease>,
    last_terminal: Option<JobSummary>,
    history: HashMap<String, JobSummary>,
}

impl JobController {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            generation_seq: AtomicU64::new(1),
            acquisition_claimed: AtomicBool::new(false),
            local_job_claimed: AtomicBool::new(false),
            inner: Mutex::new(JobControllerState {
                active: None,
                last_terminal: None,
                history: HashMap::new(),
            }),
            live_ring: Mutex::new(LiveMemoryRing::default()),
        }
    }

    pub fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    /// Returns true if any acquisition job is currently holding the lease.
    pub fn has_active_acquisition(&self) -> bool {
        self.acquisition_claimed.load(Ordering::SeqCst)
    }

    /// Returns true if any job (acquisition or local) is currently active.
    pub fn has_any_active_job(&self) -> bool {
        self.acquisition_claimed.load(Ordering::SeqCst)
            || self.local_job_claimed.load(Ordering::SeqCst)
    }

    /// Atomically claims the single acquisition lease (IDLE -> STARTING) via CAS.
    /// Duplicate concurrent calls fail immediately with `BUSY` without spawning workers (SES-003, F-04).
    pub fn start_acquisition(
        &self,
        kind: JobKind,
        duration_ms: u64,
        auto_close: bool,
    ) -> Result<AcquisitionPermit, CommandError> {
        if matches!(kind, JobKind::Local) {
            return Err(CommandError::invalid("local jobs must use start_local_job"));
        }
        if duration_ms == 0 || duration_ms > 86_400_000 {
            return Err(CommandError::invalid("duration_ms out of allowed bounds"));
        }
        // Atomic CAS claim BEFORE creating any worker or accessing any source
        if self
            .acquisition_claimed
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(CommandError::busy(
                "an acquisition job is already active; only one acquisition job is allowed",
            ));
        }

        let job_id = format!("job_{}", uuid::Uuid::new_v4().simple());
        let generation = self.generation_seq.fetch_add(1, Ordering::SeqCst);
        let start_mono_ms = self.clock.now_monotonic_ms();
        let cancelled = Arc::new(AtomicBool::new(false));
        let revoked = Arc::new(AtomicBool::new(false));
        let source_calls = Arc::new(AtomicU32::new(0));

        let lease = ActiveLease {
            job_id: job_id.clone(),
            kind,
            generation,
            state: JobState::Starting,
            start_mono_ms,
            duration_ms,
            cancelled: Arc::clone(&cancelled),
            revoked: Arc::clone(&revoked),
            source_calls: Arc::clone(&source_calls),
            bytes: Arc::new(AtomicU32::new(0)),
            gaps: Arc::new(AtomicU32::new(0)),
            last_commit_ms: Arc::new(Mutex::new(None)),
            stop_reason: None,
            auto_close,
        };

        let mut guard = self
            .inner
            .lock()
            .map_err(|_| CommandError::internal("job controller lock poisoned"))?;
        guard.active = Some(lease);
        if matches!(kind, JobKind::Live) {
            if let Ok(mut ring) = self.live_ring.lock() {
                ring.clear();
            }
        }

        Ok(AcquisitionPermit {
            job_id,
            generation,
            start_mono_ms,
            duration_ms,
            cancelled,
            revoked,
            source_calls,
            clock: Arc::clone(&self.clock),
        })
    }

    /// Transitions STARTING -> ACTIVE for matching job generation.
    pub fn mark_active(&self, job_id: &str, generation: u64) -> Result<(), CommandError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| CommandError::internal("job controller lock poisoned"))?;
        let active = guard
            .active
            .as_mut()
            .ok_or_else(|| CommandError::conflict("no active job"))?;
        if active.job_id != job_id || active.generation != generation {
            return Err(CommandError::conflict("stale job generation"));
        }
        if active.state == JobState::Starting {
            active.state = JobState::Active;
        }
        Ok(())
    }

    /// Records bytes written and last durable commit timestamp for the active job.
    pub fn record_progress(
        &self,
        job_id: &str,
        generation: u64,
        bytes_total: u32,
        last_commit_ms: Option<i64>,
        gaps_delta: u32,
    ) {
        if let Ok(guard) = self.inner.lock() {
            if let Some(active) = &guard.active {
                if active.job_id == job_id && active.generation == generation {
                    active.bytes.store(bytes_total, Ordering::SeqCst);
                    if gaps_delta > 0 {
                        active.gaps.fetch_add(gaps_delta, Ordering::SeqCst);
                    }
                    if let Some(ts) = last_commit_ms {
                        if let Ok(mut lc) = active.last_commit_ms.lock() {
                            *lc = Some(ts);
                        }
                    }
                }
            }
        }
    }

    /// Requests stop on the active job (ACTIVE -> STOPPING). Idempotent for same job_id (F-04).
    /// Atomically revokes permits and sets cancellation token immediately.
    pub fn request_stop(&self, job_id: &str, reason: &str) -> Result<bool, CommandError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| CommandError::internal("job controller lock poisoned"))?;
        if let Some(active) = guard.active.as_mut() {
            if active.job_id != job_id {
                return Err(CommandError::conflict(
                    "job_id does not match current active job",
                ));
            }
            active.cancelled.store(true, Ordering::SeqCst);
            active.revoked.store(true, Ordering::SeqCst);
            if active.stop_reason.is_none() {
                active.stop_reason = Some(reason.to_string());
            }
            if matches!(active.state, JobState::Starting | JobState::Active) {
                active.state = JobState::Stopping;
            }
            return Ok(true);
        }
        // Idempotent: if the job already finished and is in history, accept without error
        if guard.history.contains_key(job_id) {
            return Ok(true);
        }
        Err(CommandError::not_found("unknown job_id"))
    }

    /// Stops whatever job is currently active (used on confirmed window close / end-session).
    pub fn stop_any_active(&self, reason: &str) -> Option<String> {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(active) = guard.active.as_mut() {
                active.cancelled.store(true, Ordering::SeqCst);
                active.revoked.store(true, Ordering::SeqCst);
                if active.stop_reason.is_none() {
                    active.stop_reason = Some(reason.to_string());
                }
                if matches!(active.state, JobState::Starting | JobState::Active) {
                    active.state = JobState::Stopping;
                }
                return Some(active.job_id.clone());
            }
        }
        None
    }

    /// Transitions STOPPING -> FINALIZING (no new source reads permitted; bounded <= 5s drain).
    pub fn enter_finalizing(&self, job_id: &str, generation: u64, reason: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            if let Some(active) = guard.active.as_mut() {
                if active.job_id == job_id && active.generation == generation {
                    active.revoked.store(true, Ordering::SeqCst);
                    if active.stop_reason.is_none() {
                        active.stop_reason = Some(reason.to_string());
                    }
                    active.state = JobState::Finalizing;
                }
            }
        }
    }

    /// Completes finalization, stores immutable terminal summary, and releases the lease
    /// ONLY once workers have stopped (STATE_MACHINES.md).
    /// Returns `(summary, should_auto_close)`.
    pub fn finish_job(
        &self,
        job_id: &str,
        generation: u64,
        terminal_state: JobState,
        final_reason: &str,
    ) -> Result<(JobSummary, bool), CommandError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| CommandError::internal("job controller lock poisoned"))?;
        let active = guard
            .active
            .as_ref()
            .ok_or_else(|| CommandError::conflict("no active job to finish"))?;
        if active.job_id != job_id || active.generation != generation {
            return Err(CommandError::conflict("stale job generation on finish"));
        }

        let active = guard.active.take().unwrap();
        active.revoked.store(true, Ordering::SeqCst);
        active.cancelled.store(true, Ordering::SeqCst);

        let normalized_terminal = match terminal_state {
            JobState::Complete | JobState::Partial | JobState::Failed => terminal_state,
            _ => JobState::Partial,
        };

        let last_commit_ms = active.last_commit_ms.lock().ok().and_then(|v| *v);

        let summary = JobSummary {
            id: active.job_id.clone(),
            kind: active.kind,
            state: normalized_terminal,
            stop_reason: Some(
                active
                    .stop_reason
                    .unwrap_or_else(|| final_reason.to_string()),
            ),
            source_calls: active.source_calls.load(Ordering::SeqCst),
            bytes: active.bytes.load(Ordering::SeqCst),
            last_commit_ms,
            gaps: active.gaps.load(Ordering::SeqCst),
        };

        let auto_close = active.auto_close
            && matches!(normalized_terminal, JobState::Complete | JobState::Partial)
            && final_reason == "deadline";

        // Live-only auto-close discards in-memory ring (STATE_MACHINES.md / SES-011)
        if auto_close && active.kind == JobKind::Live {
            if let Ok(mut ring) = self.live_ring.lock() {
                ring.clear();
            }
        }

        guard.history.insert(summary.id.clone(), summary.clone());
        guard.last_terminal = Some(summary.clone());

        // Release acquisition lease ONLY now that the worker has exited & drained
        self.acquisition_claimed.store(false, Ordering::SeqCst);
        Ok((summary, auto_close))
    }

    /// Acquires a bounded local job lock (maintenance, export, import, offload, backup, restore, analysis).
    /// Returns a RAII guard that releases the lock on drop.
    pub fn try_claim_local_job(&self) -> Result<LocalJobGuard<'_>, CommandError> {
        if self
            .local_job_claimed
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(CommandError::busy(
                "a local maintenance/export job is already running",
            ));
        }
        Ok(LocalJobGuard { controller: self })
    }

    pub fn record_local_job_summary(&self, summary: JobSummary) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.history.insert(summary.id.clone(), summary);
        }
    }

    /// Returns authoritative current status snapshot (reads local state only; NEVER accesses OS sources).
    pub fn status_snapshot(&self) -> JobStatusResult {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return JobStatusResult::idle(),
        };
        if let Some(active) = &guard.active {
            let elapsed = self
                .clock
                .now_monotonic_ms()
                .saturating_sub(active.start_mono_ms);
            let remaining_ms = active.duration_ms.saturating_sub(elapsed);
            let last_commit_ms = active.last_commit_ms.lock().ok().and_then(|v| *v);
            return JobStatusResult {
                id: Some(active.job_id.clone()),
                kind: Some(active.kind),
                state: active.state,
                remaining_ms,
                stop_reason: active.stop_reason.clone(),
                source_calls: active.source_calls.load(Ordering::SeqCst),
                bytes: active.bytes.load(Ordering::SeqCst),
                last_commit_ms,
                gaps: active.gaps.load(Ordering::SeqCst),
            };
        }
        if let Some(last) = &guard.last_terminal {
            return JobStatusResult {
                id: Some(last.id.clone()),
                kind: Some(last.kind),
                state: JobState::Idle,
                remaining_ms: 0,
                stop_reason: last.stop_reason.clone(),
                source_calls: last.source_calls,
                bytes: last.bytes,
                last_commit_ms: last.last_commit_ms,
                gaps: last.gaps,
            };
        }
        JobStatusResult::idle()
    }

    pub fn job_get(&self, job_id: &str) -> Result<JobStatusResult, CommandError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| CommandError::internal("job controller lock poisoned"))?;
        if let Some(active) = &guard.active {
            if active.job_id == job_id {
                let elapsed = self
                    .clock
                    .now_monotonic_ms()
                    .saturating_sub(active.start_mono_ms);
                let remaining_ms = active.duration_ms.saturating_sub(elapsed);
                let last_commit_ms = active.last_commit_ms.lock().ok().and_then(|v| *v);
                return Ok(JobStatusResult {
                    id: Some(active.job_id.clone()),
                    kind: Some(active.kind),
                    state: active.state,
                    remaining_ms,
                    stop_reason: active.stop_reason.clone(),
                    source_calls: active.source_calls.load(Ordering::SeqCst),
                    bytes: active.bytes.load(Ordering::SeqCst),
                    last_commit_ms,
                    gaps: active.gaps.load(Ordering::SeqCst),
                });
            }
        }
        if let Some(hist) = guard.history.get(job_id) {
            return Ok(JobStatusResult {
                id: Some(hist.id.clone()),
                kind: Some(hist.kind),
                state: hist.state,
                remaining_ms: 0,
                stop_reason: hist.stop_reason.clone(),
                source_calls: hist.source_calls,
                bytes: hist.bytes,
                last_commit_ms: hist.last_commit_ms,
                gaps: hist.gaps,
            });
        }
        Err(CommandError::not_found(format!("job not found: {job_id}")))
    }

    pub fn live_snapshot(&self) -> LiveSnapshot {
        let status = self.status_snapshot();
        match self.live_ring.lock() {
            Ok(ring) => ring.snapshot(status.id, status.state),
            Err(_) => LiveSnapshot {
                job_id: status.id,
                state: status.state,
                metrics: HashMap::new(),
                events: Vec::new(),
                alerts: Vec::new(),
                evicted_samples: 0,
                evicted_events: 0,
            },
        }
    }
}

pub struct LocalJobGuard<'a> {
    controller: &'a JobController,
}

impl Drop for LocalJobGuard<'_> {
    fn drop(&mut self) {
        self.controller
            .local_job_claimed
            .store(false, Ordering::SeqCst);
    }
}
