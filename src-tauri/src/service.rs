//! Central PulseRust v2.0 application service implementing all 29 canonical IPC methods.
//! Strictly enforces main-window authorization, schema validation, single-acquisition lease,
//! bounded execution, quota admission, and zero idle source reads.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;

use crate::collectors::dumps::collect_dump_inventory;
use crate::collectors::windows_events::WindowsEventLogProvider;
use crate::collectors::windows_hardware::WindowsHardwareProvider;
use crate::collectors::{EventProvider, HardwareCapability, HardwareProvider};
use crate::contracts::{
    validate_and_parse_envelope, validate_id_str, AnalysisStartParams, BackupRestoreParams,
    CommandError, CommandResponse, ConfirmAction, ConfirmationIssueParams, ConfirmationIssueResult,
    DatasetMode, DatasetQueryParams, DatasetsListParams, DeleteConfirmedParams, DeleteKind,
    DiagnosticsLogExportParams, DiscoveryStartParams, EmptyParams, EvidenceGetParams,
    ExportStartParams, HistoricalStartParams, ImportStartParams, IncidentNoteParams,
    IncidentStatusParams, JobAcceptedResult, JobIdParams, JobKind, JobState, MethodName,
    OffloadStartParams, PathPurpose, PathSelectParams, PathSelectResult, PromoteStartParams,
    RecoveryStartParams, RevisionResult, SessionMode, SessionStartParams, SettingsResetParams,
    SettingsUpdateParams, StorageResult, APP_VERSION, DISCOVERY_TIMEOUT_S, FINALIZE_TIMEOUT_MS,
    MIB, RULE_VERSION,
};
use crate::diagnostics::rules::analyze_offline_dataset;
use crate::runtime::clock::{Clock, ClockAnomalyKind, ClockDriftTracker, SystemClock};
use crate::runtime::job::{
    AlertEvaluator, JobController, JobSummary, LiveMetricPoint, LiveSnapshot,
};
use crate::security::acl::{reject_reparse_or_symlink, resolve_data_root};
use crate::security::guards::{verify_main_window_label, SecurityTokenStore};
use crate::storage::archive::{
    backup_catalog_validated, create_protected_archive, export_dataset,
    import_evidence_archive_sandboxed, offload_direct_streaming, restore_catalog_validated,
    DiagnosticLogger,
};
use crate::storage::catalog::{CatalogDb, DatasetCatalogRow};
use crate::storage::quota::{
    dir_size_bytes, evaluate_admission, measure_storage, run_bounded_maintenance, PressureLevel,
};
use crate::storage::session_db::{GapRow, SensorReadingRow, SessionDb};

#[derive(Debug, Clone, Serialize)]
pub struct AppInfoSnapshot {
    pub product_name: String,
    pub version: String,
    pub arch: String,
    pub os: String,
    pub license: String,
    pub rule_version: String,
    pub data_root: String,
    pub interrupted_datasets: Vec<String>,
    pub cached_capabilities: Vec<HardwareCapability>,
    pub live: LiveSnapshot,
}

/// Optional callback invoked when `auto_close` is enabled and a session reaches natural deadline completion.
pub type AutoCloseCallback = Arc<dyn Fn() + Send + Sync>;

/// Optional override for native file/directory picker (used only in headless integration tests).
pub type PathPickerFn = Arc<dyn Fn(PathPurpose) -> Result<PathBuf, CommandError> + Send + Sync>;

pub struct AppService {
    pub catalog: Arc<CatalogDb>,
    pub jobs: Arc<JobController>,
    pub tokens: Arc<SecurityTokenStore>,
    pub logger: Arc<DiagnosticLogger>,
    pub hw_provider: Arc<dyn HardwareProvider>,
    pub evt_provider: Arc<dyn EventProvider>,
    pub run_id: String,
    pub device_id: String,
    pub interrupted_on_launch: Mutex<Vec<String>>,
    pub cached_storage: Mutex<StorageResult>,
    pub cached_capabilities: Mutex<Vec<HardwareCapability>>,
    pub require_separate_offload_volume: AtomicBool,
    pub path_picker: PathPickerFn,
    pub auto_close_cb: Mutex<Option<AutoCloseCallback>>,
    worker_handles: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

impl AppService {
    /// Initializes PulseRust in explicit IDLE state reading ONLY local catalog & settings.
    /// ZERO hardware discovery, ZERO Event Log scan, ZERO dump scan, ZERO network traffic (SES-007).
    pub fn initialize_default(
        data_root_override: Option<PathBuf>,
    ) -> Result<Arc<Self>, CommandError> {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let hw: Arc<dyn HardwareProvider> = Arc::new(WindowsHardwareProvider::new());
        let evt: Arc<dyn EventProvider> = Arc::new(WindowsEventLogProvider::new());
        Self::initialize_with_providers(
            data_root_override,
            clock,
            hw,
            evt,
            Arc::new(default_native_path_picker),
        )
    }

    pub fn initialize_with_providers(
        data_root_override: Option<PathBuf>,
        clock: Arc<dyn Clock>,
        hw_provider: Arc<dyn HardwareProvider>,
        evt_provider: Arc<dyn EventProvider>,
        path_picker: PathPickerFn,
    ) -> Result<Arc<Self>, CommandError> {
        let resolved = resolve_data_root(data_root_override)?;
        let now_ms = clock.now_utc_ms();
        let catalog = Arc::new(CatalogDb::open(&resolved.root, now_ms)?);
        let (run_id, interrupted_ids) = catalog.record_app_launch(now_ms)?;

        // Bounded launch local metadata check only (never starts acquisition)
        let _ = run_bounded_maintenance(&catalog, now_ms, false);
        let initial_storage = measure_storage(catalog.root(), now_ms)
            .map(|u| u.to_dto())
            .unwrap_or(StorageResult {
                routine_bytes: 0,
                archive_bytes: 0,
                support_bytes: 0,
                free_bytes: 0,
                measured_ms: None,
            });

        let logger = Arc::new(DiagnosticLogger::new(catalog.root()));
        logger.log_event(
            "INFO",
            "system",
            "app_launch_idle",
            &format!(
                "run_id={run_id} interrupted_count={} mode={:?}",
                interrupted_ids.len(),
                resolved.mode
            ),
        );

        let device_id = format!(
            "local-{}",
            std::env::var("COMPUTERNAME")
                .map(|c| {
                    use sha2::{Digest, Sha256};
                    hex::encode(Sha256::digest(c.as_bytes()))[..12].to_string()
                })
                .unwrap_or_else(|_| "device".to_string())
        );

        Ok(Arc::new(Self {
            catalog,
            jobs: Arc::new(JobController::new(clock)),
            tokens: Arc::new(SecurityTokenStore::new()),
            logger,
            hw_provider,
            evt_provider,
            run_id,
            device_id,
            interrupted_on_launch: Mutex::new(interrupted_ids),
            cached_storage: Mutex::new(initial_storage),
            cached_capabilities: Mutex::new(Vec::new()),
            require_separate_offload_volume: AtomicBool::new(true),
            path_picker,
            auto_close_cb: Mutex::new(None),
            worker_handles: Mutex::new(Vec::new()),
        }))
    }

    pub fn set_auto_close_callback(&self, cb: AutoCloseCallback) {
        if let Ok(mut g) = self.auto_close_cb.lock() {
            *g = Some(cb);
        }
    }

    /// Stops any active job, waits up to FINALIZE_TIMEOUT_MS (5s) for owned worker threads to exit,
    /// and marks the app_run cleanly exited in `catalog.sqlite` (WIN-004, LIF-003, F-05).
    pub fn shutdown_and_drain(&self) {
        let _ = self.jobs.stop_any_active("app_close");
        let deadline = std::time::Instant::now() + Duration::from_millis(FINALIZE_TIMEOUT_MS);

        let handles: Vec<std::thread::JoinHandle<()>> = self
            .worker_handles
            .lock()
            .map(|mut v| std::mem::take(&mut *v))
            .unwrap_or_default();

        for h in handles {
            while !h.is_finished() && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            if h.is_finished() {
                let _ = h.join();
            }
        }

        let now_ms = self.jobs.clock().now_utc_ms();
        let _ = self.catalog.record_app_clean_exit(&self.run_id, now_ms);
        self.logger.log_event(
            "INFO",
            "system",
            "app_clean_exit",
            &format!("run_id={}", self.run_id),
        );
    }

    pub fn app_info_snapshot(&self) -> AppInfoSnapshot {
        let interrupted = self
            .interrupted_on_launch
            .lock()
            .map(|v| v.clone())
            .unwrap_or_default();
        let caps = self
            .cached_capabilities
            .lock()
            .map(|v| v.clone())
            .unwrap_or_default();
        AppInfoSnapshot {
            product_name: "PulseRust".to_string(),
            version: APP_VERSION.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            os: std::env::consts::OS.to_string(),
            license: "MIT".to_string(),
            rule_version: RULE_VERSION.to_string(),
            data_root: crate::security::redaction::redact_text(
                &self.catalog.root().to_string_lossy(),
            ),
            interrupted_datasets: interrupted,
            cached_capabilities: caps,
            live: self.jobs.live_snapshot(),
        }
    }

    /// Strict v2 command entrypoint enforcing window label + envelope validation + method guards.
    pub fn dispatch_raw(self: &Arc<Self>, window_label: &str, raw_json: &str) -> CommandResponse {
        if let Err(e) = verify_main_window_label(window_label) {
            return CommandResponse::failure("unknown".to_string(), e.code, e.message, e.retryable);
        }

        let env = match validate_and_parse_envelope(raw_json) {
            Ok(env) => env,
            Err(e) => {
                return CommandResponse::failure(
                    "invalid".to_string(),
                    e.code,
                    e.message,
                    e.retryable,
                );
            }
        };
        let req_id = env.request_id.clone();

        match self.dispatch_method(env.method, env.params) {
            Ok(val) => CommandResponse {
                request_id: req_id,
                ok: true,
                result: Some(val),
                error: None,
            },
            Err(e) => CommandResponse::failure(req_id, e.code, e.message, e.retryable),
        }
    }

    fn dispatch_method(
        self: &Arc<Self>,
        method: MethodName,
        params_val: serde_json::Value,
    ) -> Result<serde_json::Value, CommandError> {
        fn parse<T: serde::de::DeserializeOwned>(v: serde_json::Value) -> Result<T, CommandError> {
            serde_json::from_value(v)
                .map_err(|e| CommandError::invalid(format!("invalid params: {e}")))
        }
        fn ok_val<T: Serialize>(v: T) -> Result<serde_json::Value, CommandError> {
            serde_json::to_value(v).map_err(|e| CommandError::internal(e.to_string()))
        }

        match method {
            MethodName::StatusGet => {
                let _: EmptyParams = parse(params_val)?;
                ok_val(self.jobs.status_snapshot())
            }
            MethodName::SessionStart => {
                let p: SessionStartParams = parse(params_val)?;
                ok_val(self.handle_session_start(p)?)
            }
            MethodName::HistoricalStart => {
                let p: HistoricalStartParams = parse(params_val)?;
                ok_val(self.handle_historical_start(p)?)
            }
            MethodName::DiscoveryStart => {
                let p: DiscoveryStartParams = parse(params_val)?;
                ok_val(self.handle_discovery_start(p)?)
            }
            MethodName::JobStop => {
                let p: JobIdParams = parse(params_val)?;
                validate_id_str(&p.job_id, "job_id")?;
                let accepted = self.jobs.request_stop(&p.job_id, "manual_stop")?;
                self.logger
                    .log_event("INFO", "owner", "job_stop", &format!("job_id={}", p.job_id));
                ok_val(JobAcceptedResult {
                    accepted,
                    job_id: Some(p.job_id),
                })
            }
            MethodName::DatasetsList => {
                let p: DatasetsListParams = parse(params_val)?;
                if !(1..=1000).contains(&p.limit) {
                    return Err(CommandError::invalid("limit must be 1..=1000"));
                }
                ok_val(self.catalog.list_datasets(p.cursor.as_deref(), p.limit)?)
            }
            MethodName::DatasetQuery => {
                let p: DatasetQueryParams = parse(params_val)?;
                validate_id_str(&p.dataset_id, "dataset_id")?;
                let ds = self
                    .catalog
                    .get_dataset(&p.dataset_id)?
                    .ok_or_else(|| CommandError::not_found("dataset not found"))?;
                let db_path = self
                    .catalog
                    .root()
                    .join(&ds.relative_path)
                    .join("session.sqlite");
                let sdb = SessionDb::open_verified(&db_path, &ds.id, ds.mode, true)?;
                ok_val(sdb.query_offline(&p)?)
            }
            MethodName::EvidenceGet => {
                let p: EvidenceGetParams = parse(params_val)?;
                validate_id_str(&p.dataset_id, "dataset_id")?;
                let ds = self
                    .catalog
                    .get_dataset(&p.dataset_id)?
                    .ok_or_else(|| CommandError::not_found("dataset not found"))?;
                let db_path = self
                    .catalog
                    .root()
                    .join(&ds.relative_path)
                    .join("session.sqlite");
                let sdb = SessionDb::open_verified(&db_path, &ds.id, ds.mode, true)?;
                ok_val(sdb.get_evidence_redacted(&p.detail_ref)?)
            }
            MethodName::IncidentNote => {
                let p: IncidentNoteParams = parse(params_val)?;
                if self.jobs.has_active_acquisition() {
                    return Err(CommandError::busy(
                        "cannot edit incident notes during active acquisition",
                    ));
                }
                validate_id_str(&p.dataset_id, "dataset_id")?;
                validate_id_str(&p.incident_id, "incident_id")?;
                if p.body.is_empty() || p.body.len() > 8192 {
                    return Err(CommandError::invalid("note body must be 1..=8192 chars"));
                }
                let ds = self
                    .catalog
                    .get_dataset(&p.dataset_id)?
                    .ok_or_else(|| CommandError::not_found("dataset not found"))?;
                if ds.mode == DatasetMode::Import {
                    return Err(CommandError::denied("imported datasets are read-only"));
                }
                let db_path = self
                    .catalog
                    .root()
                    .join(&ds.relative_path)
                    .join("session.sqlite");
                let sdb = SessionDb::open_verified(&db_path, &ds.id, ds.mode, false)?;
                let now_ms = self.jobs.clock().now_utc_ms();
                let rev =
                    sdb.add_incident_note(&p.incident_id, &p.body, p.expected_revision, now_ms)?;
                ok_val(RevisionResult { revision: rev })
            }
            MethodName::IncidentStatus => {
                let p: IncidentStatusParams = parse(params_val)?;
                if self.jobs.has_active_acquisition() {
                    return Err(CommandError::busy(
                        "cannot update incident status during active acquisition",
                    ));
                }
                validate_id_str(&p.dataset_id, "dataset_id")?;
                validate_id_str(&p.incident_id, "incident_id")?;
                let ds = self
                    .catalog
                    .get_dataset(&p.dataset_id)?
                    .ok_or_else(|| CommandError::not_found("dataset not found"))?;
                if ds.mode == DatasetMode::Import {
                    return Err(CommandError::denied("imported datasets are read-only"));
                }
                let db_path = self
                    .catalog
                    .root()
                    .join(&ds.relative_path)
                    .join("session.sqlite");
                let sdb = SessionDb::open_verified(&db_path, &ds.id, ds.mode, false)?;
                let rev =
                    sdb.update_incident_status(&p.incident_id, p.status, p.expected_revision)?;
                ok_val(RevisionResult { revision: rev })
            }
            MethodName::SettingsGet => {
                let _: EmptyParams = parse(params_val)?;
                ok_val(self.catalog.settings_get()?)
            }
            MethodName::SettingsUpdate => {
                let p: SettingsUpdateParams = parse(params_val)?;
                if self.jobs.has_active_acquisition() {
                    return Err(CommandError::busy(
                        "settings cannot modify active acquisition session lease; wait until idle",
                    ));
                }
                let now_ms = self.jobs.clock().now_utc_ms();
                let rev = self.catalog.settings_update(&p, now_ms)?;
                ok_val(RevisionResult { revision: rev })
            }
            MethodName::SettingsReset => {
                let p: SettingsResetParams = parse(params_val)?;
                if self.jobs.has_active_acquisition() {
                    return Err(CommandError::busy(
                        "cannot reset settings during active acquisition",
                    ));
                }
                let now_ms = self.jobs.clock().now_utc_ms();
                let rev = self.catalog.settings_reset(&p, now_ms)?;
                ok_val(RevisionResult { revision: rev })
            }
            MethodName::StorageGet => {
                let _: EmptyParams = parse(params_val)?;
                let cached = self
                    .cached_storage
                    .lock()
                    .map_err(|_| CommandError::internal("storage lock poisoned"))?
                    .clone();
                ok_val(cached)
            }
            MethodName::StorageRefresh => {
                let _: EmptyParams = parse(params_val)?;
                let _lock = self.jobs.try_claim_local_job()?;
                let job_id = format!("loc_{}", uuid::Uuid::new_v4().simple());
                let now_ms = self.jobs.clock().now_utc_ms();
                let usage = measure_storage(self.catalog.root(), now_ms)?;
                let dto = usage.to_dto();
                if let Ok(mut g) = self.cached_storage.lock() {
                    *g = dto;
                }
                self.jobs.record_local_job_summary(JobSummary {
                    id: job_id.clone(),
                    kind: JobKind::Local,
                    state: JobState::Complete,
                    stop_reason: Some("storage_refreshed".to_string()),
                    source_calls: 0,
                    bytes: usage.total_managed().min(i32::MAX as u64) as u32,
                    last_commit_ms: Some(now_ms),
                    gaps: 0,
                });
                ok_val(JobAcceptedResult {
                    accepted: true,
                    job_id: Some(job_id),
                })
            }
            MethodName::MaintenanceStart => {
                let _: EmptyParams = parse(params_val)?;
                if self.jobs.has_active_acquisition() {
                    return Err(CommandError::busy(
                        "maintenance cannot contend with active acquisition",
                    ));
                }
                let _lock = self.jobs.try_claim_local_job()?;
                let job_id = format!("mnt_{}", uuid::Uuid::new_v4().simple());
                let now_ms = self.jobs.clock().now_utc_ms();
                let _ = self
                    .catalog
                    .record_job_start(&job_id, "maintenance", None, now_ms);
                let rep = run_bounded_maintenance(&self.catalog, now_ms, false)?;
                let usage = measure_storage(self.catalog.root(), now_ms)?;
                if let Ok(mut g) = self.cached_storage.lock() {
                    *g = usage.to_dto();
                }
                let _ = self.catalog.record_job_finish(
                    &job_id,
                    now_ms,
                    "complete",
                    Some(&format!(
                        "deleted_datasets={} deleted_temp={} reclaimed={}",
                        rep.deleted_routine_datasets, rep.deleted_temp_files, rep.reclaimed_bytes
                    )),
                );
                self.jobs.record_local_job_summary(JobSummary {
                    id: job_id.clone(),
                    kind: JobKind::Local,
                    state: JobState::Complete,
                    stop_reason: Some("maintenance_complete".to_string()),
                    source_calls: 0,
                    bytes: rep.reclaimed_bytes.min(i32::MAX as u64) as u32,
                    last_commit_ms: Some(now_ms),
                    gaps: 0,
                });
                ok_val(JobAcceptedResult {
                    accepted: true,
                    job_id: Some(job_id),
                })
            }
            MethodName::PathSelect => {
                let p: PathSelectParams = parse(params_val)?;
                let selected = (self.path_picker)(p.purpose)?;
                reject_reparse_or_symlink(&selected)?;
                let canonical = std::fs::canonicalize(&selected).unwrap_or(selected);
                let now_ms = self.jobs.clock().now_utc_ms();
                let (token, expires_ms) =
                    self.tokens
                        .issue_path_token(p.purpose, canonical.clone(), now_ms)?;
                let display_path = canonical.to_string_lossy().to_string();
                ok_val(PathSelectResult {
                    token,
                    expires_ms,
                    display_path,
                })
            }
            MethodName::ConfirmationIssue => {
                let p: ConfirmationIssueParams = parse(params_val)?;
                validate_id_str(&p.target_id, "target_id")?;
                let now_ms = self.jobs.clock().now_utc_ms();
                let summary = match p.action {
                    ConfirmAction::DeleteDataset => {
                        let ds = self.catalog.get_dataset(&p.target_id)?;
                        format!(
                            "Confirm permanent deletion of PulseRust dataset '{}' ({} bytes). OS logs and system dumps are never touched.",
                            p.target_id,
                            ds.map(|d| d.bytes).unwrap_or(0)
                        )
                    }
                    ConfirmAction::DeleteArchive => {
                        let arc = self.catalog.get_archive(&p.target_id)?;
                        format!(
                            "Confirm permanent deletion of protected archive '{}' ({} bytes). Ensure verified external offload first.",
                            p.target_id,
                            arc.map(|a| a.bytes).unwrap_or(0)
                        )
                    }
                    ConfirmAction::RawExport => format!(
                        "WARNING: Raw export of '{}' includes unredacted Windows event XML and local paths. Keep destination access restricted.",
                        p.target_id
                    ),
                    ConfirmAction::Promote => format!(
                        "Confirm promoting dataset/incident '{}' into a protected immutable SHA-256 archive (exempt from 7-day routine TTL).",
                        p.target_id
                    ),
                    ConfirmAction::Restore => format!(
                        "Confirm restoring PulseRust catalog from validated backup '{}'. Current catalog will be snapshotted for rollback before applying.",
                        p.target_id
                    ),
                };
                let (token, expires_ms) =
                    self.tokens
                        .issue_confirmation_token(p.action, p.target_id.clone(), now_ms)?;
                ok_val(ConfirmationIssueResult {
                    token,
                    expires_ms,
                    summary,
                })
            }
            MethodName::ExportStart => {
                let p: ExportStartParams = parse(params_val)?;
                if self.jobs.has_active_acquisition() {
                    return Err(CommandError::busy(
                        "export cannot contend with active acquisition",
                    ));
                }
                validate_id_str(&p.dataset_id, "dataset_id")?;
                if p.from_ms < 0 || p.to_ms < p.from_ms {
                    return Err(CommandError::invalid("invalid export time range"));
                }
                let now_ms = self.jobs.clock().now_utc_ms();
                if p.raw {
                    let ct = p.consent_token.as_deref().ok_or_else(|| {
                        CommandError::unauthorized(
                            "raw export requires explicit single-use raw_export confirmation token",
                        )
                    })?;
                    self.tokens.consume_confirmation_token(
                        ct,
                        ConfirmAction::RawExport,
                        &p.dataset_id,
                        now_ms,
                    )?;
                }
                let dest_dir = self.tokens.consume_path_token(
                    &p.destination_token,
                    PathPurpose::Export,
                    now_ms,
                )?;
                let _lock = self.jobs.try_claim_local_job()?;
                let job_id = format!("exp_{}", uuid::Uuid::new_v4().simple());
                let _ =
                    self.catalog
                        .record_job_start(&job_id, "export", Some(&p.dataset_id), now_ms);
                let (_path, sha, bytes) = export_dataset(
                    &self.catalog,
                    &p.dataset_id,
                    p.format,
                    &dest_dir,
                    p.raw,
                    p.from_ms,
                    p.to_ms,
                    now_ms,
                )?;
                let _ = self.catalog.record_job_finish(
                    &job_id,
                    now_ms,
                    "complete",
                    Some(&format!("sha256={sha}")),
                );
                self.jobs.record_local_job_summary(JobSummary {
                    id: job_id.clone(),
                    kind: JobKind::Local,
                    state: JobState::Complete,
                    stop_reason: Some("export_complete".to_string()),
                    source_calls: 0,
                    bytes: bytes.min(i32::MAX as u64) as u32,
                    last_commit_ms: Some(now_ms),
                    gaps: 0,
                });
                ok_val(JobAcceptedResult {
                    accepted: true,
                    job_id: Some(job_id),
                })
            }
            MethodName::ImportStart => {
                let p: ImportStartParams = parse(params_val)?;
                let now_ms = self.jobs.clock().now_utc_ms();
                let src_file =
                    self.tokens
                        .consume_path_token(&p.source_token, PathPurpose::Import, now_ms)?;
                let _lock = self.jobs.try_claim_local_job()?;
                let job_id = format!("imp_{}", uuid::Uuid::new_v4().simple());
                let new_ds = import_evidence_archive_sandboxed(&self.catalog, &src_file, now_ms)?;
                self.jobs.record_local_job_summary(JobSummary {
                    id: job_id.clone(),
                    kind: JobKind::Local,
                    state: JobState::Complete,
                    stop_reason: Some(format!("imported:{new_ds}")),
                    source_calls: 0,
                    bytes: 0,
                    last_commit_ms: Some(now_ms),
                    gaps: 0,
                });
                ok_val(JobAcceptedResult {
                    accepted: true,
                    job_id: Some(job_id),
                })
            }
            MethodName::OffloadStart => {
                let p: OffloadStartParams = parse(params_val)?;
                validate_id_str(&p.dataset_id, "dataset_id")?;
                let now_ms = self.jobs.clock().now_utc_ms();
                let dest_dir = self.tokens.consume_path_token(
                    &p.destination_token,
                    PathPurpose::Offload,
                    now_ms,
                )?;
                let _lock = self.jobs.try_claim_local_job()?;
                let source_path = if let Some(ref aid) = p.archive_id {
                    let arc = self
                        .catalog
                        .get_archive(aid)?
                        .ok_or_else(|| CommandError::not_found("archive not found"))?;
                    self.catalog.root().join(&arc.relative_path)
                } else {
                    let ds = self
                        .catalog
                        .get_dataset(&p.dataset_id)?
                        .ok_or_else(|| CommandError::not_found("dataset not found"))?;
                    self.catalog
                        .root()
                        .join(&ds.relative_path)
                        .join("session.sqlite")
                };

                let job_id = format!("off_{}", uuid::Uuid::new_v4().simple());
                let require_sep = self.require_separate_offload_volume.load(Ordering::SeqCst);
                let (_final_dest, sha, bytes) = offload_direct_streaming(
                    &self.catalog,
                    &source_path,
                    &dest_dir,
                    require_sep,
                    &p.dataset_id,
                    p.archive_id.as_deref(),
                    now_ms,
                )?;
                self.jobs.record_local_job_summary(JobSummary {
                    id: job_id.clone(),
                    kind: JobKind::Local,
                    state: JobState::Complete,
                    stop_reason: Some(format!("offload_verified:{sha}")),
                    source_calls: 0,
                    bytes: bytes.min(i32::MAX as u64) as u32,
                    last_commit_ms: Some(now_ms),
                    gaps: 0,
                });
                ok_val(JobAcceptedResult {
                    accepted: true,
                    job_id: Some(job_id),
                })
            }
            MethodName::PromoteStart => {
                let p: PromoteStartParams = parse(params_val)?;
                if self.jobs.has_active_acquisition() {
                    return Err(CommandError::busy(
                        "promote cannot contend with active acquisition",
                    ));
                }
                validate_id_str(&p.dataset_id, "dataset_id")?;
                validate_id_str(&p.incident_id, "incident_id")?;
                let now_ms = self.jobs.clock().now_utc_ms();
                self.tokens.consume_confirmation_token(
                    &p.confirmation_token,
                    ConfirmAction::Promote,
                    &p.incident_id,
                    now_ms,
                )?;
                let _lock = self.jobs.try_claim_local_job()?;
                let job_id = format!("prm_{}", uuid::Uuid::new_v4().simple());
                let (archive_id, _sha, bytes) = create_protected_archive(
                    &self.catalog,
                    &p.dataset_id,
                    &p.incident_id,
                    "promoted",
                    now_ms,
                )?;
                if let Ok(usage) = measure_storage(self.catalog.root(), now_ms) {
                    if let Ok(mut g) = self.cached_storage.lock() {
                        *g = usage.to_dto();
                    }
                }
                self.jobs.record_local_job_summary(JobSummary {
                    id: job_id.clone(),
                    kind: JobKind::Local,
                    state: JobState::Complete,
                    stop_reason: Some(format!("promoted:{archive_id}")),
                    source_calls: 0,
                    bytes: bytes.min(i32::MAX as u64) as u32,
                    last_commit_ms: Some(now_ms),
                    gaps: 0,
                });
                ok_val(JobAcceptedResult {
                    accepted: true,
                    job_id: Some(job_id),
                })
            }
            MethodName::DeleteConfirmed => {
                let p: DeleteConfirmedParams = parse(params_val)?;
                if self.jobs.has_active_acquisition() {
                    return Err(CommandError::busy(
                        "cannot delete datasets while acquisition is active",
                    ));
                }
                validate_id_str(&p.target_id, "target_id")?;
                let now_ms = self.jobs.clock().now_utc_ms();
                let expected_action = match p.kind {
                    DeleteKind::Dataset => ConfirmAction::DeleteDataset,
                    DeleteKind::Archive => ConfirmAction::DeleteArchive,
                };
                self.tokens.consume_confirmation_token(
                    &p.confirmation_token,
                    expected_action,
                    &p.target_id,
                    now_ms,
                )?;
                let _lock = self.jobs.try_claim_local_job()?;
                let job_id = format!("del_{}", uuid::Uuid::new_v4().simple());
                let reclaimed = match p.kind {
                    DeleteKind::Dataset => self.catalog.delete_dataset_owned(
                        &p.target_id,
                        now_ms,
                        "owner_confirmed_delete",
                        true,
                    )?,
                    DeleteKind::Archive => {
                        self.catalog.delete_archive_owned(&p.target_id, now_ms)?
                    }
                };
                if let Ok(usage) = measure_storage(self.catalog.root(), now_ms) {
                    if let Ok(mut g) = self.cached_storage.lock() {
                        *g = usage.to_dto();
                    }
                }
                self.jobs.record_local_job_summary(JobSummary {
                    id: job_id.clone(),
                    kind: JobKind::Local,
                    state: JobState::Complete,
                    stop_reason: Some("deleted_confirmed".to_string()),
                    source_calls: 0,
                    bytes: reclaimed.min(i32::MAX as u64) as u32,
                    last_commit_ms: Some(now_ms),
                    gaps: 0,
                });
                ok_val(JobAcceptedResult {
                    accepted: true,
                    job_id: Some(job_id),
                })
            }
            MethodName::BackupStart => {
                let p: BackupRestoreParams = parse(params_val)?;
                if self.jobs.has_active_acquisition() {
                    return Err(CommandError::busy(
                        "cannot run backup during active acquisition",
                    ));
                }
                let now_ms = self.jobs.clock().now_utc_ms();
                let dest_dir =
                    self.tokens
                        .consume_path_token(&p.path_token, PathPurpose::Backup, now_ms)?;
                let _lock = self.jobs.try_claim_local_job()?;
                let job_id = format!("bak_{}", uuid::Uuid::new_v4().simple());
                let (_path, sha) = backup_catalog_validated(&self.catalog, &dest_dir, now_ms)?;
                self.jobs.record_local_job_summary(JobSummary {
                    id: job_id.clone(),
                    kind: JobKind::Local,
                    state: JobState::Complete,
                    stop_reason: Some(format!("backup_ok:{sha}")),
                    source_calls: 0,
                    bytes: 0,
                    last_commit_ms: Some(now_ms),
                    gaps: 0,
                });
                ok_val(JobAcceptedResult {
                    accepted: true,
                    job_id: Some(job_id),
                })
            }
            MethodName::RestoreStart => {
                let p: BackupRestoreParams = parse(params_val)?;
                if self.jobs.has_active_acquisition() {
                    return Err(CommandError::busy(
                        "cannot run restore during active acquisition",
                    ));
                }
                let now_ms = self.jobs.clock().now_utc_ms();
                let ct = p.confirmation_token.as_deref().ok_or_else(|| {
                    CommandError::unauthorized(
                        "restore requires explicit single-use confirmation token",
                    )
                })?;
                self.tokens.consume_confirmation_token(
                    ct,
                    ConfirmAction::Restore,
                    "catalog",
                    now_ms,
                )?;
                let backup_file =
                    self.tokens
                        .consume_path_token(&p.path_token, PathPurpose::Restore, now_ms)?;
                let _lock = self.jobs.try_claim_local_job()?;
                let job_id = format!("rst_{}", uuid::Uuid::new_v4().simple());
                restore_catalog_validated(&self.catalog, &backup_file, now_ms)?;
                self.jobs.record_local_job_summary(JobSummary {
                    id: job_id.clone(),
                    kind: JobKind::Local,
                    state: JobState::Complete,
                    stop_reason: Some("restore_complete".to_string()),
                    source_calls: 0,
                    bytes: 0,
                    last_commit_ms: Some(now_ms),
                    gaps: 0,
                });
                ok_val(JobAcceptedResult {
                    accepted: true,
                    job_id: Some(job_id),
                })
            }
            MethodName::RecoveryStart => {
                let p: RecoveryStartParams = parse(params_val)?;
                if self.jobs.has_active_acquisition() {
                    return Err(CommandError::busy(
                        "cannot run recovery during active acquisition",
                    ));
                }
                validate_id_str(&p.dataset_id, "dataset_id")?;
                let _lock = self.jobs.try_claim_local_job()?;
                let now_ms = self.jobs.clock().now_utc_ms();
                let ds = self
                    .catalog
                    .get_dataset(&p.dataset_id)?
                    .ok_or_else(|| CommandError::not_found("dataset not found"))?;
                let db_path = self
                    .catalog
                    .root()
                    .join(&ds.relative_path)
                    .join("session.sqlite");
                let sdb = SessionDb::open_verified(&db_path, &ds.id, ds.mode, false)?;
                let (ok, detail) = sdb.verify_integrity_and_reconcile()?;
                let new_status = if ok { "interrupted" } else { "failed" };
                let bytes = dir_size_bytes(&self.catalog.root().join(&ds.relative_path));
                self.catalog.update_dataset_state(
                    &ds.id,
                    new_status,
                    Some(now_ms),
                    bytes,
                    Some(&format!("recovered:{detail}")),
                )?;
                if let Ok(mut list) = self.interrupted_on_launch.lock() {
                    list.retain(|x| x != &ds.id);
                }
                let job_id = format!("rec_{}", uuid::Uuid::new_v4().simple());
                self.jobs.record_local_job_summary(JobSummary {
                    id: job_id.clone(),
                    kind: JobKind::Local,
                    state: if ok {
                        JobState::Complete
                    } else {
                        JobState::Failed
                    },
                    stop_reason: Some(format!("recovery:{detail}")),
                    source_calls: 0,
                    bytes: bytes.min(i32::MAX as u64) as u32,
                    last_commit_ms: Some(now_ms),
                    gaps: 0,
                });
                ok_val(JobAcceptedResult {
                    accepted: true,
                    job_id: Some(job_id),
                })
            }
            MethodName::AnalysisStart => {
                let p: AnalysisStartParams = parse(params_val)?;
                validate_id_str(&p.dataset_id, "dataset_id")?;
                let _lock = self.jobs.try_claim_local_job()?;
                let now_ms = self.jobs.clock().now_utc_ms();
                let ds = self
                    .catalog
                    .get_dataset(&p.dataset_id)?
                    .ok_or_else(|| CommandError::not_found("dataset not found"))?;
                let db_path = self
                    .catalog
                    .root()
                    .join(&ds.relative_path)
                    .join("session.sqlite");
                let read_only = ds.mode == DatasetMode::Import;
                let sdb = SessionDb::open_verified(&db_path, &ds.id, ds.mode, read_only)?;
                let events = sdb.load_all_events()?;
                let dumps = sdb.load_all_dumps()?;
                let has_sensors = sdb.has_sensor_readings()?;
                let findings =
                    analyze_offline_dataset(&events, &dumps, has_sensors, &p.rule_version);
                let mut created = 0u32;
                if !read_only {
                    for inc in &findings {
                        if sdb.insert_incident_idempotent(inc)? {
                            created += 1;
                        }
                    }
                }
                let job_id = format!("ana_{}", uuid::Uuid::new_v4().simple());
                self.jobs.record_local_job_summary(JobSummary {
                    id: job_id.clone(),
                    kind: JobKind::Local,
                    state: JobState::Complete,
                    stop_reason: Some(format!(
                        "analyzed:findings={},inserted={}",
                        findings.len(),
                        created
                    )),
                    source_calls: 0,
                    bytes: 0,
                    last_commit_ms: Some(now_ms),
                    gaps: 0,
                });
                ok_val(JobAcceptedResult {
                    accepted: true,
                    job_id: Some(job_id),
                })
            }
            MethodName::JobGet => {
                let p: JobIdParams = parse(params_val)?;
                validate_id_str(&p.job_id, "job_id")?;
                ok_val(self.jobs.job_get(&p.job_id)?)
            }
            MethodName::DiagnosticsLogExport => {
                let p: DiagnosticsLogExportParams = parse(params_val)?;
                let now_ms = self.jobs.clock().now_utc_ms();
                let dest_dir = self.tokens.consume_path_token(
                    &p.destination_token,
                    PathPurpose::Export,
                    now_ms,
                )?;
                let _lock = self.jobs.try_claim_local_job()?;
                let _out = self.logger.export_redacted_log(&dest_dir, now_ms)?;
                let job_id = format!("log_{}", uuid::Uuid::new_v4().simple());
                self.jobs.record_local_job_summary(JobSummary {
                    id: job_id.clone(),
                    kind: JobKind::Local,
                    state: JobState::Complete,
                    stop_reason: Some("diagnostic_log_exported".to_string()),
                    source_calls: 0,
                    bytes: 0,
                    last_commit_ms: Some(now_ms),
                    gaps: 0,
                });
                ok_val(JobAcceptedResult {
                    accepted: true,
                    job_id: Some(job_id),
                })
            }
        }
    }

    fn handle_session_start(
        self: &Arc<Self>,
        p: SessionStartParams,
    ) -> Result<JobAcceptedResult, CommandError> {
        p.validate()?;
        let now_ms = self.jobs.clock().now_utc_ms();

        // Storage & free-space admission BEFORE claiming lease or spawning workers (BBX-008, SES-006)
        let usage = measure_storage(self.catalog.root(), now_ms)?;
        if let Ok(mut g) = self.cached_storage.lock() {
            *g = usage.to_dto();
        }
        let dataset_cap = p.max_mib * MIB;
        let worst_case_init = if p.mode == SessionMode::Record {
            4 * MIB
        } else {
            0
        };
        if evaluate_admission(&usage, 0, dataset_cap, worst_case_init) == PressureLevel::HardStop {
            return Err(CommandError::disk_full(
                "storage quota or 1 GiB free-space floor reached; run maintenance or offload before starting",
            ));
        }

        let job_kind = match p.mode {
            SessionMode::Live => JobKind::Live,
            SessionMode::Record => JobKind::Record,
        };
        let duration_ms = p.duration_s * 1000;
        let permit = self
            .jobs
            .start_acquisition(job_kind, duration_ms, p.auto_close)?;
        let job_id = permit.job_id().to_string();
        let generation = permit.generation();

        self.logger.log_event(
            "INFO",
            "owner",
            "session_start",
            &format!(
                "job_id={job_id} mode={:?} duration_s={} interval_s={}",
                p.mode, p.duration_s, p.interval_s
            ),
        );

        let svc = Arc::clone(self);
        let handle = std::thread::Builder::new()
            .name(format!("pr-session-{generation}"))
            .spawn(move || {
                svc.run_session_worker(permit, p, dataset_cap);
            })
            .map_err(|e| {
                let _ = self.jobs.finish_job(
                    &job_id,
                    generation,
                    JobState::Failed,
                    "thread_spawn_failed",
                );
                CommandError::internal(format!("failed to spawn session worker: {e}"))
            })?;

        if let Ok(mut handles) = self.worker_handles.lock() {
            handles.retain(|h| !h.is_finished());
            handles.push(handle);
        }

        Ok(JobAcceptedResult {
            accepted: true,
            job_id: Some(job_id),
        })
    }

    fn run_session_worker(
        self: Arc<Self>,
        permit: crate::runtime::job::AcquisitionPermit,
        p: SessionStartParams,
        dataset_cap_bytes: u64,
    ) {
        let job_id = permit.job_id().to_string();
        let generation = permit.generation();
        let started_utc = permit.clock().now_utc_ms();

        // Record mode initializes an isolated session DB; Live mode NEVER touches DB/disk (SES-005, F-16)
        let mut session_db_opt: Option<(String, String, SessionDb)> = None;
        if p.mode == SessionMode::Record {
            let dataset_id = format!("rec_{}", uuid::Uuid::new_v4().simple());
            let session_id = format!("ses_{}", uuid::Uuid::new_v4().simple());
            let rel_dir = format!("data/sessions/{dataset_id}");
            let db_path = self.catalog.root().join(&rel_dir).join("session.sqlite");

            let init_res = (|| -> Result<SessionDb, CommandError> {
                self.catalog.insert_dataset(&DatasetCatalogRow {
                    id: dataset_id.clone(),
                    run_id: Some(self.run_id.clone()),
                    mode: DatasetMode::Record,
                    device_id: self.device_id.clone(),
                    relative_path: rel_dir.clone(),
                    created_ms: started_utc,
                    ended_ms: None,
                    status: "active".to_string(),
                    retention: "routine".to_string(),
                    bytes: 0,
                    stop_reason: None,
                })?;
                let _ = self.catalog.record_job_start(
                    &job_id,
                    "record",
                    Some(&dataset_id),
                    started_utc,
                );
                let sdb = SessionDb::create(
                    &db_path,
                    &dataset_id,
                    &self.device_id,
                    DatasetMode::Record,
                    started_utc,
                )?;
                sdb.start_session_row(&session_id, &dataset_id, None, started_utc, p.duration_s)?;
                Ok(sdb)
            })();

            match init_res {
                Ok(sdb) => session_db_opt = Some((dataset_id, session_id, sdb)),
                Err(e) => {
                    let _ = self
                        .jobs
                        .finish_job(&job_id, generation, JobState::Failed, &e.message);
                    return;
                }
            }
        }

        if self.jobs.mark_active(&job_id, generation).is_err() {
            let _ =
                self.jobs
                    .finish_job(&job_id, generation, JobState::Failed, "mark_active_failed");
            return;
        }

        let mut drift = ClockDriftTracker::new(
            permit.clock().now_monotonic_ms(),
            started_utc,
            p.interval_s * 1000,
        );
        let mut alerts = AlertEvaluator::new(30_000);
        let mut registered_sensors: HashSet<String> = HashSet::new();
        let mut seq_counter: i64 = 0;
        let mut heartbeat_seq: i64 = 0;
        let stop_reason: String;
        let mut terminal_state = JobState::Complete;
        let mut last_budget_poll_mono = permit.clock().now_monotonic_ms();
        let mut effective_interval_ms = p.interval_s * 1000;
        let mut optional_writes_halted = false;

        loop {
            // Check cancel/deadline BEFORE any source read (SES-002, SES-009, F-02, F-03)
            if permit.is_cancelled() || permit.is_revoked() {
                stop_reason = "manual_stop".to_string();
                terminal_state = JobState::Partial;
                break;
            }
            if permit.is_expired() {
                stop_reason = "deadline".to_string();
                break;
            }

            let cur_mono = permit.clock().now_monotonic_ms();
            let cur_utc = permit.clock().now_utc_ms();

            // Observe wall-clock jumps & suspend gaps (BBX-024, SES-009)
            for anomaly in drift.observe(cur_mono, cur_utc) {
                if let Some((_, _, ref sdb)) = session_db_opt {
                    let reason = match anomaly.kind {
                        ClockAnomalyKind::SuspendGap => "system_suspend_or_stall_gap",
                        ClockAnomalyKind::WallClockJumpBackward => "wall_clock_jump_backward",
                        ClockAnomalyKind::WallClockJumpForward => "wall_clock_jump_forward",
                    };
                    let _ = sdb.insert_gap(&GapRow {
                        id: format!("gap_{}", uuid::Uuid::new_v4().simple()),
                        source: "runtime_clock".to_string(),
                        from_ms: anomaly.from_utc_ms,
                        to_ms: Some(anomaly.to_utc_ms),
                        reason: reason.to_string(),
                        lost_count: None,
                        confidence: "observed".to_string(),
                    });
                }
                self.jobs.record_progress(&job_id, generation, 0, None, 1);
            }

            // Re-check deadline after suspend observation before reading any source!
            if permit.is_expired() {
                stop_reason = "deadline_during_suspend".to_string();
                terminal_state = JobState::Partial;
                break;
            }

            // Periodic storage/floor admission check <= 30s (DATA_RETENTION.md)
            if cur_mono.saturating_sub(last_budget_poll_mono) >= 10_000 {
                last_budget_poll_mono = cur_mono;
                if let Ok(usage) = measure_storage(self.catalog.root(), cur_utc) {
                    if let Ok(mut g) = self.cached_storage.lock() {
                        *g = usage.to_dto();
                    }
                    let ds_bytes = session_db_opt
                        .as_ref()
                        .map(|(did, _, _)| {
                            dir_size_bytes(&self.catalog.root().join("data/sessions").join(did))
                        })
                        .unwrap_or(0);
                    match evaluate_admission(&usage, ds_bytes, dataset_cap_bytes, 2 * MIB) {
                        PressureLevel::HardStop => {
                            stop_reason = "storage_cap_or_floor".to_string();
                            terminal_state = JobState::Partial;
                            if let Some((_, _, ref sdb)) = session_db_opt {
                                let _ = sdb.insert_gap(&GapRow {
                                    id: format!("gap_{}", uuid::Uuid::new_v4().simple()),
                                    source: "storage_quota".to_string(),
                                    from_ms: cur_utc,
                                    to_ms: Some(cur_utc),
                                    reason: "hard_cap_or_floor_stop".to_string(),
                                    lost_count: None,
                                    confidence: "confirmed".to_string(),
                                });
                            }
                            break;
                        }
                        PressureLevel::Critical95 => {
                            optional_writes_halted = true;
                            effective_interval_ms = 30_000;
                        }
                        PressureLevel::Throttle80 => {
                            effective_interval_ms = effective_interval_ms.max(10_000);
                        }
                        PressureLevel::Normal => {}
                    }
                }
            }

            // Acquire one bounded batch of hardware samples
            match self.hw_provider.sample(&permit, &p.sources) {
                Ok(samples) => {
                    let mut db_rows = Vec::new();
                    let offset_min = permit.clock().local_offset_min();

                    for s in samples {
                        if !permit.accept_predeadline_sample(s.elapsed_ms) {
                            continue;
                        }
                        // Active-only threshold alert example (memory >= 95%)
                        if s.metric == "memory_load" {
                            if let Some(v) = s.value {
                                if v >= 95.0 {
                                    if let Some(alt) = alerts.maybe_fire(
                                        &permit,
                                        "mem_high",
                                        "memory_pressure_95",
                                        "warning",
                                        format!("System memory load reached {v:.1}%"),
                                    ) {
                                        if p.mode == SessionMode::Live {
                                            if let Ok(mut ring) = self.jobs.live_ring.lock() {
                                                ring.push_alert(alt);
                                            }
                                        } else if let Some((_, _, ref sdb)) = session_db_opt {
                                            let _ = sdb.insert_alert(
                                                &alt.id,
                                                alt.utc_ms,
                                                &alt.severity,
                                                RULE_VERSION,
                                                &serde_json::json!({"rule": alt.rule, "message": alt.message}).to_string(),
                                            );
                                        }
                                    }
                                }
                            }
                        }

                        // Push to bounded RAM ring (both Live display and Recording live preview)
                        if let Ok(mut ring) = self.jobs.live_ring.lock() {
                            ring.push_sample(LiveMetricPoint {
                                sensor_id: s.sensor_id.clone(),
                                metric: s.metric.clone(),
                                unit: s.unit.clone(),
                                quality: s.quality.clone(),
                                value: s.value,
                                utc_ms: s.utc_ms,
                                elapsed_ms: s.elapsed_ms,
                                provider: s.provider.clone(),
                            });
                        }

                        if !optional_writes_halted {
                            if let Some((_, ref session_id, ref sdb)) = session_db_opt {
                                if registered_sensors.insert(s.sensor_id.clone()) {
                                    let _ = sdb.upsert_component(
                                        &s.component_id,
                                        &s.metric,
                                        &s.provider,
                                        "2.0.0",
                                        "{}",
                                    );
                                    let _ = sdb.upsert_sensor(
                                        &s.sensor_id,
                                        &s.component_id,
                                        &s.metric,
                                        &s.unit,
                                        &s.quality,
                                    );
                                }
                                db_rows.push(SensorReadingRow {
                                    session_id: session_id.clone(),
                                    sensor_id: s.sensor_id,
                                    seq: seq_counter,
                                    utc_ms: s.utc_ms,
                                    elapsed_ms: s.elapsed_ms as i64,
                                    ingested_ms: permit.clock().now_utc_ms(),
                                    offset_min,
                                    interval_ms: effective_interval_ms as i64,
                                    clock_confidence: "monotonic_session".to_string(),
                                    quality: s.quality,
                                    value: s.value,
                                });
                            }
                        }
                    }
                    seq_counter += 1;

                    if let Some((ref dataset_id, ref session_id, ref sdb)) = session_db_opt {
                        if !db_rows.is_empty() {
                            match sdb.insert_readings_batch(&db_rows) {
                                Ok(_) => {
                                    let commit_ms = permit.clock().now_utc_ms();
                                    let ds_bytes = dir_size_bytes(
                                        &self.catalog.root().join("data/sessions").join(dataset_id),
                                    );
                                    let _ = sdb.insert_heartbeat(
                                        session_id,
                                        heartbeat_seq,
                                        commit_ms,
                                        Some(commit_ms),
                                        &serde_json::json!({"bytes": ds_bytes, "seq": seq_counter})
                                            .to_string(),
                                    );
                                    heartbeat_seq += 1;
                                    self.jobs.record_progress(
                                        &job_id,
                                        generation,
                                        ds_bytes.min(i32::MAX as u64) as u32,
                                        Some(commit_ms),
                                        0,
                                    );
                                }
                                Err(_) => {
                                    stop_reason = "sqlite_write_fault".to_string();
                                    terminal_state = JobState::Partial;
                                    break;
                                }
                            }
                        }
                    } else {
                        let ram_bytes = self
                            .jobs
                            .live_ring
                            .lock()
                            .map(|r| r.approx_bytes() as u32)
                            .unwrap_or(0);
                        self.jobs
                            .record_progress(&job_id, generation, ram_bytes, None, 0);
                    }
                }
                Err(e) => {
                    stop_reason = e.message;
                    terminal_state = if permit.is_expired() {
                        JobState::Complete
                    } else {
                        JobState::Partial
                    };
                    break;
                }
            }

            // Sleep cooperatively in <= 100ms chunks so cancel & deadline respond immediately
            let sleep_target = effective_interval_ms.min(permit.remaining_ms());
            let mut slept = 0u64;
            while slept < sleep_target {
                if permit.is_cancelled() || permit.is_revoked() || permit.is_expired() {
                    break;
                }
                let step = (sleep_target - slept).min(100);
                std::thread::sleep(Duration::from_millis(step));
                slept += step;
            }
        }

        // === STOPPING -> FINALIZING (finite <= 5s drain, NO new source reads) ===
        self.jobs
            .enter_finalizing(&job_id, generation, &stop_reason);
        let ended_utc = permit.clock().now_utc_ms();

        if let Some((dataset_id, session_id, sdb)) = session_db_opt.take() {
            let ds_status = if terminal_state == JobState::Complete {
                "complete"
            } else {
                "partial"
            };
            let _ = sdb.finish_session_row(&session_id, ended_utc, &stop_reason, true, ds_status);
            let _ = sdb
                .connection()
                .execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
            // Explicit drop closes writer handle BEFORE releasing lease (LIF-004, STATE_MACHINES.md)
            drop(sdb);

            let bytes =
                dir_size_bytes(&self.catalog.root().join("data/sessions").join(&dataset_id));
            let _ = self.catalog.update_dataset_state(
                &dataset_id,
                ds_status,
                Some(ended_utc),
                bytes,
                Some(&stop_reason),
            );
            let _ =
                self.catalog
                    .record_job_finish(&job_id, ended_utc, ds_status, Some(&stop_reason));
            if let Ok(usage) = measure_storage(self.catalog.root(), ended_utc) {
                if let Ok(mut g) = self.cached_storage.lock() {
                    *g = usage.to_dto();
                }
            }
        }

        let should_auto_close = self
            .jobs
            .finish_job(&job_id, generation, terminal_state, &stop_reason)
            .map(|(_, ac)| ac)
            .unwrap_or(false);

        if should_auto_close {
            if let Ok(cb_guard) = self.auto_close_cb.lock() {
                if let Some(cb) = cb_guard.as_ref() {
                    cb();
                }
            }
        }
    }

    fn handle_historical_start(
        self: &Arc<Self>,
        p: HistoricalStartParams,
    ) -> Result<JobAcceptedResult, CommandError> {
        p.validate()?;
        let now_ms = self.jobs.clock().now_utc_ms();

        let usage = measure_storage(self.catalog.root(), now_ms)?;
        if evaluate_admission(&usage, 0, 256 * MIB, 4 * MIB) == PressureLevel::HardStop {
            return Err(CommandError::disk_full(
                "storage quota or 1 GiB free-space floor reached before historical scan",
            ));
        }

        let permit = self
            .jobs
            .start_acquisition(JobKind::Historical, p.timeout_s * 1000, false)?;
        let job_id = permit.job_id().to_string();
        let generation = permit.generation();

        let svc = Arc::clone(self);
        let handle = std::thread::Builder::new()
            .name(format!("pr-hist-{generation}"))
            .spawn(move || {
                svc.run_historical_worker(permit, p);
            })
            .map_err(|e| {
                let _ = self.jobs.finish_job(
                    &job_id,
                    generation,
                    JobState::Failed,
                    "thread_spawn_failed",
                );
                CommandError::internal(format!("failed to spawn historical worker: {e}"))
            })?;

        if let Ok(mut handles) = self.worker_handles.lock() {
            handles.retain(|h| !h.is_finished());
            handles.push(handle);
        }

        Ok(JobAcceptedResult {
            accepted: true,
            job_id: Some(job_id),
        })
    }

    fn run_historical_worker(
        self: Arc<Self>,
        permit: crate::runtime::job::AcquisitionPermit,
        p: HistoricalStartParams,
    ) {
        let job_id = permit.job_id().to_string();
        let generation = permit.generation();
        let started_utc = permit.clock().now_utc_ms();
        let _ = self.jobs.mark_active(&job_id, generation);

        let dataset_id = format!("his_{}", uuid::Uuid::new_v4().simple());
        let rel_dir = format!("data/sessions/{dataset_id}");
        let db_path = self.catalog.root().join(&rel_dir).join("session.sqlite");

        let sdb = match (|| -> Result<SessionDb, CommandError> {
            self.catalog.insert_dataset(&DatasetCatalogRow {
                id: dataset_id.clone(),
                run_id: Some(self.run_id.clone()),
                mode: DatasetMode::Historical,
                device_id: self.device_id.clone(),
                relative_path: rel_dir.clone(),
                created_ms: started_utc,
                ended_ms: None,
                status: "active".to_string(),
                retention: "routine".to_string(),
                bytes: 0,
                stop_reason: None,
            })?;
            let _ = self.catalog.record_job_start(
                &job_id,
                "historical",
                Some(&dataset_id),
                started_utc,
            );
            SessionDb::create(
                &db_path,
                &dataset_id,
                &self.device_id,
                DatasetMode::Historical,
                started_utc,
            )
        })() {
            Ok(db) => db,
            Err(e) => {
                let _ = self
                    .jobs
                    .finish_job(&job_id, generation, JobState::Failed, &e.message);
                return;
            }
        };

        let scan_res = self.evt_provider.scan_historical(
            &permit,
            &p.channels,
            p.from_ms,
            p.to_ms,
            p.max_records,
        );

        let mut terminal_state = JobState::Complete;
        let mut stop_reason = "complete".to_string();
        let mut total_gaps = 0u32;

        match scan_res {
            Ok(out) => {
                if out.partial {
                    terminal_state = JobState::Partial;
                    stop_reason = out.stop_reason;
                }
                for ev in &out.events {
                    let _ = sdb.insert_event_with_bookmark(ev, None, false);
                }
                for g in &out.gaps {
                    let _ = sdb.insert_gap(g);
                    total_gaps += 1;
                }
            }
            Err(e) => {
                terminal_state = JobState::Failed;
                stop_reason = e.message;
            }
        }

        // Optional metadata-only dump inventory within same bounded scan permit (DMP-001)
        if p.include_dump_inventory && !permit.is_cancelled() && !permit.is_expired() {
            if let Ok(dumps) = collect_dump_inventory(&permit) {
                for d in &dumps {
                    let _ = sdb.insert_dump_inventory(d);
                }
            }
        }

        // Run deterministic offline incident analysis on acquired events + dumps (INC-001..030)
        self.jobs
            .enter_finalizing(&job_id, generation, &stop_reason);
        if let (Ok(evts), Ok(dmps)) = (sdb.load_all_events(), sdb.load_all_dumps()) {
            let incidents = analyze_offline_dataset(&evts, &dmps, false, RULE_VERSION);
            for inc in &incidents {
                let _ = sdb.insert_incident_idempotent(inc);
            }
        }

        let ended_utc = permit.clock().now_utc_ms();
        let ds_status = match terminal_state {
            JobState::Complete => "complete",
            JobState::Partial => "partial",
            _ => "failed",
        };
        let _ = sdb.set_dataset_status(ds_status);
        let _ = sdb
            .connection()
            .execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        drop(sdb);

        let bytes = dir_size_bytes(&self.catalog.root().join(&rel_dir));
        let _ = self.catalog.update_dataset_state(
            &dataset_id,
            ds_status,
            Some(ended_utc),
            bytes,
            Some(&stop_reason),
        );
        let _ = self
            .catalog
            .record_job_finish(&job_id, ended_utc, ds_status, Some(&stop_reason));
        self.jobs.record_progress(
            &job_id,
            generation,
            bytes.min(i32::MAX as u64) as u32,
            Some(ended_utc),
            total_gaps,
        );
        if let Ok(usage) = measure_storage(self.catalog.root(), ended_utc) {
            if let Ok(mut g) = self.cached_storage.lock() {
                *g = usage.to_dto();
            }
        }
        let _ = self
            .jobs
            .finish_job(&job_id, generation, terminal_state, &stop_reason);
    }

    fn handle_discovery_start(
        self: &Arc<Self>,
        p: DiscoveryStartParams,
    ) -> Result<JobAcceptedResult, CommandError> {
        p.validate()?;
        let permit =
            self.jobs
                .start_acquisition(JobKind::Discovery, DISCOVERY_TIMEOUT_S * 1000, false)?;
        let job_id = permit.job_id().to_string();
        let generation = permit.generation();

        let svc = Arc::clone(self);
        let worker_job_id = job_id.clone();
        let handle = std::thread::Builder::new()
            .name(format!("pr-disc-{generation}"))
            .spawn(move || {
                let _ = svc.jobs.mark_active(&worker_job_id, generation);
                let (state, reason) = match svc.hw_provider.discover(&permit, &p.sources) {
                    Ok(caps) => {
                        if let Ok(mut g) = svc.cached_capabilities.lock() {
                            *g = caps;
                        }
                        (JobState::Complete, "discovery_complete".to_string())
                    }
                    Err(e) => (JobState::Failed, e.message),
                };
                svc.jobs
                    .enter_finalizing(&worker_job_id, generation, &reason);
                let _ = svc
                    .jobs
                    .finish_job(&worker_job_id, generation, state, &reason);
            })
            .map_err(|e| {
                let _ = self.jobs.finish_job(
                    &job_id,
                    generation,
                    JobState::Failed,
                    "thread_spawn_failed",
                );
                CommandError::internal(format!("failed to spawn discovery worker: {e}"))
            })?;

        if let Ok(mut handles) = self.worker_handles.lock() {
            handles.retain(|h| !h.is_finished());
            handles.push(handle);
        }

        Ok(JobAcceptedResult {
            accepted: true,
            job_id: Some(job_id),
        })
    }
}

fn default_native_path_picker(purpose: PathPurpose) -> Result<PathBuf, CommandError> {
    let picked = match purpose {
        PathPurpose::Import => rfd::FileDialog::new()
            .set_title("Select PulseRust Evidence Archive (.zip)")
            .add_filter("PulseRust Evidence ZIP", &["zip"])
            .pick_file(),
        PathPurpose::Restore => rfd::FileDialog::new()
            .set_title("Select PulseRust Catalog Backup (.sqlite)")
            .add_filter("SQLite Backup", &["sqlite"])
            .pick_file(),
        PathPurpose::Export
        | PathPurpose::Offload
        | PathPurpose::Backup
        | PathPurpose::DataRoot => rfd::FileDialog::new()
            .set_title(format!("Select Target Folder for {:?}", purpose))
            .pick_folder(),
    };
    picked.ok_or_else(|| {
        CommandError::new(
            crate::contracts::ErrorCode::Cancelled,
            "path selection cancelled by user",
        )
    })
}

pub fn wait_until_idle(svc: &AppService, timeout_ms: u64) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_millis(timeout_ms) {
        if !svc.jobs.has_any_active_job() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    !svc.jobs.has_any_active_job()
}

/// Ensures path is strictly inside managed root (helper for tests/audits).
pub fn is_within_root(root: &Path, candidate: &Path) -> bool {
    candidate.starts_with(root)
}
