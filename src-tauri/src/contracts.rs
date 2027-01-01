//! Canonical PulseRust v2.0 command contracts and policy constants.
//! Mirrors `contracts/policy-v2.json` and `contracts/commands-v2.json`.
//! Requirements: IPC-001, IPC-003, CMD-001, SEC-004, SES-001, BBX-008.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const CONTRACT_VERSION: u32 = 2;
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const RULE_VERSION: &str = "2.0.0";
pub const SCHEMA_VERSION: i64 = 2;

// Policy constants from contracts/policy-v2.json
pub const DURATION_DEFAULT_S: u64 = 1_800;
pub const DURATION_MIN_S: u64 = 60;
pub const DURATION_MAX_S: u64 = 86_400;
pub const ALLOWED_INTERVALS_S: [u64; 4] = [1, 5, 10, 30];
pub const ESSENTIAL_INTERVAL_S: u64 = 1;
pub const ROUTINE_INTERVAL_S: u64 = 5;
pub const NONESSENTIAL_INTERVAL_S: u64 = 30;

pub const SCAN_DEFAULT_LOOKBACK_H: u64 = 24;
pub const SCAN_MAX_LOOKBACK_H: u64 = 720; // 30 days
pub const SCAN_MAX_LOOKBACK_MS: i64 = 30 * 24 * 60 * 60 * 1000;
pub const SCAN_DEFAULT_TIMEOUT_S: u64 = 60;
pub const SCAN_MAX_TIMEOUT_S: u64 = 120;
pub const SCAN_MAX_RECORDS: u32 = 100_000;

pub const DISCOVERY_TIMEOUT_S: u64 = 30;
pub const OFFLINE_QUERY_TIMEOUT_S: u64 = 10;
pub const ORDINARY_JOB_TIMEOUT_S: u64 = 120;
pub const OFFLOAD_TIMEOUT_S: u64 = 1_800;
pub const FINALIZE_TIMEOUT_S: u64 = 5;
pub const FINALIZE_TIMEOUT_MS: u64 = 5_000;

// Storage caps in binary bytes (DATA_RETENTION.md)
pub const MIB: u64 = 1024 * 1024;
pub const TOTAL_CAP_BYTES: u64 = 2048 * MIB;
pub const ROUTINE_CAP_BYTES: u64 = 768 * MIB;
pub const ARCHIVE_CAP_BYTES: u64 = 1024 * MIB;
pub const SUPPORT_CAP_BYTES: u64 = 256 * MIB;
pub const PER_DATASET_CAP_BYTES: u64 = 256 * MIB;
pub const PER_ARCHIVE_CAP_BYTES: u64 = 256 * MIB;
pub const EMERGENCY_RESERVE_BYTES: u64 = 32 * MIB;
pub const FREE_FLOOR_BYTES: u64 = 1024 * MIB;
pub const LOG_CAP_BYTES: u64 = 32 * MIB;
pub const LOG_ROTATE_BYTES: u64 = 4 * MIB;
pub const OFFLOAD_BUFFER_BYTES: usize = 4 * 1024 * 1024;
pub const CATALOG_RECORDS_MAX: usize = 4096;
pub const ROUTINE_TTL_DAYS: i64 = 7;
pub const TEMP_TTL_HOURS: i64 = 24;
pub const PRESSURE_PERCENT: u64 = 80;
pub const CRITICAL_PERCENT: u64 = 95;

// Live RAM & recorder queue limits (BLACK_BOX_ENGINE.md)
pub const LIVE_MAX_SAMPLES_PER_METRIC: usize = 120;
pub const LIVE_MAX_RAM_BYTES: usize = 32 * 1024 * 1024;
pub const LIVE_MAX_EVENTS: usize = 2048;
pub const RECORDER_QUEUE_NORMAL_MAX: usize = 8192;
pub const RECORDER_QUEUE_EVENT_MAX: usize = 2048;
pub const RECORDER_QUEUE_TOTAL_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_NORMALIZED_RECORD_BYTES: usize = 64 * 1024;
pub const MAX_RAW_XML_BYTES: usize = 1024 * 1024;

// IPC contract bounds (IPC_CONTRACT.md)
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const MAX_RESULT_PAGE_BYTES: usize = 1024 * 1024;
pub const MAX_JSON_DEPTH: usize = 32;
pub const MAX_COMMAND_QUEUE: usize = 128;
pub const TOKEN_TTL_MS: i64 = 60_000;
pub const MAX_ERROR_MESSAGE_LEN: usize = 512;
pub const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

// Archive import sandbox bounds (EVIDENCE_FORMAT.md / F-19)
pub const MAX_ARCHIVE_ENTRIES: usize = 10_000;
pub const MAX_ARCHIVE_EXPANDED_BYTES: u64 = 256 * MIB;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    Invalid,
    Unauthorized,
    Busy,
    Limit,
    Timeout,
    Cancelled,
    Unsupported,
    Denied,
    DiskFull,
    Corrupt,
    NotFound,
    Conflict,
    Internal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandResponse {
    pub request_id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
}

impl CommandResponse {
    pub fn success<T: Serialize>(request_id: String, value: T) -> Self {
        match serde_json::to_value(value) {
            Ok(v) => Self {
                request_id,
                ok: true,
                result: Some(v),
                error: None,
            },
            Err(e) => Self::failure(
                request_id,
                ErrorCode::Internal,
                format!("serialization error: {e}"),
                false,
            ),
        }
    }

    pub fn failure(
        request_id: String,
        code: ErrorCode,
        message: impl Into<String>,
        retryable: bool,
    ) -> Self {
        let mut msg = crate::security::redaction::redact_text(&message.into());
        if msg.len() > MAX_ERROR_MESSAGE_LEN {
            msg.truncate(MAX_ERROR_MESSAGE_LEN);
        }
        Self {
            request_id,
            ok: false,
            result: None,
            error: Some(ErrorBody {
                code,
                message: msg,
                retryable,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
}

impl CommandError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: matches!(code, ErrorCode::Busy | ErrorCode::Timeout),
        }
    }

    pub fn invalid(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Invalid, msg)
    }
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unauthorized, msg)
    }
    pub fn busy(msg: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::Busy,
            message: msg.into(),
            retryable: true,
        }
    }
    pub fn limit(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Limit, msg)
    }
    pub fn denied(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Denied, msg)
    }
    pub fn disk_full(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::DiskFull, msg)
    }
    pub fn corrupt(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Corrupt, msg)
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, msg)
    }
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Conflict, msg)
    }
    pub fn unsupported(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unsupported, msg)
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, msg)
    }
}

impl std::fmt::Display for CommandError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for CommandError {}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestEnvelope {
    pub version: u32,
    pub request_id: String,
    pub method: MethodName,
    pub params: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MethodName {
    StatusGet,
    SessionStart,
    HistoricalStart,
    DiscoveryStart,
    JobStop,
    DatasetsList,
    DatasetQuery,
    EvidenceGet,
    IncidentNote,
    IncidentStatus,
    SettingsGet,
    SettingsUpdate,
    SettingsReset,
    StorageGet,
    StorageRefresh,
    MaintenanceStart,
    PathSelect,
    ConfirmationIssue,
    ExportStart,
    ImportStart,
    OffloadStart,
    PromoteStart,
    DeleteConfirmed,
    BackupStart,
    RestoreStart,
    RecoveryStart,
    AnalysisStart,
    JobGet,
    DiagnosticsLogExport,
}

// === Shared Domain Enums ===

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    Live,
    Record,
    Historical,
    Discovery,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Idle,
    Starting,
    Active,
    Stopping,
    Finalizing,
    Complete,
    Partial,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionMode {
    Live,
    Record,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcquisitionSource {
    Cpu,
    Gpu,
    Memory,
    Storage,
    Battery,
    Thermal,
    Network,
    Process,
    SystemEvents,
    ApplicationEvents,
    Etw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySource {
    Cpu,
    Gpu,
    Memory,
    Storage,
    Battery,
    Thermal,
    Network,
    Process,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventChannel {
    System,
    Application,
    Diagnostics,
}

impl EventChannel {
    pub fn as_windows_channel(self) -> &'static str {
        match self {
            EventChannel::System => "System",
            EventChannel::Application => "Application",
            EventChannel::Diagnostics => "Microsoft-Windows-Diagnostics-Performance/Operational",
        }
    }

    pub fn as_label(self) -> &'static str {
        match self {
            EventChannel::System => "System",
            EventChannel::Application => "Application",
            EventChannel::Diagnostics => "Diagnostics",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatasetMode {
    Record,
    Historical,
    Import,
}

impl DatasetMode {
    pub fn as_str(self) -> &'static str {
        match self {
            DatasetMode::Record => "record",
            DatasetMode::Historical => "historical",
            DatasetMode::Import => "import",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self, CommandError> {
        match s {
            "record" => Ok(DatasetMode::Record),
            "historical" => Ok(DatasetMode::Historical),
            "import" => Ok(DatasetMode::Import),
            _ => Err(CommandError::corrupt(format!("invalid dataset mode: {s}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryKind {
    Reading,
    Event,
    Incident,
    Gap,
    Dump,
    Process,
    Alert,
    Aggregate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortOrder {
    TimeAsc,
    TimeDesc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatusValue {
    Open,
    Investigating,
    Resolved,
    Archived,
}

impl IncidentStatusValue {
    pub fn as_str(self) -> &'static str {
        match self {
            IncidentStatusValue::Open => "open",
            IncidentStatusValue::Investigating => "investigating",
            IncidentStatusValue::Resolved => "resolved",
            IncidentStatusValue::Archived => "archived",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    System,
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocaleCode {
    Id,
    En,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathPurpose {
    Export,
    Import,
    Offload,
    Backup,
    Restore,
    DataRoot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfirmAction {
    DeleteDataset,
    DeleteArchive,
    RawExport,
    Promote,
    Restore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Csv,
    Json,
    Jsonl,
    Md,
    Zip,
    Txt,
    Xlsx,
    Pdf,
    Sqlite,
    Parquet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeleteKind {
    Dataset,
    Archive,
}

// === Method Params & Results (strictly matching contracts/commands-v2.json) ===

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyParams {}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobStatusResult {
    pub id: Option<String>,
    pub kind: Option<JobKind>,
    pub state: JobState,
    pub remaining_ms: u64,
    pub stop_reason: Option<String>,
    pub source_calls: u32,
    pub bytes: u32,
    pub last_commit_ms: Option<i64>,
    pub gaps: u32,
}

impl JobStatusResult {
    pub fn idle() -> Self {
        Self {
            id: None,
            kind: None,
            state: JobState::Idle,
            remaining_ms: 0,
            stop_reason: None,
            source_calls: 0,
            bytes: 0,
            last_commit_ms: None,
            gaps: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobAcceptedResult {
    pub accepted: bool,
    pub job_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionStartParams {
    pub mode: SessionMode,
    pub duration_s: u64,
    pub interval_s: u64,
    pub sources: Vec<AcquisitionSource>,
    pub auto_close: bool,
    pub max_mib: u64,
}

impl SessionStartParams {
    pub fn validate(&self) -> Result<(), CommandError> {
        if !(DURATION_MIN_S..=DURATION_MAX_S).contains(&self.duration_s) {
            return Err(CommandError::invalid(format!(
                "duration_s must be integer in {}..={} (got {})",
                DURATION_MIN_S, DURATION_MAX_S, self.duration_s
            )));
        }
        if !ALLOWED_INTERVALS_S.contains(&self.interval_s) {
            return Err(CommandError::invalid(format!(
                "interval_s must be one of {:?} (got {})",
                ALLOWED_INTERVALS_S, self.interval_s
            )));
        }
        if self.sources.is_empty() || self.sources.len() > 12 {
            return Err(CommandError::invalid(
                "sources must be non-empty with at most 12 unique entries",
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for s in &self.sources {
            if !seen.insert(*s) {
                return Err(CommandError::invalid("sources must contain unique entries"));
            }
        }
        if !(16..=256).contains(&self.max_mib) {
            return Err(CommandError::invalid("max_mib must be in 16..=256"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoricalStartParams {
    pub from_ms: i64,
    pub to_ms: i64,
    pub timeout_s: u64,
    pub max_records: u32,
    pub channels: Vec<EventChannel>,
    pub include_dump_inventory: bool,
}

impl HistoricalStartParams {
    pub fn validate(&self) -> Result<(), CommandError> {
        if self.from_ms < 0 || self.to_ms < 0 || self.to_ms > MAX_SAFE_INT {
            return Err(CommandError::invalid("timestamps out of safe range"));
        }
        if self.from_ms >= self.to_ms {
            return Err(CommandError::invalid(
                "from_ms must be strictly less than to_ms",
            ));
        }
        if self.to_ms - self.from_ms > SCAN_MAX_LOOKBACK_MS {
            return Err(CommandError::invalid(
                "historical scan range cannot exceed 30 days",
            ));
        }
        if !(1..=SCAN_MAX_TIMEOUT_S).contains(&self.timeout_s) {
            return Err(CommandError::invalid(format!(
                "timeout_s must be in 1..={SCAN_MAX_TIMEOUT_S}"
            )));
        }
        if !(1..=SCAN_MAX_RECORDS).contains(&self.max_records) {
            return Err(CommandError::invalid(format!(
                "max_records must be in 1..={SCAN_MAX_RECORDS}"
            )));
        }
        if self.channels.is_empty() || self.channels.len() > 3 {
            return Err(CommandError::invalid("channels must be non-empty (max 3)"));
        }
        let mut seen = std::collections::HashSet::new();
        for c in &self.channels {
            if !seen.insert(*c) {
                return Err(CommandError::invalid("channels must be unique"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryStartParams {
    pub sources: Vec<DiscoverySource>,
}

impl DiscoveryStartParams {
    pub fn validate(&self) -> Result<(), CommandError> {
        if self.sources.is_empty() || self.sources.len() > 8 {
            return Err(CommandError::invalid(
                "discovery sources must be 1..=8 unique items",
            ));
        }
        let mut seen = std::collections::HashSet::new();
        for s in &self.sources {
            if !seen.insert(*s) {
                return Err(CommandError::invalid("discovery sources must be unique"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobIdParams {
    pub job_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetsListParams {
    pub cursor: Option<String>,
    pub limit: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetListItem {
    pub id: String,
    pub mode: DatasetMode,
    pub created_ms: i64,
    pub state: String,
    pub bytes: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetsListResult {
    pub items: Vec<DatasetListItem>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetQueryParams {
    pub dataset_id: String,
    pub kind: QueryKind,
    pub from_ms: i64,
    pub to_ms: i64,
    pub cursor: Option<String>,
    pub limit: u32,
    pub search: Option<String>,
    pub sort: SortOrder,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetQueryItem {
    pub id: String,
    pub kind: QueryKind,
    pub utc_ms: Option<i64>,
    pub quality: String,
    pub summary: String,
    pub detail_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatasetQueryResult {
    pub dataset_id: String,
    pub next_cursor: Option<String>,
    pub items: Vec<DatasetQueryItem>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceGetParams {
    pub dataset_id: String,
    pub detail_ref: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceGetResult {
    pub id: String,
    pub kind: String,
    pub text: String,
    pub sha256: Option<String>,
    pub redacted: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentNoteParams {
    pub dataset_id: String,
    pub incident_id: String,
    pub body: String,
    pub expected_revision: u32,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentStatusParams {
    pub dataset_id: String,
    pub incident_id: String,
    pub status: IncidentStatusValue,
    pub expected_revision: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionResult {
    pub revision: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsResult {
    pub duration_s: u64,
    pub interval_s: u64,
    pub auto_close: bool,
    pub theme: ThemeMode,
    pub locale: LocaleCode,
    pub revision: u32,
}

impl Default for SettingsResult {
    fn default() -> Self {
        Self {
            duration_s: DURATION_DEFAULT_S,
            interval_s: 1,
            auto_close: false,
            theme: ThemeMode::Dark,
            locale: LocaleCode::En,
            revision: 1,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsUpdateParams {
    pub duration_s: u64,
    pub interval_s: u64,
    pub auto_close: bool,
    pub theme: ThemeMode,
    pub locale: LocaleCode,
    pub expected_revision: u32,
}

impl SettingsUpdateParams {
    pub fn validate(&self) -> Result<(), CommandError> {
        if !(DURATION_MIN_S..=DURATION_MAX_S).contains(&self.duration_s) {
            return Err(CommandError::invalid("duration_s must be in 60..=86400"));
        }
        if !ALLOWED_INTERVALS_S.contains(&self.interval_s) {
            return Err(CommandError::invalid("interval_s must be 1, 5, 10, or 30"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsResetParams {
    pub expected_revision: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageResult {
    pub routine_bytes: u32,
    pub archive_bytes: u32,
    pub support_bytes: u32,
    pub free_bytes: u64,
    pub measured_ms: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathSelectParams {
    pub purpose: PathPurpose,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathSelectResult {
    pub token: String,
    pub expires_ms: i64,
    pub display_path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmationIssueParams {
    pub action: ConfirmAction,
    pub target_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfirmationIssueResult {
    pub token: String,
    pub expires_ms: i64,
    pub summary: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportStartParams {
    pub dataset_id: String,
    pub format: ExportFormat,
    pub destination_token: String,
    pub raw: bool,
    pub consent_token: Option<String>,
    pub from_ms: i64,
    pub to_ms: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportStartParams {
    pub source_token: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OffloadStartParams {
    pub dataset_id: String,
    pub archive_id: Option<String>,
    pub destination_token: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromoteStartParams {
    pub dataset_id: String,
    pub incident_id: String,
    pub confirmation_token: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteConfirmedParams {
    pub target_id: String,
    pub kind: DeleteKind,
    pub confirmation_token: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupRestoreParams {
    pub path_token: String,
    pub confirmation_token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryStartParams {
    pub dataset_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisStartParams {
    pub dataset_id: String,
    pub rule_version: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticsLogExportParams {
    pub destination_token: String,
}

// === Evidence Manifest v2 (contracts/evidence-manifest-v2.json) ===

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestCoverage {
    pub source: String,
    pub status: String,
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFileEntry {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceManifestV2 {
    pub schema_version: u32,
    pub dataset_id: String,
    pub archive_id: String,
    pub mode: DatasetMode,
    pub classification: String,
    pub redacted: bool,
    pub parent_sha256: Option<String>,
    pub app_version: String,
    pub rule_version: String,
    pub created_ms: i64,
    pub range_from_ms: Option<i64>,
    pub range_to_ms: Option<i64>,
    pub coverage: Vec<ManifestCoverage>,
    pub omissions: Vec<String>,
    pub files: Vec<ManifestFileEntry>,
}

/// Validates raw JSON input before deserialization:
/// - size <= 1 MiB
/// - valid UTF-8
/// - nesting depth <= 32
/// - no duplicate keys in any JSON object
pub fn validate_and_parse_envelope(raw_json: &str) -> Result<RequestEnvelope, CommandError> {
    if raw_json.len() > MAX_REQUEST_BYTES {
        return Err(CommandError::limit("request payload exceeds 1 MiB limit"));
    }
    check_json_depth_and_dup_keys(raw_json)?;
    let env: RequestEnvelope = serde_json::from_str(raw_json)
        .map_err(|e| CommandError::invalid(format!("invalid request envelope: {e}")))?;
    if env.version != CONTRACT_VERSION {
        return Err(CommandError::invalid(format!(
            "unsupported command contract version {}; expected {}",
            env.version, CONTRACT_VERSION
        )));
    }
    if env.request_id.is_empty() || env.request_id.len() > 64 {
        return Err(CommandError::invalid("request_id must be 1..=64 chars"));
    }
    if !env.params.is_object() {
        return Err(CommandError::invalid("params must be a JSON object"));
    }
    Ok(env)
}

/// Lightweight deterministic scanner checking JSON nesting depth <= MAX_JSON_DEPTH
/// and rejecting duplicate keys inside any JSON object (IPC_CONTRACT.md / SEC-004).
pub fn check_json_depth_and_dup_keys(input: &str) -> Result<(), CommandError> {
    use std::collections::HashSet;
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    enum Frame {
        Object {
            keys: HashSet<String>,
            expect_key: bool,
        },
        Array,
    }

    let mut stack: Vec<Frame> = Vec::new();

    fn parse_string(bytes: &[u8], pos: &mut usize) -> Result<String, CommandError> {
        let mut out = String::new();
        *pos += 1; // skip opening '"'
        while *pos < bytes.len() {
            let b = bytes[*pos];
            if b == b'"' {
                *pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                *pos += 1;
                if *pos >= bytes.len() {
                    return Err(CommandError::invalid("unterminated escape in JSON string"));
                }
                let esc = bytes[*pos];
                *pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if *pos + 4 > bytes.len() {
                            return Err(CommandError::invalid("invalid unicode escape"));
                        }
                        let hex_str = std::str::from_utf8(&bytes[*pos..*pos + 4])
                            .map_err(|_| CommandError::invalid("invalid unicode escape"))?;
                        let code = u32::from_str_radix(hex_str, 16)
                            .map_err(|_| CommandError::invalid("invalid hex in unicode escape"))?;
                        out.push(char::from_u32(code).unwrap_or('\u{FFFD}'));
                        *pos += 4;
                    }
                    _ => return Err(CommandError::invalid("invalid escape char")),
                }
            } else {
                // Advance full UTF-8 char
                let rest = std::str::from_utf8(&bytes[*pos..])
                    .map_err(|_| CommandError::invalid("invalid UTF-8"))?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| CommandError::invalid("EOF"))?;
                out.push(ch);
                *pos += ch.len_utf8();
            }
        }
        Err(CommandError::invalid("unterminated JSON string"))
    }

    while i < len {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'{' => {
                if stack.len() >= MAX_JSON_DEPTH {
                    return Err(CommandError::invalid(
                        "JSON nesting exceeds maximum depth 32",
                    ));
                }
                stack.push(Frame::Object {
                    keys: HashSet::new(),
                    expect_key: true,
                });
                i += 1;
            }
            b'[' => {
                if stack.len() >= MAX_JSON_DEPTH {
                    return Err(CommandError::invalid(
                        "JSON nesting exceeds maximum depth 32",
                    ));
                }
                stack.push(Frame::Array);
                i += 1;
            }
            b'}' => {
                match stack.pop() {
                    Some(Frame::Object { .. }) => {}
                    _ => return Err(CommandError::invalid("mismatched '}'")),
                }
                i += 1;
            }
            b']' => {
                match stack.pop() {
                    Some(Frame::Array) => {}
                    _ => return Err(CommandError::invalid("mismatched ']'")),
                }
                i += 1;
            }
            b':' => {
                if let Some(Frame::Object { expect_key, .. }) = stack.last_mut() {
                    *expect_key = false;
                }
                i += 1;
            }
            b',' => {
                if let Some(Frame::Object { expect_key, .. }) = stack.last_mut() {
                    *expect_key = true;
                }
                i += 1;
            }
            b'"' => {
                let s = parse_string(bytes, &mut i)?;
                if let Some(Frame::Object { keys, expect_key }) = stack.last_mut() {
                    if *expect_key {
                        if !keys.insert(s) {
                            return Err(CommandError::invalid(
                                "duplicate JSON object key rejected",
                            ));
                        }
                        *expect_key = false;
                    }
                }
            }
            _ => i += 1,
        }
    }
    Ok(())
}

pub fn validate_id_str(val: &str, name: &str) -> Result<(), CommandError> {
    if val.is_empty() || val.len() > 64 {
        return Err(CommandError::invalid(format!(
            "{name} must be 1..=64 chars"
        )));
    }
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b':')
    {
        return Err(CommandError::invalid(format!(
            "{name} contains disallowed characters"
        )));
    }
    Ok(())
}
