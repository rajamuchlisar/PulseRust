/**
 * Canonical TypeScript DTOs synchronized 1-to-1 with `contracts/commands-v2.json`.
 * Zero `any` in command DTOs (DEFINITION_OF_DONE.md, IPC-001, IPC-003).
 */

export const CONTRACT_VERSION = 2 as const;

export type ErrorCode =
  | "INVALID"
  | "UNAUTHORIZED"
  | "BUSY"
  | "LIMIT"
  | "TIMEOUT"
  | "CANCELLED"
  | "UNSUPPORTED"
  | "DENIED"
  | "DISK_FULL"
  | "CORRUPT"
  | "NOT_FOUND"
  | "CONFLICT"
  | "INTERNAL";

export interface ErrorBody {
  code: ErrorCode;
  message: string;
  retryable: boolean;
}

export interface CommandSuccess<T> {
  request_id: string;
  ok: true;
  result: T;
}

export interface CommandFailure {
  request_id: string;
  ok: false;
  error: ErrorBody;
}

export type CommandResponse<T> = CommandSuccess<T> | CommandFailure;

export type JobKind = "live" | "record" | "historical" | "discovery" | "local";
export type JobState =
  | "idle"
  | "starting"
  | "active"
  | "stopping"
  | "finalizing"
  | "complete"
  | "partial"
  | "failed";

export type SessionMode = "live" | "record";
export type IntervalSeconds = 1 | 5 | 10 | 30;
export type AcquisitionSource =
  | "cpu"
  | "gpu"
  | "memory"
  | "storage"
  | "battery"
  | "thermal"
  | "network"
  | "process"
  | "system_events"
  | "application_events"
  | "etw";

export type DiscoverySource =
  | "cpu"
  | "gpu"
  | "memory"
  | "storage"
  | "battery"
  | "thermal"
  | "network"
  | "process";

export type EventChannel = "System" | "Application" | "Diagnostics";
export type DatasetMode = "record" | "historical" | "import";
export type QueryKind =
  | "reading"
  | "event"
  | "incident"
  | "gap"
  | "dump"
  | "process"
  | "alert"
  | "aggregate";
export type SortOrder = "time_asc" | "time_desc";
export type IncidentStatusValue = "open" | "investigating" | "resolved" | "archived";
export type ThemeMode = "system" | "dark" | "light";
export type LocaleCode = "id" | "en";
export type PathPurpose = "export" | "import" | "offload" | "backup" | "restore" | "data_root";
export type ConfirmAction =
  | "delete_dataset"
  | "delete_archive"
  | "raw_export"
  | "promote"
  | "restore";
export type ExportFormat =
  | "csv"
  | "json"
  | "jsonl"
  | "md"
  | "zip"
  | "txt"
  | "xlsx"
  | "pdf"
  | "sqlite"
  | "parquet";
export type DeleteKind = "dataset" | "archive";

export interface JobStatusResult {
  id: string | null;
  kind: JobKind | null;
  state: JobState;
  remaining_ms: number;
  stop_reason: string | null;
  source_calls: number;
  bytes: number;
  last_commit_ms: number | null;
  gaps: number;
}

export interface JobAcceptedResult {
  accepted: boolean;
  job_id: string | null;
}

export interface DatasetListItem {
  id: string;
  mode: DatasetMode;
  created_ms: number;
  state: string;
  bytes: number;
}

export interface DatasetsListResult {
  items: DatasetListItem[];
  next_cursor: string | null;
}

export interface DatasetQueryItem {
  id: string;
  kind: QueryKind;
  utc_ms: number | null;
  quality: string;
  summary: string;
  detail_ref: string;
}

export interface DatasetQueryResult {
  dataset_id: string;
  next_cursor: string | null;
  items: DatasetQueryItem[];
}

export interface EvidenceGetResult {
  id: string;
  kind: string;
  text: string;
  sha256: string | null;
  redacted: boolean;
}

export interface RevisionResult {
  revision: number;
}

export interface SettingsResult {
  duration_s: number;
  interval_s: IntervalSeconds;
  auto_close: boolean;
  theme: ThemeMode;
  locale: LocaleCode;
  revision: number;
}

export interface StorageResult {
  routine_bytes: number;
  archive_bytes: number;
  support_bytes: number;
  free_bytes: number;
  measured_ms: number | null;
}

export interface PathSelectResult {
  token: string;
  expires_ms: number;
  display_path: string;
}

export interface ConfirmationIssueResult {
  token: string;
  expires_ms: number;
  summary: string;
}

export interface MethodMap {
  status_get: { params: Record<string, never>; result: JobStatusResult };
  session_start: {
    params: {
      mode: SessionMode;
      duration_s: number;
      interval_s: IntervalSeconds;
      sources: AcquisitionSource[];
      auto_close: boolean;
      max_mib: number;
    };
    result: JobAcceptedResult;
  };
  historical_start: {
    params: {
      from_ms: number;
      to_ms: number;
      timeout_s: number;
      max_records: number;
      channels: EventChannel[];
      include_dump_inventory: boolean;
    };
    result: JobAcceptedResult;
  };
  discovery_start: {
    params: { sources: DiscoverySource[] };
    result: JobAcceptedResult;
  };
  job_stop: { params: { job_id: string }; result: JobAcceptedResult };
  datasets_list: {
    params: { cursor: string | null; limit: number };
    result: DatasetsListResult;
  };
  dataset_query: {
    params: {
      dataset_id: string;
      kind: QueryKind;
      from_ms: number;
      to_ms: number;
      cursor: string | null;
      limit: number;
      search: string | null;
      sort: SortOrder;
    };
    result: DatasetQueryResult;
  };
  evidence_get: {
    params: { dataset_id: string; detail_ref: string };
    result: EvidenceGetResult;
  };
  incident_note: {
    params: {
      dataset_id: string;
      incident_id: string;
      body: string;
      expected_revision: number;
    };
    result: RevisionResult;
  };
  incident_status: {
    params: {
      dataset_id: string;
      incident_id: string;
      status: IncidentStatusValue;
      expected_revision: number;
    };
    result: RevisionResult;
  };
  settings_get: { params: Record<string, never>; result: SettingsResult };
  settings_update: {
    params: {
      duration_s: number;
      interval_s: IntervalSeconds;
      auto_close: boolean;
      theme: ThemeMode;
      locale: LocaleCode;
      expected_revision: number;
    };
    result: RevisionResult;
  };
  settings_reset: { params: { expected_revision: number }; result: RevisionResult };
  storage_get: { params: Record<string, never>; result: StorageResult };
  storage_refresh: { params: Record<string, never>; result: JobAcceptedResult };
  maintenance_start: { params: Record<string, never>; result: JobAcceptedResult };
  path_select: { params: { purpose: PathPurpose }; result: PathSelectResult };
  confirmation_issue: {
    params: { action: ConfirmAction; target_id: string };
    result: ConfirmationIssueResult;
  };
  export_start: {
    params: {
      dataset_id: string;
      format: ExportFormat;
      destination_token: string;
      raw: boolean;
      consent_token: string | null;
      from_ms: number;
      to_ms: number;
    };
    result: JobAcceptedResult;
  };
  import_start: { params: { source_token: string }; result: JobAcceptedResult };
  offload_start: {
    params: {
      dataset_id: string;
      archive_id: string | null;
      destination_token: string;
    };
    result: JobAcceptedResult;
  };
  promote_start: {
    params: {
      dataset_id: string;
      incident_id: string;
      confirmation_token: string;
    };
    result: JobAcceptedResult;
  };
  delete_confirmed: {
    params: {
      target_id: string;
      kind: DeleteKind;
      confirmation_token: string;
    };
    result: JobAcceptedResult;
  };
  backup_start: {
    params: { path_token: string; confirmation_token: string | null };
    result: JobAcceptedResult;
  };
  restore_start: {
    params: { path_token: string; confirmation_token: string | null };
    result: JobAcceptedResult;
  };
  recovery_start: { params: { dataset_id: string }; result: JobAcceptedResult };
  analysis_start: {
    params: { dataset_id: string; rule_version: string };
    result: JobAcceptedResult;
  };
  job_get: { params: { job_id: string }; result: JobStatusResult };
  diagnostics_log_export: {
    params: { destination_token: string };
    result: JobAcceptedResult;
  };
}

export type MethodName = keyof MethodMap;

export interface LiveMetricPoint {
  sensor_id: string;
  metric: string;
  unit: string;
  quality: string;
  value: number | null;
  utc_ms: number;
  elapsed_ms: number;
  provider: string;
}

export interface LiveEventSummary {
  id: string;
  channel: string;
  provider: string;
  event_id: number;
  severity: string;
  utc_ms: number;
  summary: string;
}

export interface LiveAlert {
  id: string;
  rule: string;
  severity: string;
  utc_ms: number;
  message: string;
}

export interface LiveSnapshot {
  job_id: string | null;
  state: JobState;
  metrics: Record<string, LiveMetricPoint[]>;
  events: LiveEventSummary[];
  alerts: LiveAlert[];
  evicted_samples: number;
  evicted_events: number;
}

export interface SensorDescriptor {
  sensor_id: string;
  component_id: string;
  metric: string;
  unit: string;
  quality_capability: string;
}

export interface HardwareCapability {
  component_id: string;
  kind: string;
  name: string;
  provider: string;
  provider_version: string;
  status: string;
  attributes_json: string;
  sensors: SensorDescriptor[];
}

export interface AppInfoSnapshot {
  product_name: string;
  version: string;
  arch: string;
  os: string;
  license: string;
  rule_version: string;
  data_root: string;
  interrupted_datasets: string[];
  cached_capabilities: HardwareCapability[];
  live: LiveSnapshot;
}
