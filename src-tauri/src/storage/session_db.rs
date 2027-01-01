//! Per-dataset SQLite database (`data/sessions/<uuid>/session.sqlite`) implementing `schema/session.sql`.
//! Requirements: DB-001..004, DATA-001..002, BBX-002..005, BBX-012..018, EVT-009..010, INC-019..029, SEC-006, REC-001.

use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::contracts::{
    CommandError, DatasetMode, DatasetQueryItem, DatasetQueryParams, DatasetQueryResult,
    EvidenceGetResult, IncidentStatusValue, QueryKind, SortOrder, APP_VERSION,
    MAX_RESULT_PAGE_BYTES, RULE_VERSION, SCHEMA_VERSION,
};
use crate::security::redaction::redact_text;

pub const SESSION_SQL: &str = include_str!("../../../schema/session.sql");

#[derive(Debug, Clone)]
pub struct SensorReadingRow {
    pub session_id: String,
    pub sensor_id: String,
    pub seq: i64,
    pub utc_ms: i64,
    pub elapsed_ms: i64,
    pub ingested_ms: i64,
    pub offset_min: Option<i32>,
    pub interval_ms: i64,
    pub clock_confidence: String,
    pub quality: String,
    pub value: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct WindowsEventRow {
    pub id: String,
    pub boot_id: Option<String>,
    pub channel: String,
    pub generation: String,
    pub record_id: Option<i64>,
    pub occurrence_token: String,
    pub provider: String,
    pub provider_guid: Option<String>,
    pub event_id: i64,
    pub version: Option<i64>,
    pub level: Option<i64>,
    pub severity: String,
    pub occurred_ms: Option<i64>,
    pub logged_ms: Option<i64>,
    pub acquired_ms: i64,
    pub offset_min: Option<i32>,
    pub clock_confidence: String,
    pub raw_xml: Option<String>,
    pub raw_sha256: Option<String>,
    pub message: Option<String>,
    pub message_status: String,
}

#[derive(Debug, Clone)]
pub struct GapRow {
    pub id: String,
    pub source: String,
    pub from_ms: i64,
    pub to_ms: Option<i64>,
    pub reason: String,
    pub lost_count: Option<i64>,
    pub confidence: String,
}

#[derive(Debug, Clone)]
pub struct DumpInventoryRow {
    pub id: String,
    pub incident_id: Option<String>,
    pub kind: String,
    pub path_redactable: Option<String>,
    pub observed_ms: i64,
    pub modified_ms: Option<i64>,
    pub size_bytes: Option<i64>,
    pub status: String,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IncidentRow {
    pub id: String,
    pub boot_id: Option<String>,
    pub rule_version: String,
    pub signature: String,
    pub severity: String,
    pub occurred_ms: Option<i64>,
    pub status: String,
    pub revision: i64,
    pub facts_json: String,
    pub hypotheses_json: String,
    pub gaps_json: String,
    pub linked_event_ids: Vec<(String, String)>,
}

pub struct SessionDb {
    path: PathBuf,
    conn: Connection,
}

impl SessionDb {
    /// Creates a brand new dataset database strictly initializing `schema/session.sql`.
    pub fn create(
        db_path: &Path,
        dataset_id: &str,
        device_id: &str,
        mode: DatasetMode,
        created_ms: i64,
    ) -> Result<Self, CommandError> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| CommandError::internal(format!("create session dir: {e}")))?;
        }
        let conn = Self::connect_raw(db_path, false)?;
        conn.execute_batch(SESSION_SQL)
            .map_err(|e| CommandError::corrupt(format!("session DDL failed: {e}")))?;
        let status = match mode {
            DatasetMode::Import => "imported",
            _ => "active",
        };
        conn.execute(
            "INSERT INTO dataset_meta(id, device_id, mode, created_ms, app_version, schema_version, rule_version, status) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                dataset_id,
                device_id,
                mode.as_str(),
                created_ms,
                APP_VERSION,
                SCHEMA_VERSION,
                RULE_VERSION,
                status,
            ],
        )
        .map_err(|e| CommandError::internal(format!("insert dataset_meta: {e}")))?;
        Ok(Self {
            path: db_path.to_path_buf(),
            conn,
        })
    }

    /// Opens an existing dataset database and validates its `dataset_meta` identity matches `expected_dataset_id`
    /// and `expected_mode` (DATABASE_INVARIANTS.md).
    pub fn open_verified(
        db_path: &Path,
        expected_dataset_id: &str,
        expected_mode: DatasetMode,
        read_only: bool,
    ) -> Result<Self, CommandError> {
        if !db_path.exists() {
            return Err(CommandError::not_found("session database file not found"));
        }
        crate::security::acl::reject_reparse_or_symlink(db_path)?;
        let conn = Self::connect_raw(db_path, read_only)?;
        let (meta_id, meta_mode, schema_ver): (String, String, i64) = conn
            .query_row(
                "SELECT id, mode, schema_version FROM dataset_meta LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| CommandError::corrupt(format!("invalid dataset_meta: {e}")))?;

        if meta_id != expected_dataset_id
            || meta_mode != expected_mode.as_str()
            || schema_ver != SCHEMA_VERSION
        {
            return Err(CommandError::corrupt(
                "dataset identity/mode/schema mismatch between catalog and session DB",
            ));
        }
        Ok(Self {
            path: db_path.to_path_buf(),
            conn,
        })
    }

    fn connect_raw(path: &Path, read_only: bool) -> Result<Connection, CommandError> {
        let flags = if read_only {
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
        } else {
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX
        };
        let conn = Connection::open_with_flags(path, flags)
            .map_err(|e| CommandError::internal(format!("open session db failed: {e}")))?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| CommandError::internal(e.to_string()))?;
        if !read_only {
            conn.pragma_update(None, "journal_mode", "WAL")
                .map_err(|e| CommandError::internal(e.to_string()))?;
            conn.pragma_update(None, "synchronous", "FULL")
                .map_err(|e| CommandError::internal(e.to_string()))?;
        }
        conn.busy_timeout(std::time::Duration::from_secs(3))
            .map_err(|e| CommandError::internal(e.to_string()))?;
        Ok(conn)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn insert_boot(
        &self,
        boot_id: &str,
        boot_ms: Option<i64>,
        confidence: &str,
        identity_source: &str,
    ) -> Result<(), CommandError> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO boots(id, boot_ms, confidence, identity_source) VALUES(?1,?2,?3,?4)",
                params![boot_id, boot_ms, confidence, identity_source],
            )
            .map_err(|e| CommandError::internal(format!("insert boot: {e}")))?;
        Ok(())
    }

    pub fn start_session_row(
        &self,
        session_id: &str,
        dataset_id: &str,
        boot_id: Option<&str>,
        started_ms: i64,
        duration_s: u64,
    ) -> Result<(), CommandError> {
        self.conn
            .execute(
                "INSERT INTO sessions(id, dataset_id, boot_id, started_ms, duration_s, ended_ms, stop_reason, clean) VALUES(?1,?2,?3,?4,?5,NULL,NULL,NULL)",
                params![session_id, dataset_id, boot_id, started_ms, duration_s as i64],
            )
            .map_err(|e| CommandError::invalid(format!("insert session rejected: {e}")))?;
        Ok(())
    }

    pub fn finish_session_row(
        &self,
        session_id: &str,
        ended_ms: i64,
        stop_reason: &str,
        clean: bool,
        dataset_status: &str,
    ) -> Result<(), CommandError> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.execute(
            "UPDATE sessions SET ended_ms = ?1, stop_reason = ?2, clean = ?3 WHERE id = ?4",
            params![ended_ms, stop_reason, if clean { 1 } else { 0 }, session_id],
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.execute(
            "UPDATE dataset_meta SET status = ?1",
            params![dataset_status],
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.commit()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        Ok(())
    }

    pub fn set_dataset_status(&self, status: &str) -> Result<(), CommandError> {
        self.conn
            .execute("UPDATE dataset_meta SET status = ?1", params![status])
            .map_err(|e| CommandError::internal(e.to_string()))?;
        Ok(())
    }

    pub fn upsert_component(
        &self,
        id: &str,
        kind: &str,
        provider: &str,
        provider_version: &str,
        attributes_json: &str,
    ) -> Result<(), CommandError> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO components(id, kind, provider, provider_version, attributes_json) VALUES(?1,?2,?3,?4,?5)",
                params![id, kind, provider, provider_version, attributes_json],
            )
            .map_err(|e| CommandError::internal(format!("upsert component: {e}")))?;
        Ok(())
    }

    pub fn upsert_sensor(
        &self,
        id: &str,
        component_id: &str,
        metric: &str,
        unit: &str,
        quality_capability: &str,
    ) -> Result<(), CommandError> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO sensors(id, component_id, metric, unit, quality_capability) VALUES(?1,?2,?3,?4,?5)",
                params![id, component_id, metric, unit, quality_capability],
            )
            .map_err(|e| CommandError::internal(format!("upsert sensor: {e}")))?;
        Ok(())
    }

    /// Inserts a batch of sensor readings + updates 10-second aggregate buckets in a single transaction.
    /// Rejects non-finite floats, `quality='valid'` with NULL value, and out-of-deadline elapsed_ms
    /// (DATABASE_INVARIANTS.md, BBX-002, PERF-002).
    pub fn insert_readings_batch(&self, rows: &[SensorReadingRow]) -> Result<usize, CommandError> {
        if rows.is_empty() {
            return Ok(0);
        }
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        let mut inserted = 0usize;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO readings(session_id, sensor_id, seq, utc_ms, elapsed_ms, ingested_ms, offset_min, interval_ms, clock_confidence, quality, value) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                )
                .map_err(|e| CommandError::internal(e.to_string()))?;
            let mut agg_stmt = tx
                .prepare(
                    "INSERT INTO aggregates(session_id, sensor_id, bucket_ms, width_ms, n, expected_n, min_value, max_value, sum_value) VALUES(?1,?2,?3,10000,1,?4,?5,?5,?5)
                     ON CONFLICT(session_id, sensor_id, bucket_ms, width_ms) DO UPDATE SET
                       n = aggregates.n + 1,
                       expected_n = MAX(aggregates.expected_n, aggregates.n + 1),
                       min_value = CASE WHEN excluded.min_value IS NULL THEN aggregates.min_value WHEN aggregates.min_value IS NULL THEN excluded.min_value ELSE MIN(aggregates.min_value, excluded.min_value) END,
                       max_value = CASE WHEN excluded.max_value IS NULL THEN aggregates.max_value WHEN aggregates.max_value IS NULL THEN excluded.max_value ELSE MAX(aggregates.max_value, excluded.max_value) END,
                       sum_value = CASE WHEN excluded.sum_value IS NULL THEN aggregates.sum_value ELSE COALESCE(aggregates.sum_value, 0.0) + excluded.sum_value END",
                )
                .map_err(|e| CommandError::internal(e.to_string()))?;

            for r in rows {
                if let Some(v) = r.value {
                    if !v.is_finite() {
                        return Err(CommandError::invalid("non-finite sensor value rejected"));
                    }
                }
                if r.quality == "valid" && r.value.is_none() {
                    return Err(CommandError::invalid(
                        "valid reading must have non-null value",
                    ));
                }
                if r.elapsed_ms < 0 {
                    return Err(CommandError::invalid("elapsed_ms must be non-negative"));
                }
                stmt.execute(params![
                    r.session_id,
                    r.sensor_id,
                    r.seq,
                    r.utc_ms,
                    r.elapsed_ms,
                    r.ingested_ms,
                    r.offset_min,
                    r.interval_ms,
                    r.clock_confidence,
                    r.quality,
                    r.value,
                ])
                .map_err(|e| CommandError::invalid(format!("insert reading failed: {e}")))?;

                if r.quality == "valid" {
                    let bucket_ms = (r.utc_ms / 10_000) * 10_000;
                    let expected_n = (10_000 / r.interval_ms.max(1000)).max(1);
                    agg_stmt
                        .execute(params![
                            r.session_id,
                            r.sensor_id,
                            bucket_ms,
                            expected_n,
                            r.value,
                        ])
                        .map_err(|e| CommandError::internal(format!("update aggregate: {e}")))?;
                }
                inserted += 1;
            }
        }
        tx.commit()
            .map_err(|e| CommandError::internal(format!("commit readings batch: {e}")))?;
        Ok(inserted)
    }

    /// Inserts a Windows event AND advances the contiguous channel bookmark inside the EXACT SAME
    /// SQLite transaction (EVT-009, BBX-003, F-13). If `inject_tx_failure` is true (testing fault),
    /// rolls back both so neither the event nor the bookmark advances.
    pub fn insert_event_with_bookmark(
        &self,
        ev: &WindowsEventRow,
        bookmark_xml: Option<&str>,
        inject_tx_failure: bool,
    ) -> Result<bool, CommandError> {
        // Verify raw XML & SHA-256 consistency at runtime (DATABASE_INVARIANTS.md)
        let computed_sha = ev
            .raw_xml
            .as_ref()
            .map(|xml| hex::encode(Sha256::digest(xml.as_bytes())));
        if let (Some(given), Some(calc)) = (&ev.raw_sha256, &computed_sha) {
            if given != calc {
                return Err(CommandError::corrupt(
                    "event raw_xml SHA-256 mismatch at insert",
                ));
            }
        }
        let sha_to_store = ev.raw_sha256.clone().or(computed_sha);

        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| CommandError::internal(e.to_string()))?;

        let changes = tx
            .execute(
                "INSERT OR IGNORE INTO windows_events(id, boot_id, channel, generation, record_id, occurrence_token, provider, provider_guid, event_id, version, level, severity, occurred_ms, logged_ms, acquired_ms, offset_min, clock_confidence, raw_xml, raw_sha256, message, message_status) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)",
                params![
                    ev.id,
                    ev.boot_id,
                    ev.channel,
                    ev.generation,
                    ev.record_id,
                    ev.occurrence_token,
                    ev.provider,
                    ev.provider_guid,
                    ev.event_id,
                    ev.version,
                    ev.level,
                    ev.severity,
                    ev.occurred_ms,
                    ev.logged_ms,
                    ev.acquired_ms,
                    ev.offset_min,
                    ev.clock_confidence,
                    ev.raw_xml,
                    sha_to_store,
                    ev.message,
                    ev.message_status,
                ],
            )
            .map_err(|e| CommandError::internal(format!("insert event: {e}")))?;

        if inject_tx_failure {
            // Explicit rollback fault injection for F-13 verification
            let _ = tx.rollback();
            return Err(CommandError::internal(
                "injected transaction failure before bookmark commit",
            ));
        }

        if let Some(bm) = bookmark_xml {
            if changes > 0 {
                tx.execute(
                    "INSERT INTO bookmarks(channel, generation, bookmark_xml, last_event, updated_ms) VALUES(?1,?2,?3,?4,?5)
                     ON CONFLICT(channel, generation) DO UPDATE SET bookmark_xml = excluded.bookmark_xml, last_event = excluded.last_event, updated_ms = excluded.updated_ms",
                    params![ev.channel, ev.generation, bm, ev.id, ev.acquired_ms],
                )
                .map_err(|e| CommandError::internal(format!("upsert bookmark: {e}")))?;
            }
        }

        tx.commit()
            .map_err(|e| CommandError::internal(format!("commit event+bookmark: {e}")))?;
        Ok(changes > 0)
    }

    pub fn insert_gap(&self, gap: &GapRow) -> Result<(), CommandError> {
        self.conn
            .execute(
                "INSERT INTO gaps(id, source, from_ms, to_ms, reason, lost_count, confidence) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![
                    gap.id,
                    gap.source,
                    gap.from_ms,
                    gap.to_ms,
                    gap.reason,
                    gap.lost_count,
                    gap.confidence,
                ],
            )
            .map_err(|e| CommandError::internal(format!("insert gap: {e}")))?;
        Ok(())
    }

    pub fn insert_heartbeat(
        &self,
        session_id: &str,
        seq: i64,
        utc_ms: i64,
        last_commit_ms: Option<i64>,
        health_json: &str,
    ) -> Result<(), CommandError> {
        self.conn
            .execute(
                "INSERT INTO heartbeat(session_id, seq, utc_ms, last_commit_ms, health_json) VALUES(?1,?2,?3,?4,?5)",
                params![session_id, seq, utc_ms, last_commit_ms, health_json],
            )
            .map_err(|e| CommandError::internal(format!("insert heartbeat: {e}")))?;
        Ok(())
    }

    pub fn insert_dump_inventory(&self, row: &DumpInventoryRow) -> Result<(), CommandError> {
        self.conn
            .execute(
                "INSERT INTO dump_inventory(id, incident_id, kind, path_redactable, observed_ms, modified_ms, size_bytes, status, sha256) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                params![
                    row.id,
                    row.incident_id,
                    row.kind,
                    row.path_redactable,
                    row.observed_ms,
                    row.modified_ms,
                    row.size_bytes,
                    row.status,
                    row.sha256,
                ],
            )
            .map_err(|e| CommandError::internal(format!("insert dump_inventory: {e}")))?;
        Ok(())
    }

    pub fn insert_process_event(
        &self,
        id: &str,
        pid: i64,
        process_start_ms: Option<i64>,
        occurred_ms: i64,
        kind: &str,
        payload_json: &str,
    ) -> Result<(), CommandError> {
        self.conn
            .execute(
                "INSERT INTO process_events(id, pid, process_start_ms, occurred_ms, kind, payload_json) VALUES(?1,?2,?3,?4,?5,?6)",
                params![id, pid, process_start_ms, occurred_ms, kind, payload_json],
            )
            .map_err(|e| CommandError::internal(format!("insert process_event: {e}")))?;
        Ok(())
    }

    pub fn insert_alert(
        &self,
        id: &str,
        stamp_ms: i64,
        severity: &str,
        rule_version: &str,
        details_json: &str,
    ) -> Result<(), CommandError> {
        self.conn
            .execute(
                "INSERT INTO alerts(id, stamp_ms, severity, rule_version, details_json) VALUES(?1,?2,?3,?4,?5)",
                params![id, stamp_ms, severity, rule_version, details_json],
            )
            .map_err(|e| CommandError::internal(format!("insert alert: {e}")))?;
        Ok(())
    }

    /// Idempotently inserts an incident by `(rule_version, signature, revision)` and links events (INC-019).
    pub fn insert_incident_idempotent(&self, inc: &IncidentRow) -> Result<bool, CommandError> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO incidents(id, boot_id, rule_version, signature, severity, occurred_ms, status, revision, facts_json, hypotheses_json, gaps_json) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
                params![
                    inc.id,
                    inc.boot_id,
                    inc.rule_version,
                    inc.signature,
                    inc.severity,
                    inc.occurred_ms,
                    inc.status,
                    inc.revision,
                    inc.facts_json,
                    inc.hypotheses_json,
                    inc.gaps_json,
                ],
            )
            .map_err(|e| CommandError::internal(format!("insert incident: {e}")))?;
        if inserted > 0 {
            for (ev_id, reason) in &inc.linked_event_ids {
                let _ = tx.execute(
                    "INSERT OR IGNORE INTO incident_links(incident_id, event_id, reason) VALUES(?1,?2,?3)",
                    params![inc.id, ev_id, reason],
                );
            }
        }
        tx.commit()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        Ok(inserted > 0)
    }

    pub fn add_incident_note(
        &self,
        incident_id: &str,
        body: &str,
        expected_revision: u32,
        now_ms: i64,
    ) -> Result<u32, CommandError> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT revision FROM incidents WHERE id = ?1",
                params![incident_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        if exists.is_none() {
            return Err(CommandError::not_found("incident not found"));
        }
        let max_note_rev: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(revision), 0) FROM incident_notes WHERE incident_id = ?1",
                params![incident_id],
                |r| r.get(0),
            )
            .map_err(|e| CommandError::internal(e.to_string()))?;
        if max_note_rev as u32 != expected_revision {
            return Err(CommandError::conflict(format!(
                "incident note revision conflict: expected {}, actual {}",
                expected_revision, max_note_rev
            )));
        }
        let next_rev = (max_note_rev + 1) as u32;
        tx.execute(
            "INSERT INTO incident_notes(incident_id, revision, utc_ms, body) VALUES(?1,?2,?3,?4)",
            params![incident_id, next_rev as i64, now_ms, body],
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.commit()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        Ok(next_rev)
    }

    pub fn update_incident_status(
        &self,
        incident_id: &str,
        status: IncidentStatusValue,
        expected_revision: u32,
    ) -> Result<u32, CommandError> {
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        let cur_rev: Option<i64> = tx
            .query_row(
                "SELECT revision FROM incidents WHERE id = ?1",
                params![incident_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        let cur_rev = cur_rev.ok_or_else(|| CommandError::not_found("incident not found"))?;
        if cur_rev as u32 != expected_revision {
            return Err(CommandError::conflict(format!(
                "incident status revision conflict: expected {}, actual {}",
                expected_revision, cur_rev
            )));
        }
        let next_rev = (cur_rev + 1) as u32;
        tx.execute(
            "UPDATE incidents SET status = ?1, revision = ?2 WHERE id = ?3",
            params![status.as_str(), next_rev as i64, incident_id],
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.commit()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        Ok(next_rev)
    }

    /// Loads all events in the dataset (for offline deterministic rule analysis & export).
    pub fn load_all_events(&self) -> Result<Vec<WindowsEventRow>, CommandError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, boot_id, channel, generation, record_id, occurrence_token, provider, provider_guid, event_id, version, level, severity, occurred_ms, logged_ms, acquired_ms, offset_min, clock_confidence, raw_xml, raw_sha256, message, message_status FROM windows_events ORDER BY COALESCE(occurred_ms, logged_ms, acquired_ms) ASC, id ASC",
            )
            .map_err(|e| CommandError::internal(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(WindowsEventRow {
                    id: r.get(0)?,
                    boot_id: r.get(1)?,
                    channel: r.get(2)?,
                    generation: r.get(3)?,
                    record_id: r.get(4)?,
                    occurrence_token: r.get(5)?,
                    provider: r.get(6)?,
                    provider_guid: r.get(7)?,
                    event_id: r.get(8)?,
                    version: r.get(9)?,
                    level: r.get(10)?,
                    severity: r.get(11)?,
                    occurred_ms: r.get(12)?,
                    logged_ms: r.get(13)?,
                    acquired_ms: r.get(14)?,
                    offset_min: r.get(15)?,
                    clock_confidence: r.get(16)?,
                    raw_xml: r.get(17)?,
                    raw_sha256: r.get(18)?,
                    message: r.get(19)?,
                    message_status: r.get(20)?,
                })
            })
            .map_err(|e| CommandError::internal(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CommandError::internal(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn load_all_dumps(&self) -> Result<Vec<DumpInventoryRow>, CommandError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, incident_id, kind, path_redactable, observed_ms, modified_ms, size_bytes, status, sha256 FROM dump_inventory ORDER BY observed_ms ASC",
            )
            .map_err(|e| CommandError::internal(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(DumpInventoryRow {
                    id: r.get(0)?,
                    incident_id: r.get(1)?,
                    kind: r.get(2)?,
                    path_redactable: r.get(3)?,
                    observed_ms: r.get(4)?,
                    modified_ms: r.get(5)?,
                    size_bytes: r.get(6)?,
                    status: r.get(7)?,
                    sha256: r.get(8)?,
                })
            })
            .map_err(|e| CommandError::internal(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CommandError::internal(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn has_sensor_readings(&self) -> Result<bool, CommandError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM readings", [], |r| r.get(0))
            .map_err(|e| CommandError::internal(e.to_string()))?;
        Ok(count > 0)
    }

    /// Bounded, parameterized, sort-allowlisted offline dataset query (DB-002, SEC-006, DATA-002).
    /// Enforces `<= 1 MiB` result page budget by trimming items and returning next_cursor rather than truncating items.
    pub fn query_offline(
        &self,
        p: &DatasetQueryParams,
    ) -> Result<DatasetQueryResult, CommandError> {
        if p.from_ms < 0 || p.to_ms < p.from_ms {
            return Err(CommandError::invalid("invalid time range [from_ms, to_ms)"));
        }
        let limit = p.limit.clamp(1, 1000) as usize;
        let offset: usize = match p.cursor.as_deref() {
            Some(c) => c
                .strip_prefix("q:")
                .and_then(|n| n.parse::<usize>().ok())
                .ok_or_else(|| CommandError::invalid("invalid query cursor"))?,
            None => 0,
        };
        let order = match p.sort {
            SortOrder::TimeAsc => "ASC",
            SortOrder::TimeDesc => "DESC",
        };
        let search_like = p.search.as_ref().map(|s| format!("%{}%", s.to_lowercase()));

        let mut items: Vec<DatasetQueryItem> = Vec::new();
        let fetch_limit = (limit + 1) as i64;

        match p.kind {
            QueryKind::Reading => {
                let sql = format!(
                    "SELECT r.id, r.utc_ms, r.quality, s.metric, s.unit, r.value, r.sensor_id
                     FROM readings r JOIN sensors s ON s.id = r.sensor_id
                     WHERE r.utc_ms >= ?1 AND r.utc_ms < ?2
                       AND (?3 IS NULL OR LOWER(s.metric) LIKE ?3 OR LOWER(r.sensor_id) LIKE ?3)
                     ORDER BY r.utc_ms {order}, r.id {order}
                     LIMIT ?4 OFFSET ?5"
                );
                let mut stmt = self
                    .conn
                    .prepare(&sql)
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                let rows = stmt
                    .query_map(
                        params![p.from_ms, p.to_ms, search_like, fetch_limit, offset as i64],
                        |r| {
                            let id: i64 = r.get(0)?;
                            let utc_ms: i64 = r.get(1)?;
                            let quality: String = r.get(2)?;
                            let metric: String = r.get(3)?;
                            let unit: String = r.get(4)?;
                            let val: Option<f64> = r.get(5)?;
                            let sensor_id: String = r.get(6)?;
                            let val_s = val
                                .map(|v| format!("{v:.2} {unit}"))
                                .unwrap_or_else(|| quality.clone());
                            Ok(DatasetQueryItem {
                                id: format!("rd_{id}"),
                                kind: QueryKind::Reading,
                                utc_ms: Some(utc_ms),
                                quality,
                                summary: format!("{sensor_id} | {metric}: {val_s}"),
                                detail_ref: format!("reading:{id}"),
                            })
                        },
                    )
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                for r in rows {
                    items.push(r.map_err(|e| CommandError::internal(e.to_string()))?);
                }
            }
            QueryKind::Event => {
                let sql = format!(
                    "SELECT id, COALESCE(occurred_ms, logged_ms, acquired_ms) AS ts, severity, channel, provider, event_id, COALESCE(message, message_status)
                     FROM windows_events
                     WHERE COALESCE(occurred_ms, logged_ms, acquired_ms) >= ?1 AND COALESCE(occurred_ms, logged_ms, acquired_ms) < ?2
                       AND (?3 IS NULL OR LOWER(provider) LIKE ?3 OR LOWER(channel) LIKE ?3 OR LOWER(COALESCE(message,'')) LIKE ?3 OR CAST(event_id AS TEXT) LIKE ?3)
                     ORDER BY ts {order}, id {order}
                     LIMIT ?4 OFFSET ?5"
                );
                let mut stmt = self
                    .conn
                    .prepare(&sql)
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                let rows = stmt
                    .query_map(
                        params![p.from_ms, p.to_ms, search_like, fetch_limit, offset as i64],
                        |r| {
                            let id: String = r.get(0)?;
                            let ts: i64 = r.get(1)?;
                            let sev: String = r.get(2)?;
                            let ch: String = r.get(3)?;
                            let prov: String = r.get(4)?;
                            let eid: i64 = r.get(5)?;
                            let msg: String = r.get(6)?;
                            let mut summary = redact_text(&format!("[{ch}] {prov} #{eid}: {msg}"));
                            if summary.len() > 2000 {
                                summary.truncate(2000);
                            }
                            Ok(DatasetQueryItem {
                                id: id.clone(),
                                kind: QueryKind::Event,
                                utc_ms: Some(ts),
                                quality: sev,
                                summary,
                                detail_ref: format!("event:{id}"),
                            })
                        },
                    )
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                for r in rows {
                    items.push(r.map_err(|e| CommandError::internal(e.to_string()))?);
                }
            }
            QueryKind::Incident => {
                let sql = format!(
                    "SELECT id, occurred_ms, severity, signature, status, revision
                     FROM incidents
                     WHERE (occurred_ms IS NULL OR (occurred_ms >= ?1 AND occurred_ms < ?2))
                       AND (?3 IS NULL OR LOWER(signature) LIKE ?3 OR LOWER(facts_json) LIKE ?3)
                     ORDER BY COALESCE(occurred_ms, 0) {order}, id {order}
                     LIMIT ?4 OFFSET ?5"
                );
                let mut stmt = self
                    .conn
                    .prepare(&sql)
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                let rows = stmt
                    .query_map(
                        params![p.from_ms, p.to_ms, search_like, fetch_limit, offset as i64],
                        |r| {
                            let id: String = r.get(0)?;
                            let ts: Option<i64> = r.get(1)?;
                            let sev: String = r.get(2)?;
                            let sig: String = r.get(3)?;
                            let st: String = r.get(4)?;
                            let rev: i64 = r.get(5)?;
                            Ok(DatasetQueryItem {
                                id: id.clone(),
                                kind: QueryKind::Incident,
                                utc_ms: ts,
                                quality: sev,
                                summary: format!("{sig} (status={st}, rev={rev})"),
                                detail_ref: format!("incident:{id}"),
                            })
                        },
                    )
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                for r in rows {
                    items.push(r.map_err(|e| CommandError::internal(e.to_string()))?);
                }
            }
            QueryKind::Gap => {
                let sql = format!(
                    "SELECT id, from_ms, confidence, source, reason, lost_count
                     FROM gaps
                     WHERE from_ms >= ?1 AND from_ms < ?2
                       AND (?3 IS NULL OR LOWER(source) LIKE ?3 OR LOWER(reason) LIKE ?3)
                     ORDER BY from_ms {order}, id {order}
                     LIMIT ?4 OFFSET ?5"
                );
                let mut stmt = self
                    .conn
                    .prepare(&sql)
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                let rows = stmt
                    .query_map(
                        params![p.from_ms, p.to_ms, search_like, fetch_limit, offset as i64],
                        |r| {
                            let id: String = r.get(0)?;
                            let ts: i64 = r.get(1)?;
                            let conf: String = r.get(2)?;
                            let src: String = r.get(3)?;
                            let reason: String = r.get(4)?;
                            let lost: Option<i64> = r.get(5)?;
                            Ok(DatasetQueryItem {
                                id: id.clone(),
                                kind: QueryKind::Gap,
                                utc_ms: Some(ts),
                                quality: conf,
                                summary: format!("{src}: {reason} (lost={:?})", lost),
                                detail_ref: format!("gap:{id}"),
                            })
                        },
                    )
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                for r in rows {
                    items.push(r.map_err(|e| CommandError::internal(e.to_string()))?);
                }
            }
            QueryKind::Dump => {
                let sql = format!(
                    "SELECT id, observed_ms, status, kind, size_bytes
                     FROM dump_inventory
                     WHERE observed_ms >= ?1 AND observed_ms < ?2
                       AND (?3 IS NULL OR LOWER(kind) LIKE ?3 OR LOWER(status) LIKE ?3)
                     ORDER BY observed_ms {order}, id {order}
                     LIMIT ?4 OFFSET ?5"
                );
                let mut stmt = self
                    .conn
                    .prepare(&sql)
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                let rows = stmt
                    .query_map(
                        params![p.from_ms, p.to_ms, search_like, fetch_limit, offset as i64],
                        |r| {
                            let id: String = r.get(0)?;
                            let ts: i64 = r.get(1)?;
                            let st: String = r.get(2)?;
                            let kind: String = r.get(3)?;
                            let sz: Option<i64> = r.get(4)?;
                            Ok(DatasetQueryItem {
                                id: id.clone(),
                                kind: QueryKind::Dump,
                                utc_ms: Some(ts),
                                quality: st.clone(),
                                summary: format!("{kind}: {st} (bytes={:?})", sz),
                                detail_ref: format!("dump:{id}"),
                            })
                        },
                    )
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                for r in rows {
                    items.push(r.map_err(|e| CommandError::internal(e.to_string()))?);
                }
            }
            QueryKind::Process => {
                let sql = format!(
                    "SELECT id, occurred_ms, kind, pid, payload_json
                     FROM process_events
                     WHERE occurred_ms >= ?1 AND occurred_ms < ?2
                       AND (?3 IS NULL OR LOWER(payload_json) LIKE ?3)
                     ORDER BY occurred_ms {order}, id {order}
                     LIMIT ?4 OFFSET ?5"
                );
                let mut stmt = self
                    .conn
                    .prepare(&sql)
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                let rows = stmt
                    .query_map(
                        params![p.from_ms, p.to_ms, search_like, fetch_limit, offset as i64],
                        |r| {
                            let id: String = r.get(0)?;
                            let ts: i64 = r.get(1)?;
                            let kind: String = r.get(2)?;
                            let pid: i64 = r.get(3)?;
                            let payload: String = r.get(4)?;
                            Ok(DatasetQueryItem {
                                id: id.clone(),
                                kind: QueryKind::Process,
                                utc_ms: Some(ts),
                                quality: kind,
                                summary: redact_text(&format!("PID {pid}: {payload}")),
                                detail_ref: format!("process:{id}"),
                            })
                        },
                    )
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                for r in rows {
                    items.push(r.map_err(|e| CommandError::internal(e.to_string()))?);
                }
            }
            QueryKind::Alert => {
                let sql = format!(
                    "SELECT id, stamp_ms, severity, details_json
                     FROM alerts
                     WHERE stamp_ms >= ?1 AND stamp_ms < ?2
                       AND (?3 IS NULL OR LOWER(details_json) LIKE ?3)
                     ORDER BY stamp_ms {order}, id {order}
                     LIMIT ?4 OFFSET ?5"
                );
                let mut stmt = self
                    .conn
                    .prepare(&sql)
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                let rows = stmt
                    .query_map(
                        params![p.from_ms, p.to_ms, search_like, fetch_limit, offset as i64],
                        |r| {
                            let id: String = r.get(0)?;
                            let ts: i64 = r.get(1)?;
                            let sev: String = r.get(2)?;
                            let details: String = r.get(3)?;
                            Ok(DatasetQueryItem {
                                id: id.clone(),
                                kind: QueryKind::Alert,
                                utc_ms: Some(ts),
                                quality: sev,
                                summary: redact_text(&details),
                                detail_ref: format!("alert:{id}"),
                            })
                        },
                    )
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                for r in rows {
                    items.push(r.map_err(|e| CommandError::internal(e.to_string()))?);
                }
            }
            QueryKind::Aggregate => {
                let sql = format!(
                    "SELECT a.sensor_id, a.bucket_ms, a.n, a.min_value, a.max_value, a.sum_value, s.unit
                     FROM aggregates a JOIN sensors s ON s.id = a.sensor_id
                     WHERE a.bucket_ms >= ?1 AND a.bucket_ms < ?2
                       AND (?3 IS NULL OR LOWER(a.sensor_id) LIKE ?3)
                     ORDER BY a.bucket_ms {order}, a.sensor_id ASC
                     LIMIT ?4 OFFSET ?5"
                );
                let mut stmt = self
                    .conn
                    .prepare(&sql)
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                let rows = stmt
                    .query_map(
                        params![p.from_ms, p.to_ms, search_like, fetch_limit, offset as i64],
                        |r| {
                            let sid: String = r.get(0)?;
                            let bucket: i64 = r.get(1)?;
                            let n: i64 = r.get(2)?;
                            let min_v: Option<f64> = r.get(3)?;
                            let max_v: Option<f64> = r.get(4)?;
                            let sum_v: Option<f64> = r.get(5)?;
                            let unit: String = r.get(6)?;
                            let avg = sum_v.map(|s| s / (n.max(1) as f64));
                            Ok(DatasetQueryItem {
                                id: format!("agg_{sid}_{bucket}"),
                                kind: QueryKind::Aggregate,
                                utc_ms: Some(bucket),
                                quality: "valid".to_string(),
                                summary: format!(
                                    "{sid} n={n} min={:.2} avg={:.2} max={:.2} {unit}",
                                    min_v.unwrap_or(0.0),
                                    avg.unwrap_or(0.0),
                                    max_v.unwrap_or(0.0)
                                ),
                                detail_ref: format!("aggregate:{sid}:{bucket}"),
                            })
                        },
                    )
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                for r in rows {
                    items.push(r.map_err(|e| CommandError::internal(e.to_string()))?);
                }
            }
        }

        let mut has_more = false;
        if items.len() > limit {
            items.truncate(limit);
            has_more = true;
        }

        // Enforce <= 1 MiB page response limit by trimming whole items + updating cursor (IPC_CONTRACT.md)
        let mut approx_bytes = 256usize;
        let mut kept = 0usize;
        for item in &items {
            let item_sz = item.id.len() + item.summary.len() + item.detail_ref.len() + 96;
            if kept > 0 && approx_bytes + item_sz > MAX_RESULT_PAGE_BYTES {
                has_more = true;
                break;
            }
            approx_bytes += item_sz;
            kept += 1;
        }
        items.truncate(kept);

        let next_cursor = if has_more {
            Some(format!("q:{}", offset + kept))
        } else {
            None
        };

        Ok(DatasetQueryResult {
            dataset_id: p.dataset_id.clone(),
            next_cursor,
            items,
        })
    }

    /// Returns redacted bounded evidence detail for `detail_ref` (IPC_CONTRACT.md: raw requires consented export).
    pub fn get_evidence_redacted(
        &self,
        detail_ref: &str,
    ) -> Result<EvidenceGetResult, CommandError> {
        let (kind, key) = detail_ref
            .split_once(':')
            .ok_or_else(|| CommandError::invalid("invalid detail_ref format"))?;

        match kind {
            "event" => {
                #[allow(clippy::type_complexity)]
                let row: Option<(String, String, i64, String, Option<String>, Option<String>)> = self
                    .conn
                    .query_row(
                        "SELECT channel, provider, event_id, severity, message, raw_sha256 FROM windows_events WHERE id = ?1",
                        params![key],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                    )
                    .optional()
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                let (ch, prov, eid, sev, msg, sha) =
                    row.ok_or_else(|| CommandError::not_found("event not found"))?;
                let body = serde_json::json!({
                    "channel": ch,
                    "provider": prov,
                    "event_id": eid,
                    "severity": sev,
                    "message": redact_text(msg.as_deref().unwrap_or("")),
                    "raw_xml": "<OMITTED_USE_CONSENTED_RAW_EXPORT>"
                })
                .to_string();
                Ok(EvidenceGetResult {
                    id: key.to_string(),
                    kind: "event".to_string(),
                    text: body,
                    sha256: sha,
                    redacted: true,
                })
            }
            "incident" => {
                let row: Option<(String, String, String, i64, String, String, String)> = self
                    .conn
                    .query_row(
                        "SELECT signature, severity, status, revision, facts_json, hypotheses_json, gaps_json FROM incidents WHERE id = ?1",
                        params![key],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
                    )
                    .optional()
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                let (sig, sev, st, rev, facts, hyps, gaps) =
                    row.ok_or_else(|| CommandError::not_found("incident not found"))?;
                let text = redact_text(
                    &serde_json::json!({
                        "signature": sig,
                        "severity": sev,
                        "status": st,
                        "revision": rev,
                        "facts": serde_json::from_str::<serde_json::Value>(&facts).unwrap_or_default(),
                        "hypotheses": serde_json::from_str::<serde_json::Value>(&hyps).unwrap_or_default(),
                        "gaps": serde_json::from_str::<serde_json::Value>(&gaps).unwrap_or_default(),
                    })
                    .to_string(),
                );
                let sha = hex::encode(Sha256::digest(text.as_bytes()));
                Ok(EvidenceGetResult {
                    id: key.to_string(),
                    kind: "incident".to_string(),
                    text,
                    sha256: Some(sha),
                    redacted: true,
                })
            }
            "gap" => {
                #[allow(clippy::type_complexity)]
                let row: Option<(String, i64, Option<i64>, String, Option<i64>, String)> = self
                    .conn
                    .query_row(
                        "SELECT source, from_ms, to_ms, reason, lost_count, confidence FROM gaps WHERE id = ?1",
                        params![key],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                    )
                    .optional()
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                let (src, f, t, rsn, lost, conf) =
                    row.ok_or_else(|| CommandError::not_found("gap not found"))?;
                let text = serde_json::json!({
                    "source": src,
                    "from_ms": f,
                    "to_ms": t,
                    "reason": rsn,
                    "lost_count": lost,
                    "confidence": conf
                })
                .to_string();
                Ok(EvidenceGetResult {
                    id: key.to_string(),
                    kind: "gap".to_string(),
                    text,
                    sha256: None,
                    redacted: true,
                })
            }
            "dump" => {
                #[allow(clippy::type_complexity)]
                let row: Option<(String, Option<String>, i64, Option<i64>, Option<i64>, String, Option<String>)> = self
                    .conn
                    .query_row(
                        "SELECT kind, path_redactable, observed_ms, modified_ms, size_bytes, status, sha256 FROM dump_inventory WHERE id = ?1",
                        params![key],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
                    )
                    .optional()
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                let (dk, path, obs, mod_ms, sz, st, sha) =
                    row.ok_or_else(|| CommandError::not_found("dump inventory item not found"))?;
                let text = serde_json::json!({
                    "kind": dk,
                    "path": path.map(|p| redact_text(&p)),
                    "observed_ms": obs,
                    "modified_ms": mod_ms,
                    "size_bytes": sz,
                    "status": st,
                })
                .to_string();
                Ok(EvidenceGetResult {
                    id: key.to_string(),
                    kind: "dump".to_string(),
                    text,
                    sha256: sha,
                    redacted: true,
                })
            }
            "reading" => {
                let rid: i64 = key
                    .parse()
                    .map_err(|_| CommandError::invalid("invalid reading id"))?;
                let row: Option<(String, i64, i64, String, Option<f64>, String)> = self
                    .conn
                    .query_row(
                        "SELECT sensor_id, utc_ms, elapsed_ms, quality, value, clock_confidence FROM readings WHERE id = ?1",
                        params![rid],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
                    )
                    .optional()
                    .map_err(|e| CommandError::internal(e.to_string()))?;
                let (sid, utc, el, qual, val, cc) =
                    row.ok_or_else(|| CommandError::not_found("reading not found"))?;
                let text = serde_json::json!({
                    "sensor_id": sid,
                    "utc_ms": utc,
                    "elapsed_ms": el,
                    "quality": qual,
                    "value": val,
                    "clock_confidence": cc
                })
                .to_string();
                Ok(EvidenceGetResult {
                    id: key.to_string(),
                    kind: "reading".to_string(),
                    text,
                    sha256: None,
                    redacted: true,
                })
            }
            _ => Err(CommandError::not_found("unknown evidence detail_ref kind")),
        }
    }

    /// Runs `PRAGMA integrity_check` and `PRAGMA foreign_key_check` for explicit recovery (REC-001, DB-003, F-12).
    pub fn verify_integrity_and_reconcile(&self) -> Result<(bool, String), CommandError> {
        let ic: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| CommandError::corrupt(format!("integrity_check error: {e}")))?;
        let mut fk_stmt = self
            .conn
            .prepare("PRAGMA foreign_key_check")
            .map_err(|e| CommandError::corrupt(format!("foreign_key_check error: {e}")))?;
        let fk_violations: usize = fk_stmt
            .query_map([], |_| Ok(()))
            .map_err(|e| CommandError::corrupt(e.to_string()))?
            .count();

        if ic != "ok" || fk_violations > 0 {
            return Ok((
                false,
                format!("integrity={ic}, fk_violations={fk_violations}"),
            ));
        }

        // Mark any unclosed sessions as cleanly reconciled-interrupted (never infer OS crash)
        let _ = self.conn.execute(
            "UPDATE sessions SET clean = 0, stop_reason = COALESCE(stop_reason, 'recovered_interrupted') WHERE ended_ms IS NULL",
            [],
        );
        let _ = self.conn.execute(
            "UPDATE dataset_meta SET status = CASE WHEN status = 'active' THEN 'interrupted' ELSE status END",
            [],
        );
        let _ = self.conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        Ok((true, "ok".to_string()))
    }
}
