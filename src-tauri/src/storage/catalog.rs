//! Per-user local catalog database (`data/catalog.sqlite`) implementing `schema/catalog.sql`.
//! Requirements: DB-001, DB-003, DATA-001, CFG-001..003, OFF-002, EVD-001, REC-001, F-12, F-29.

use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};

use crate::contracts::{
    CommandError, DatasetListItem, DatasetMode, DatasetsListResult, SettingsResetParams,
    SettingsResult, SettingsUpdateParams, CATALOG_RECORDS_MAX, SCHEMA_VERSION,
};
use crate::runtime::window_state::SavedWindowState;

pub const CATALOG_SQL: &str = include_str!("../../../schema/catalog.sql");

#[derive(Debug, Clone)]
pub struct DatasetCatalogRow {
    pub id: String,
    pub run_id: Option<String>,
    pub mode: DatasetMode,
    pub device_id: String,
    pub relative_path: String,
    pub created_ms: i64,
    pub ended_ms: Option<i64>,
    pub status: String,
    pub retention: String,
    pub bytes: u64,
    pub stop_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ArchiveCatalogRow {
    pub id: String,
    pub dataset_id: String,
    pub incident_id: String,
    pub revision: i64,
    pub relative_path: String,
    pub sha256: Option<String>,
    pub bytes: u64,
    pub state: String,
    pub classification: String,
    pub created_ms: i64,
}

#[derive(Debug)]
pub struct CatalogDb {
    root: PathBuf,
    db_path: PathBuf,
}

impl CatalogDb {
    /// Initializes directory structure (`data/`, `data/sessions/`, `data/archives/`, `logs/`, `temp/`)
    /// and ensures `data/catalog.sqlite` matches `schema/catalog.sql`.
    pub fn open(root: &Path, now_ms: i64) -> Result<Self, CommandError> {
        let data_dir = root.join("data");
        fs::create_dir_all(data_dir.join("sessions"))
            .map_err(|e| CommandError::internal(format!("failed to create sessions dir: {e}")))?;
        fs::create_dir_all(data_dir.join("archives"))
            .map_err(|e| CommandError::internal(format!("failed to create archives dir: {e}")))?;
        fs::create_dir_all(root.join("logs"))
            .map_err(|e| CommandError::internal(format!("failed to create logs dir: {e}")))?;
        fs::create_dir_all(root.join("temp"))
            .map_err(|e| CommandError::internal(format!("failed to create temp dir: {e}")))?;

        let db_path = data_dir.join("catalog.sqlite");
        let is_new = !db_path.exists();
        let conn = Self::connect_raw(&db_path)?;

        if is_new {
            conn.execute_batch(CATALOG_SQL)
                .map_err(|e| CommandError::corrupt(format!("catalog DDL failed: {e}")))?;
            let checksum = hex::encode(Sha256::digest(CATALOG_SQL.as_bytes()));
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_ms, checksum) VALUES(?1, ?2, ?3)",
                params![SCHEMA_VERSION, now_ms, checksum],
            )
            .map_err(|e| CommandError::corrupt(format!("migration record failed: {e}")))?;
        } else {
            let check: String = conn
                .query_row("PRAGMA quick_check", [], |r| r.get(0))
                .map_err(|e| CommandError::corrupt(format!("catalog quick_check failed: {e}")))?;
            if check != "ok" {
                return Err(CommandError::corrupt(format!(
                    "catalog integrity error: {check}"
                )));
            }
            let ver: Option<i64> = conn
                .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(|e| CommandError::corrupt(format!("catalog schema check failed: {e}")))?
                .flatten();
            if ver != Some(SCHEMA_VERSION) {
                return Err(CommandError::corrupt(format!(
                    "unsupported catalog schema version: {:?}",
                    ver
                )));
            }
        }

        Ok(Self {
            root: root.to_path_buf(),
            db_path,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn connect(&self) -> Result<Connection, CommandError> {
        Self::connect_raw(&self.db_path)
    }

    fn connect_raw(path: &Path) -> Result<Connection, CommandError> {
        let conn = Connection::open(path)
            .map_err(|e| CommandError::internal(format!("open catalog failed: {e}")))?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| CommandError::internal(format!("pragma foreign_keys: {e}")))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| CommandError::internal(format!("pragma journal_mode: {e}")))?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|e| CommandError::internal(format!("pragma synchronous: {e}")))?;
        conn.busy_timeout(std::time::Duration::from_secs(3))
            .map_err(|e| CommandError::internal(format!("busy_timeout: {e}")))?;
        Ok(conn)
    }

    /// Starts a new app_run and reconciles any prior unclosed app_runs / active datasets as `interrupted`
    /// WITHOUT auto-resuming capture (LIF-010, BBX-015, REC-001, F-12).
    pub fn record_app_launch(&self, now_ms: i64) -> Result<(String, Vec<String>), CommandError> {
        let conn = self.connect()?;
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| CommandError::internal(format!("tx start: {e}")))?;

        // Mark unclosed previous app_runs as unclean (interrupted recorder, NOT OS crash claim)
        tx.execute(
            "UPDATE app_runs SET ended_ms = ?1, clean = 0 WHERE ended_ms IS NULL",
            params![now_ms],
        )
        .map_err(|e| CommandError::internal(format!("reconcile app_runs: {e}")))?;

        // Collect incomplete datasets from prior runs and mark interrupted
        let mut interrupted_ids = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT id FROM datasets WHERE status IN ('starting','active','finalizing')",
                )
                .map_err(|e| CommandError::internal(format!("select incomplete: {e}")))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| CommandError::internal(format!("query incomplete: {e}")))?;
            for r in rows {
                interrupted_ids.push(r.map_err(|e| CommandError::internal(e.to_string()))?);
            }
        }
        tx.execute(
            "UPDATE datasets SET status = 'interrupted', ended_ms = COALESCE(ended_ms, ?1), stop_reason = COALESCE(stop_reason, 'interrupted_prior_run') WHERE status IN ('starting','active','finalizing')",
            params![now_ms],
        )
        .map_err(|e| CommandError::internal(format!("mark interrupted datasets: {e}")))?;

        tx.execute(
            "UPDATE jobs SET state = 'interrupted', ended_ms = COALESCE(ended_ms, ?1), reason = COALESCE(reason, 'interrupted_prior_run') WHERE state = 'active'",
            params![now_ms],
        )
        .map_err(|e| CommandError::internal(format!("mark interrupted jobs: {e}")))?;

        let run_id = format!("run_{}", uuid::Uuid::new_v4().simple());
        tx.execute(
            "INSERT INTO app_runs(id, started_ms, ended_ms, clean) VALUES(?1, ?2, NULL, NULL)",
            params![run_id, now_ms],
        )
        .map_err(|e| CommandError::internal(format!("insert app_run: {e}")))?;

        tx.commit()
            .map_err(|e| CommandError::internal(format!("commit launch: {e}")))?;
        Ok((run_id, interrupted_ids))
    }

    pub fn record_app_clean_exit(&self, run_id: &str, now_ms: i64) -> Result<(), CommandError> {
        let conn = self.connect()?;
        conn.execute(
            "UPDATE app_runs SET ended_ms = ?1, clean = 1 WHERE id = ?2",
            params![now_ms, run_id],
        )
        .map_err(|e| CommandError::internal(format!("record clean exit: {e}")))?;
        Ok(())
    }

    pub fn count_datasets(&self) -> Result<usize, CommandError> {
        let conn = self.connect()?;
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM datasets", [], |r| r.get(0))
            .map_err(|e| CommandError::internal(e.to_string()))?;
        Ok(n as usize)
    }

    /// Inserts a dataset record into catalog enforcing the 4096 catalog record cap (OFF-002, F-29).
    pub fn insert_dataset(&self, row: &DatasetCatalogRow) -> Result<(), CommandError> {
        let conn = self.connect()?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM datasets", [], |r| r.get(0))
            .map_err(|e| CommandError::internal(e.to_string()))?;
        if count as usize >= CATALOG_RECORDS_MAX {
            return Err(CommandError::limit(format!(
                "catalog record cap ({CATALOG_RECORDS_MAX}) reached; run maintenance or delete eligible routine datasets"
            )));
        }
        conn.execute(
            "INSERT INTO datasets(id, run_id, mode, device_id, relative_path, created_ms, ended_ms, status, retention, bytes, stop_reason) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            params![
                row.id,
                row.run_id,
                row.mode.as_str(),
                row.device_id,
                row.relative_path,
                row.created_ms,
                row.ended_ms,
                row.status,
                row.retention,
                row.bytes as i64,
                row.stop_reason,
            ],
        )
        .map_err(|e| CommandError::internal(format!("insert dataset: {e}")))?;
        Ok(())
    }

    pub fn update_dataset_state(
        &self,
        dataset_id: &str,
        status: &str,
        ended_ms: Option<i64>,
        bytes: u64,
        stop_reason: Option<&str>,
    ) -> Result<(), CommandError> {
        let conn = self.connect()?;
        conn.execute(
            "UPDATE datasets SET status = ?1, ended_ms = COALESCE(?2, ended_ms), bytes = ?3, stop_reason = COALESCE(?4, stop_reason) WHERE id = ?5",
            params![status, ended_ms, bytes as i64, stop_reason, dataset_id],
        )
        .map_err(|e| CommandError::internal(format!("update dataset: {e}")))?;
        Ok(())
    }

    pub fn set_dataset_retention(
        &self,
        dataset_id: &str,
        retention: &str,
    ) -> Result<(), CommandError> {
        let conn = self.connect()?;
        conn.execute(
            "UPDATE datasets SET retention = ?1 WHERE id = ?2",
            params![retention, dataset_id],
        )
        .map_err(|e| CommandError::internal(format!("set retention: {e}")))?;
        Ok(())
    }

    pub fn get_dataset(&self, dataset_id: &str) -> Result<Option<DatasetCatalogRow>, CommandError> {
        let conn = self.connect()?;
        let row = conn
            .query_row(
                "SELECT id, run_id, mode, device_id, relative_path, created_ms, ended_ms, status, retention, bytes, stop_reason FROM datasets WHERE id = ?1",
                params![dataset_id],
                |r| {
                    let mode_s: String = r.get(2)?;
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        mode_s,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, Option<i64>>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, i64>(9)?,
                        r.get::<_, Option<String>>(10)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| CommandError::internal(format!("get dataset: {e}")))?;

        match row {
            Some((
                id,
                run_id,
                mode_s,
                device_id,
                relative_path,
                created_ms,
                ended_ms,
                status,
                retention,
                bytes,
                stop_reason,
            )) => Ok(Some(DatasetCatalogRow {
                id,
                run_id,
                mode: DatasetMode::parse_str(&mode_s)?,
                device_id,
                relative_path,
                created_ms,
                ended_ms,
                status,
                retention,
                bytes: bytes.max(0) as u64,
                stop_reason,
            })),
            None => Ok(None),
        }
    }

    pub fn list_datasets(
        &self,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<DatasetsListResult, CommandError> {
        let limit = limit.clamp(1, 1000) as usize;
        let offset: usize = match cursor {
            Some(c) => c
                .strip_prefix("ds:")
                .and_then(|n| n.parse::<usize>().ok())
                .ok_or_else(|| CommandError::invalid("invalid datasets cursor"))?,
            None => 0,
        };
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, mode, created_ms, status, bytes FROM datasets ORDER BY created_ms DESC, id DESC LIMIT ?1 OFFSET ?2",
            )
            .map_err(|e| CommandError::internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![(limit + 1) as i64, offset as i64], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })
            .map_err(|e| CommandError::internal(e.to_string()))?;

        let mut items = Vec::new();
        for row in rows {
            let (id, mode_s, created_ms, state, bytes) =
                row.map_err(|e| CommandError::internal(e.to_string()))?;
            items.push(DatasetListItem {
                id,
                mode: DatasetMode::parse_str(&mode_s)?,
                created_ms,
                state,
                bytes: bytes.clamp(0, i32::MAX as i64) as u32,
            });
        }
        let next_cursor = if items.len() > limit {
            items.truncate(limit);
            Some(format!("ds:{}", offset + limit))
        } else {
            None
        };
        Ok(DatasetsListResult { items, next_cursor })
    }

    pub fn insert_archive(&self, row: &ArchiveCatalogRow) -> Result<(), CommandError> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO archives(id, dataset_id, incident_id, revision, relative_path, sha256, bytes, state, classification, created_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                row.id,
                row.dataset_id,
                row.incident_id,
                row.revision,
                row.relative_path,
                row.sha256,
                row.bytes as i64,
                row.state,
                row.classification,
                row.created_ms,
            ],
        )
        .map_err(|e| CommandError::internal(format!("insert archive: {e}")))?;
        Ok(())
    }

    pub fn mark_archive_verified(
        &self,
        archive_id: &str,
        sha256: &str,
        bytes: u64,
    ) -> Result<(), CommandError> {
        let conn = self.connect()?;
        conn.execute(
            "UPDATE archives SET state = 'verified', sha256 = ?1, bytes = ?2 WHERE id = ?3",
            params![sha256, bytes as i64, archive_id],
        )
        .map_err(|e| CommandError::internal(format!("verify archive: {e}")))?;
        Ok(())
    }

    pub fn get_archive(&self, archive_id: &str) -> Result<Option<ArchiveCatalogRow>, CommandError> {
        let conn = self.connect()?;
        conn.query_row(
            "SELECT id, dataset_id, incident_id, revision, relative_path, sha256, bytes, state, classification, created_ms FROM archives WHERE id = ?1",
            params![archive_id],
            |r| {
                Ok(ArchiveCatalogRow {
                    id: r.get(0)?,
                    dataset_id: r.get(1)?,
                    incident_id: r.get(2)?,
                    revision: r.get(3)?,
                    relative_path: r.get(4)?,
                    sha256: r.get(5)?,
                    bytes: r.get::<_, i64>(6)?.max(0) as u64,
                    state: r.get(7)?,
                    classification: r.get(8)?,
                    created_ms: r.get(9)?,
                })
            },
        )
        .optional()
        .map_err(|e| CommandError::internal(e.to_string()))
    }

    pub fn next_archive_revision(
        &self,
        dataset_id: &str,
        incident_id: &str,
    ) -> Result<i64, CommandError> {
        let conn = self.connect()?;
        let cur: Option<i64> = conn
            .query_row(
                "SELECT MAX(revision) FROM archives WHERE dataset_id = ?1 AND incident_id = ?2",
                params![dataset_id, incident_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| CommandError::internal(e.to_string()))?
            .flatten();
        Ok(cur.unwrap_or(0) + 1)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_custody(
        &self,
        archive_id: Option<&str>,
        dataset_id: Option<&str>,
        utc_ms: i64,
        action: &str,
        actor: &str,
        result: &str,
        detail_json: &str,
    ) -> Result<(), CommandError> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO custody(archive_id, dataset_id, utc_ms, action, actor, result, detail_json) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![archive_id, dataset_id, utc_ms, action, actor, result, detail_json],
        )
        .map_err(|e| CommandError::internal(format!("append custody: {e}")))?;
        Ok(())
    }

    pub fn record_job_start(
        &self,
        job_id: &str,
        kind: &str,
        dataset_id: Option<&str>,
        started_ms: i64,
    ) -> Result<(), CommandError> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT OR REPLACE INTO jobs(id, kind, dataset_id, started_ms, ended_ms, state, reason) VALUES(?1,?2,?3,?4,NULL,'active',NULL)",
            params![job_id, kind, dataset_id, started_ms],
        )
        .map_err(|e| CommandError::internal(format!("record job start: {e}")))?;
        Ok(())
    }

    pub fn record_job_finish(
        &self,
        job_id: &str,
        ended_ms: i64,
        state: &str,
        reason: Option<&str>,
    ) -> Result<(), CommandError> {
        let conn = self.connect()?;
        conn.execute(
            "UPDATE jobs SET ended_ms = ?1, state = ?2, reason = ?3 WHERE id = ?4",
            params![ended_ms, state, reason, job_id],
        )
        .map_err(|e| CommandError::internal(format!("record job finish: {e}")))?;
        Ok(())
    }

    // === Atomic revisioned settings (CFG-001..003) ===

    pub fn settings_get(&self) -> Result<SettingsResult, CommandError> {
        let conn = self.connect()?;
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT value_json, revision FROM settings WHERE key = 'user_preferences'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| CommandError::internal(e.to_string()))?;

        match row {
            Some((json_str, rev)) => {
                match serde_json::from_str::<SettingsResult>(&json_str) {
                    Ok(mut s) => {
                        s.revision = rev.max(1) as u32;
                        Ok(s)
                    }
                    Err(_) => {
                        // Malformed settings quarantined safely with defaults (SETTINGS_SCHEMA.md)
                        let def = SettingsResult::default();
                        Ok(def)
                    }
                }
            }
            None => Ok(SettingsResult::default()),
        }
    }

    pub fn settings_update(
        &self,
        params_in: &SettingsUpdateParams,
        now_ms: i64,
    ) -> Result<u32, CommandError> {
        params_in.validate()?;
        let conn = self.connect()?;
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        let current_rev: i64 = tx
            .query_row(
                "SELECT revision FROM settings WHERE key = 'user_preferences'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| CommandError::internal(e.to_string()))?
            .unwrap_or(1);

        if current_rev as u32 != params_in.expected_revision {
            return Err(CommandError::conflict(format!(
                "settings revision mismatch: expected {}, actual {}",
                params_in.expected_revision, current_rev
            )));
        }

        let new_rev = (current_rev + 1) as u32;
        let stored = SettingsResult {
            duration_s: params_in.duration_s,
            interval_s: params_in.interval_s,
            auto_close: params_in.auto_close,
            theme: params_in.theme,
            locale: params_in.locale,
            revision: new_rev,
        };
        let json_str =
            serde_json::to_string(&stored).map_err(|e| CommandError::internal(e.to_string()))?;
        tx.execute(
            "INSERT INTO settings(key, value_json, revision, updated_ms) VALUES('user_preferences', ?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, revision = excluded.revision, updated_ms = excluded.updated_ms",
            params![json_str, new_rev as i64, now_ms],
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.commit()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        Ok(new_rev)
    }

    pub fn settings_reset(
        &self,
        params_in: &SettingsResetParams,
        now_ms: i64,
    ) -> Result<u32, CommandError> {
        let def = SettingsResult::default();
        self.settings_update(
            &SettingsUpdateParams {
                duration_s: def.duration_s,
                interval_s: def.interval_s,
                auto_close: def.auto_close,
                theme: def.theme,
                locale: def.locale,
                expected_revision: params_in.expected_revision,
            },
            now_ms,
        )
    }

    pub fn load_window_state(&self) -> SavedWindowState {
        let conn = match self.connect() {
            Ok(c) => c,
            Err(_) => return SavedWindowState::default(),
        };
        let row: Option<String> = conn
            .query_row(
                "SELECT value_json FROM settings WHERE key = 'window_state'",
                [],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten();
        row.and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save_window_state(
        &self,
        ws: &SavedWindowState,
        now_ms: i64,
    ) -> Result<(), CommandError> {
        let conn = self.connect()?;
        let json_str =
            serde_json::to_string(ws).map_err(|e| CommandError::internal(e.to_string()))?;
        conn.execute(
            "INSERT INTO settings(key, value_json, revision, updated_ms) VALUES('window_state', ?1, 1, ?2)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, revision = settings.revision + 1, updated_ms = excluded.updated_ms",
            params![json_str, now_ms],
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
        Ok(())
    }

    /// Deletes an unprotected dataset from catalog and filesystem after explicit confirmation.
    /// NEVER touches OS paths; resolves strictly inside `self.root`.
    pub fn delete_dataset_owned(
        &self,
        dataset_id: &str,
        now_ms: i64,
        reason: &str,
        allow_protected: bool,
    ) -> Result<u64, CommandError> {
        let row = self
            .get_dataset(dataset_id)?
            .ok_or_else(|| CommandError::not_found(format!("dataset not found: {dataset_id}")))?;
        if row.retention == "protected" && !allow_protected {
            return Err(CommandError::denied(
                "cannot auto-delete protected dataset without explicit owner confirmation",
            ));
        }

        let rel = crate::security::acl::validate_safe_relative_path(&row.relative_path)?;
        let full = self.root.join(&rel);
        crate::security::acl::reject_reparse_or_symlink(&full)?;

        let conn = self.connect()?;
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| CommandError::internal(e.to_string()))?;

        // Check if verified archives still reference this dataset
        let linked_archives: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM archives WHERE dataset_id = ?1 AND state != 'deleted'",
                params![dataset_id],
                |r| r.get(0),
            )
            .map_err(|e| CommandError::internal(e.to_string()))?;
        if linked_archives > 0 && !allow_protected {
            return Err(CommandError::conflict(
                "dataset has active verified archives; offload/delete archives explicitly first",
            ));
        }

        let expires_ms = now_ms + 30 * 24 * 60 * 60 * 1000;
        tx.execute(
            "INSERT INTO coverage_tombstones(dataset_id, from_ms, to_ms, reason, expires_ms) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![dataset_id, row.created_ms, row.ended_ms, reason, expires_ms],
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;

        tx.execute(
            "UPDATE custody SET dataset_id = NULL WHERE dataset_id = ?1",
            params![dataset_id],
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.execute(
            "UPDATE jobs SET dataset_id = NULL WHERE dataset_id = ?1",
            params![dataset_id],
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.execute(
            "DELETE FROM archives WHERE dataset_id = ?1",
            params![dataset_id],
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.execute("DELETE FROM datasets WHERE id = ?1", params![dataset_id])
            .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.execute(
            "INSERT INTO custody(archive_id, dataset_id, utc_ms, action, actor, result, detail_json) VALUES(NULL, NULL, ?1, 'delete_dataset', 'owner', 'ok', ?2)",
            params![now_ms, serde_json::json!({"dataset_id": dataset_id, "reason": reason}).to_string()],
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.commit()
            .map_err(|e| CommandError::internal(e.to_string()))?;

        if full.exists() {
            if full.is_dir() {
                let _ = fs::remove_dir_all(&full);
            } else {
                let _ = fs::remove_file(&full);
            }
        }
        Ok(row.bytes)
    }

    pub fn delete_archive_owned(&self, archive_id: &str, now_ms: i64) -> Result<u64, CommandError> {
        let row = self
            .get_archive(archive_id)?
            .ok_or_else(|| CommandError::not_found(format!("archive not found: {archive_id}")))?;
        let rel = crate::security::acl::validate_safe_relative_path(&row.relative_path)?;
        let full = self.root.join(&rel);
        crate::security::acl::reject_reparse_or_symlink(&full)?;

        let conn = self.connect()?;
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.execute(
            "UPDATE archives SET state = 'deleted', bytes = 0 WHERE id = ?1",
            params![archive_id],
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.execute(
            "INSERT INTO custody(archive_id, dataset_id, utc_ms, action, actor, result, detail_json) VALUES(?1, ?2, ?3, 'delete_archive', 'owner', 'ok', '{}')",
            params![archive_id, row.dataset_id, now_ms],
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
        tx.commit()
            .map_err(|e| CommandError::internal(e.to_string()))?;

        if full.is_file() {
            let _ = fs::remove_file(&full);
        }
        Ok(row.bytes)
    }
}
