//! Storage quota accounting, admission control, pressure policy (80%/95%/hard cap),
//! free-space floor (1 GiB), and bounded local maintenance (7d routine TTL / 24h temp).
//! Requirements: BBX-007, BBX-008, BBX-023, RET-001..007, OFF-002, OFF-003, F-09, F-11, F-22, F-29.

use std::fs;
use std::path::Path;

use rusqlite::params;

use crate::contracts::{
    CommandError, StorageResult, ARCHIVE_CAP_BYTES, CRITICAL_PERCENT, FREE_FLOOR_BYTES,
    PER_DATASET_CAP_BYTES, PRESSURE_PERCENT, ROUTINE_CAP_BYTES, ROUTINE_TTL_DAYS,
    SUPPORT_CAP_BYTES, TEMP_TTL_HOURS, TOTAL_CAP_BYTES,
};
use crate::storage::catalog::CatalogDb;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PressureLevel {
    Normal,
    Throttle80,
    Critical95,
    HardStop,
}

#[derive(Debug, Clone)]
pub struct StorageUsage {
    pub routine_bytes: u64,
    pub archive_bytes: u64,
    pub support_bytes: u64,
    pub free_bytes: u64,
    pub measured_ms: i64,
}

impl StorageUsage {
    pub fn total_managed(&self) -> u64 {
        self.routine_bytes
            .saturating_add(self.archive_bytes)
            .saturating_add(self.support_bytes)
    }

    pub fn to_dto(&self) -> StorageResult {
        StorageResult {
            routine_bytes: self.routine_bytes.min(i32::MAX as u64) as u32,
            archive_bytes: self.archive_bytes.min(i32::MAX as u64) as u32,
            support_bytes: self.support_bytes.min(i32::MAX as u64) as u32,
            free_bytes: self.free_bytes,
            measured_ms: Some(self.measured_ms),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MaintenanceReport {
    pub deleted_routine_datasets: u32,
    pub deleted_temp_files: u32,
    pub reclaimed_bytes: u64,
    pub ttl_frozen_due_to_clock: bool,
}

/// Measures actual managed bytes across routine (`data/sessions`), protected (`data/archives`),
/// and support (`data/catalog.sqlite*`, `logs/`, `temp/`), plus volume free space.
pub fn measure_storage(root: &Path, now_ms: i64) -> Result<StorageUsage, CommandError> {
    let sessions_dir = root.join("data").join("sessions");
    let archives_dir = root.join("data").join("archives");
    let logs_dir = root.join("logs");
    let temp_dir = root.join("temp");

    let routine_bytes = dir_size_bytes(&sessions_dir);
    let archive_bytes = dir_size_bytes(&archives_dir);
    let mut support_bytes = dir_size_bytes(&logs_dir) + dir_size_bytes(&temp_dir);
    for fname in ["catalog.sqlite", "catalog.sqlite-wal", "catalog.sqlite-shm"] {
        let p = root.join("data").join(fname);
        if let Ok(m) = fs::metadata(&p) {
            support_bytes = support_bytes.saturating_add(m.len());
        }
    }
    let free_bytes = get_volume_free_bytes(root).unwrap_or(0);

    Ok(StorageUsage {
        routine_bytes,
        archive_bytes,
        support_bytes,
        free_bytes,
        measured_ms: now_ms,
    })
}

pub fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            total = total.saturating_add(dir_size_bytes(&entry.path()));
        } else {
            // Measure max(logical, 4096-aligned cluster allocation)
            let logical = meta.len();
            let allocated = if logical == 0 {
                0
            } else {
                logical.div_ceil(4096) * 4096
            };
            total = total.saturating_add(logical.max(allocated));
        }
    }
    total
}

/// Evaluates write admission for a recording/scan dataset against all hard caps & free floor
/// (DATA_RETENTION.md, BBX-008, BBX-023, F-09).
pub fn evaluate_admission(
    usage: &StorageUsage,
    dataset_bytes: u64,
    dataset_cap_bytes: u64,
    worst_case_next_write_bytes: u64,
) -> PressureLevel {
    let effective_dataset_cap = dataset_cap_bytes.min(PER_DATASET_CAP_BYTES);
    if usage.free_bytes < FREE_FLOOR_BYTES.saturating_add(worst_case_next_write_bytes) {
        return PressureLevel::HardStop;
    }
    if dataset_bytes.saturating_add(worst_case_next_write_bytes) > effective_dataset_cap {
        return PressureLevel::HardStop;
    }
    if usage
        .routine_bytes
        .saturating_add(worst_case_next_write_bytes)
        > ROUTINE_CAP_BYTES
    {
        return PressureLevel::HardStop;
    }
    if usage
        .total_managed()
        .saturating_add(worst_case_next_write_bytes)
        > TOTAL_CAP_BYTES
    {
        return PressureLevel::HardStop;
    }

    let routine_pct = usage.routine_bytes.saturating_mul(100) / ROUTINE_CAP_BYTES.max(1);
    let dataset_pct = dataset_bytes.saturating_mul(100) / effective_dataset_cap.max(1);
    let total_pct = usage.total_managed().saturating_mul(100) / TOTAL_CAP_BYTES.max(1);
    let peak = routine_pct.max(dataset_pct).max(total_pct);

    if peak >= CRITICAL_PERCENT {
        PressureLevel::Critical95
    } else if peak >= PRESSURE_PERCENT {
        PressureLevel::Throttle80
    } else {
        PressureLevel::Normal
    }
}

pub fn can_admit_archive(usage: &StorageUsage, archive_bytes: u64) -> Result<(), CommandError> {
    if usage.free_bytes < FREE_FLOOR_BYTES.saturating_add(archive_bytes) {
        return Err(CommandError::disk_full(
            "below 1 GiB free-space floor; use direct external offload",
        ));
    }
    if usage.archive_bytes.saturating_add(archive_bytes) > ARCHIVE_CAP_BYTES {
        return Err(CommandError::disk_full(
            "protected archive budget (1024 MiB) reached; use direct external offload",
        ));
    }
    if usage.total_managed().saturating_add(archive_bytes) > TOTAL_CAP_BYTES {
        return Err(CommandError::disk_full(
            "total managed budget (2048 MiB) reached; run maintenance or direct external offload",
        ));
    }
    Ok(())
}

pub fn support_budget_remaining(usage: &StorageUsage) -> u64 {
    SUPPORT_CAP_BYTES.saturating_sub(usage.support_bytes)
}

/// Runs bounded local maintenance (RET-001, RET-003, RET-005, F-11, OFF-003).
/// NEVER runs in background while closed; NEVER deletes protected archives or OS files.
/// Freezes TTL deletion if a backward clock jump is detected (`clock_jump_backward == true`).
pub fn run_bounded_maintenance(
    catalog: &CatalogDb,
    now_ms: i64,
    clock_jump_backward: bool,
) -> Result<MaintenanceReport, CommandError> {
    let mut report = MaintenanceReport {
        deleted_routine_datasets: 0,
        deleted_temp_files: 0,
        reclaimed_bytes: 0,
        ttl_frozen_due_to_clock: clock_jump_backward,
    };

    // 1. Delete orphan temp files older than 24h (bounded max 1000 entries)
    let temp_dir = catalog.root().join("temp");
    if let Ok(entries) = fs::read_dir(&temp_dir) {
        let ttl_secs = (TEMP_TTL_HOURS * 3600) as u64;
        for entry in entries.flatten().take(1000) {
            let path = entry.path();
            if crate::security::acl::reject_reparse_or_symlink(&path).is_err() {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                let stale = meta
                    .modified()
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .map(|d| d.as_secs() >= ttl_secs)
                    .unwrap_or(false);
                if stale && meta.is_file() {
                    let len = meta.len();
                    if fs::remove_file(&path).is_ok() {
                        report.deleted_temp_files += 1;
                        report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(len);
                    }
                }
            }
        }
    }

    // 2. Purge expired routine datasets (> 7d since completion) unless clock jumped backward
    if !clock_jump_backward {
        let cutoff_ms = now_ms - ROUTINE_TTL_DAYS * 24 * 60 * 60 * 1000;
        let conn = catalog.connect()?;
        let expired_ids: Vec<String> = {
            let mut stmt = conn
                .prepare(
                    "SELECT id FROM datasets WHERE retention = 'routine' AND status IN ('complete','partial','failed','interrupted') AND COALESCE(ended_ms, created_ms) <= ?1 ORDER BY created_ms ASC LIMIT 1000",
                )
                .map_err(|e| CommandError::internal(e.to_string()))?;
            let rows = stmt
                .query_map(params![cutoff_ms], |r| r.get::<_, String>(0))
                .map_err(|e| CommandError::internal(e.to_string()))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| CommandError::internal(e.to_string()))?);
            }
            out
        };
        drop(conn);

        for id in expired_ids {
            if let Ok(bytes) = catalog.delete_dataset_owned(&id, now_ms, "ttl_expired_7d", false) {
                report.deleted_routine_datasets += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
            }
        }
    }

    // 3. If routine usage still exceeds routine cap, evict oldest unprotected routine datasets
    let mut usage = measure_storage(catalog.root(), now_ms)?;
    if usage.routine_bytes > ROUTINE_CAP_BYTES {
        let conn = catalog.connect()?;
        let oldest_ids: Vec<String> = {
            let mut stmt = conn
                .prepare(
                    "SELECT id FROM datasets WHERE retention = 'routine' AND status IN ('complete','partial','failed','interrupted') ORDER BY created_ms ASC LIMIT 256",
                )
                .map_err(|e| CommandError::internal(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| CommandError::internal(e.to_string()))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| CommandError::internal(e.to_string()))?);
            }
            out
        };
        drop(conn);

        for id in oldest_ids {
            if usage.routine_bytes <= ROUTINE_CAP_BYTES {
                break;
            }
            if let Ok(bytes) = catalog.delete_dataset_owned(&id, now_ms, "quota_eviction", false) {
                report.deleted_routine_datasets += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
                usage = measure_storage(catalog.root(), now_ms)?;
            }
        }
    }

    // 4. Passive WAL checkpoint and incremental vacuum (never full VACUUM on low disk — RET-005)
    let conn = catalog.connect()?;
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE); PRAGMA incremental_vacuum(64);");

    Ok(report)
}

pub fn get_volume_free_bytes(path: &Path) -> Result<u64, CommandError> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let target = if path.exists() {
            path
        } else {
            path.parent().unwrap_or_else(|| Path::new("C:\\"))
        };
        let mut wide: Vec<u16> = target.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut free_avail: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        // SAFETY: `wide` is null-terminated UTF-16 and output pointers are valid stack locals.
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                &mut total_free,
            )
        };
        if ok != 0 {
            Ok(free_avail)
        } else {
            Err(CommandError::internal("GetDiskFreeSpaceExW failed"))
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(10 * 1024 * 1024 * 1024)
    }
}
