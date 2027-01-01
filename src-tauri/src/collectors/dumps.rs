//! Basic P0 crash dump metadata-only inventory collector.
//! Requirements: DMP-001, DMP-002, SEC-014, DIA-001.
//! - Inspects ONLY file/directory metadata (existence, size, modified timestamp, permission status).
//! - NEVER reads dump contents, NEVER installs debuggers, NEVER deletes OS dumps, NEVER modifies WER/CrashControl.
//! - Strictly gated by `AcquisitionPermit::acquire_read()`.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::UNIX_EPOCH;

use crate::collectors::permit_err_to_cmd;
use crate::contracts::CommandError;
use crate::runtime::job::AcquisitionPermit;
use crate::storage::session_db::DumpInventoryRow;

pub fn collect_dump_inventory(
    permit: &AcquisitionPermit,
) -> Result<Vec<DumpInventoryRow>, CommandError> {
    let _ = permit.acquire_read().map_err(permit_err_to_cmd)?;
    let observed_ms = permit.clock().now_utc_ms();

    let mut rows = Vec::new();
    let targets: Vec<(&str, String)> = vec![
        ("Minidump", r"C:\Windows\Minidump".to_string()),
        ("MEMORY.DMP", r"C:\Windows\MEMORY.DMP".to_string()),
        (
            "LiveKernelReports",
            r"C:\Windows\LiveKernelReports".to_string(),
        ),
        (
            "WER_ReportArchive",
            format!(
                r"{}\Microsoft\Windows\WER\ReportArchive",
                std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string())
            ),
        ),
    ];

    for (kind, target_path) in targets {
        if permit.is_expired() || permit.is_cancelled() {
            break;
        }
        let path = Path::new(&target_path);
        match fs::metadata(path) {
            Ok(meta) => {
                if meta.is_file() {
                    let mod_ms = meta
                        .modified()
                        .ok()
                        .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_millis() as i64);
                    rows.push(DumpInventoryRow {
                        id: format!("dmp_{}", uuid::Uuid::new_v4().simple()),
                        incident_id: None,
                        kind: kind.to_string(),
                        path_redactable: Some(target_path),
                        observed_ms,
                        modified_ms: mod_ms,
                        size_bytes: Some(meta.len() as i64),
                        status: "found".to_string(),
                        sha256: None,
                    });
                } else if meta.is_dir() {
                    match fs::read_dir(path) {
                        Ok(entries) => {
                            let mut found_any = false;
                            for entry in entries.flatten().take(64) {
                                if let Ok(em) = entry.metadata() {
                                    if em.is_file() {
                                        found_any = true;
                                        let mod_ms = em
                                            .modified()
                                            .ok()
                                            .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
                                            .map(|d| d.as_millis() as i64);
                                        rows.push(DumpInventoryRow {
                                            id: format!("dmp_{}", uuid::Uuid::new_v4().simple()),
                                            incident_id: None,
                                            kind: kind.to_string(),
                                            path_redactable: Some(
                                                entry.path().to_string_lossy().to_string(),
                                            ),
                                            observed_ms,
                                            modified_ms: mod_ms,
                                            size_bytes: Some(em.len() as i64),
                                            status: "found".to_string(),
                                            sha256: None,
                                        });
                                    }
                                }
                            }
                            if !found_any {
                                rows.push(DumpInventoryRow {
                                    id: format!("dmp_{}", uuid::Uuid::new_v4().simple()),
                                    incident_id: None,
                                    kind: kind.to_string(),
                                    path_redactable: Some(target_path),
                                    observed_ms,
                                    modified_ms: None,
                                    size_bytes: None,
                                    status: "not_found".to_string(),
                                    sha256: None,
                                });
                            }
                        }
                        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                            rows.push(DumpInventoryRow {
                                id: format!("dmp_{}", uuid::Uuid::new_v4().simple()),
                                incident_id: None,
                                kind: kind.to_string(),
                                path_redactable: Some(target_path),
                                observed_ms,
                                modified_ms: None,
                                size_bytes: None,
                                status: "denied".to_string(),
                                sha256: None,
                            });
                        }
                        Err(_) => {
                            rows.push(DumpInventoryRow {
                                id: format!("dmp_{}", uuid::Uuid::new_v4().simple()),
                                incident_id: None,
                                kind: kind.to_string(),
                                path_redactable: Some(target_path),
                                observed_ms,
                                modified_ms: None,
                                size_bytes: None,
                                status: "unknown".to_string(),
                                sha256: None,
                            });
                        }
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                rows.push(DumpInventoryRow {
                    id: format!("dmp_{}", uuid::Uuid::new_v4().simple()),
                    incident_id: None,
                    kind: kind.to_string(),
                    path_redactable: Some(target_path),
                    observed_ms,
                    modified_ms: None,
                    size_bytes: None,
                    status: "not_found".to_string(),
                    sha256: None,
                });
            }
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                rows.push(DumpInventoryRow {
                    id: format!("dmp_{}", uuid::Uuid::new_v4().simple()),
                    incident_id: None,
                    kind: kind.to_string(),
                    path_redactable: Some(target_path),
                    observed_ms,
                    modified_ms: None,
                    size_bytes: None,
                    status: "denied".to_string(),
                    sha256: None,
                });
            }
            Err(_) => {
                rows.push(DumpInventoryRow {
                    id: format!("dmp_{}", uuid::Uuid::new_v4().simple()),
                    incident_id: None,
                    kind: kind.to_string(),
                    path_redactable: Some(target_path),
                    observed_ms,
                    modified_ms: None,
                    size_bytes: None,
                    status: "unknown".to_string(),
                    sha256: None,
                });
            }
        }
    }

    Ok(rows)
}
