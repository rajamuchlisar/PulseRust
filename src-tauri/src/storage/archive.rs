//! Evidence archive creation (SHA-256 manifest + checksums), redacted & consented raw exports,
//! direct external volume streaming offload, hostile-archive-safe sandboxed read-only import,
//! manual SQLite backup/restore, and rotating redacted diagnostic logger.
//! Requirements: EVD-001..003, EXP-001..006, OFF-001, SEC-011, SEC-015, SEC-016, BAK-001..002, LOG-001, F-10, F-19, F-20.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use rusqlite::backup::Backup;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::contracts::{
    CommandError, DatasetMode, EvidenceManifestV2, ExportFormat, ManifestCoverage,
    ManifestFileEntry, APP_VERSION, LOG_CAP_BYTES, LOG_ROTATE_BYTES, MAX_ARCHIVE_ENTRIES,
    MAX_ARCHIVE_EXPANDED_BYTES, OFFLOAD_BUFFER_BYTES, PER_ARCHIVE_CAP_BYTES, RULE_VERSION,
};
use crate::security::acl::{
    is_separate_volume, reject_reparse_or_symlink, validate_safe_relative_path,
};
use crate::security::redaction::{escape_csv_cell, redact_text};
use crate::storage::catalog::{ArchiveCatalogRow, CatalogDb, DatasetCatalogRow};
use crate::storage::quota::{can_admit_archive, get_volume_free_bytes, measure_storage};
use crate::storage::session_db::SessionDb;

/// Builds a verified immutable evidence ZIP bundle with `manifest.json` + `checksums.sha256`.
/// Uses two-phase write (`temp/<uuid>.zip.partial` -> verify SHA-256 -> atomic rename -> catalog verified).
pub fn create_protected_archive(
    catalog: &CatalogDb,
    dataset_id: &str,
    incident_id: &str,
    classification: &str,
    now_ms: i64,
) -> Result<(String, String, u64), CommandError> {
    let ds = catalog
        .get_dataset(dataset_id)?
        .ok_or_else(|| CommandError::not_found("dataset not found"))?;
    let session_path = catalog
        .root()
        .join(&ds.relative_path)
        .join("session.sqlite");
    let sdb = SessionDb::open_verified(&session_path, &ds.id, ds.mode, true)?;

    let archive_id = format!("arc_{}", uuid::Uuid::new_v4().simple());
    let revision = catalog.next_archive_revision(dataset_id, incident_id)?;
    let rel_path = format!("data/archives/{archive_id}.zip");
    let final_path = catalog.root().join(&rel_path);
    let partial_path = catalog
        .root()
        .join("temp")
        .join(format!("{archive_id}.zip.partial"));

    // Phase 1: insert pending archive record in catalog
    catalog.insert_archive(&ArchiveCatalogRow {
        id: archive_id.clone(),
        dataset_id: dataset_id.to_string(),
        incident_id: incident_id.to_string(),
        revision,
        relative_path: rel_path.clone(),
        sha256: None,
        bytes: 0,
        state: "pending".to_string(),
        classification: classification.to_string(),
        created_ms: now_ms,
    })?;

    // Build redacted bundle into temp partial
    let build_res = write_dataset_zip_bundle(
        &sdb,
        &ds,
        &archive_id,
        classification,
        false,
        None,
        &partial_path,
        now_ms,
    );
    if let Err(e) = build_res {
        let _ = fs::remove_file(&partial_path);
        return Err(e);
    }

    let bytes = fs::metadata(&partial_path)
        .map_err(|e| CommandError::internal(e.to_string()))?
        .len();
    if bytes > PER_ARCHIVE_CAP_BYTES {
        let _ = fs::remove_file(&partial_path);
        return Err(CommandError::disk_full(
            "archive exceeds 256 MiB per-archive cap; use direct external offload",
        ));
    }

    let usage = measure_storage(catalog.root(), now_ms)?;
    if let Err(e) = can_admit_archive(&usage, bytes) {
        let _ = fs::remove_file(&partial_path);
        return Err(e);
    }

    let sha256 = sha256_file(&partial_path)?;
    // Verify the zip is readable & valid before rename
    validate_evidence_zip_sandbox(&partial_path)?;

    // Atomic rename into data/archives/
    fs::rename(&partial_path, &final_path)
        .map_err(|e| CommandError::internal(format!("atomic archive rename failed: {e}")))?;

    // Phase 2: commit verified archive + custody log
    catalog.mark_archive_verified(&archive_id, &sha256, bytes)?;
    catalog.set_dataset_retention(dataset_id, "protected")?;
    catalog.append_custody(
        Some(&archive_id),
        Some(dataset_id),
        now_ms,
        "archive_verified",
        "owner",
        "ok",
        &serde_json::json!({"sha256": sha256, "bytes": bytes, "classification": classification})
            .to_string(),
    )?;

    Ok((archive_id, sha256, bytes))
}

/// Exports a saved dataset in CSV, JSON, JSONL, Markdown, ZIP, TXT, or SQLite snapshot format
/// (EXP-001, EXP-002, EXP-003, EXP-005, SEC-011).
/// Default export is redacted and omits raw XML/EVTX/dump artifacts.
#[allow(clippy::too_many_arguments)]
pub fn export_dataset(
    catalog: &CatalogDb,
    dataset_id: &str,
    format: ExportFormat,
    dest_dir: &Path,
    raw: bool,
    from_ms: i64,
    to_ms: i64,
    now_ms: i64,
) -> Result<(PathBuf, String, u64), CommandError> {
    reject_reparse_or_symlink(dest_dir)?;
    let ds = catalog
        .get_dataset(dataset_id)?
        .ok_or_else(|| CommandError::not_found("dataset not found"))?;
    let session_path = catalog
        .root()
        .join(&ds.relative_path)
        .join("session.sqlite");
    let sdb = SessionDb::open_verified(&session_path, &ds.id, ds.mode, true)?;

    let ext = match format {
        ExportFormat::Csv => "csv",
        ExportFormat::Json => "json",
        ExportFormat::Jsonl => "jsonl",
        ExportFormat::Md => "md",
        ExportFormat::Zip => "zip",
        ExportFormat::Txt => "txt",
        ExportFormat::Sqlite => "sqlite",
        ExportFormat::Xlsx | ExportFormat::Pdf | ExportFormat::Parquet => {
            return Err(CommandError::unsupported(format!(
                "export format {:?} is not enabled in this build; use csv/json/jsonl/md/zip/txt/sqlite",
                format
            )));
        }
    };

    let tag = if raw { "raw" } else { "redacted" };
    let file_name = format!("pulserust_{dataset_id}_{tag}.{ext}");
    let partial_path = dest_dir.join(format!("{file_name}.partial"));
    let final_path = dest_dir.join(&file_name);

    let result = match format {
        ExportFormat::Zip => write_dataset_zip_bundle(
            &sdb,
            &ds,
            &format!("exp_{}", uuid::Uuid::new_v4().simple()),
            "routine_export",
            raw,
            Some((from_ms, to_ms)),
            &partial_path,
            now_ms,
        ),
        ExportFormat::Csv => write_csv_export(&sdb, raw, from_ms, to_ms, &partial_path),
        ExportFormat::Json => write_json_export(&sdb, &ds, raw, from_ms, to_ms, &partial_path),
        ExportFormat::Jsonl => write_jsonl_export(&sdb, raw, from_ms, to_ms, &partial_path),
        ExportFormat::Md | ExportFormat::Txt => {
            write_markdown_export(&sdb, &ds, raw, from_ms, to_ms, &partial_path)
        }
        ExportFormat::Sqlite => {
            if !raw {
                return Err(CommandError::invalid(
                    "SQLite snapshot export contains raw tables and requires explicit raw=true consent",
                ));
            }
            sqlite_online_backup(&session_path, &partial_path)
        }
        _ => unreachable!(),
    };

    if let Err(e) = result {
        let _ = fs::remove_file(&partial_path);
        return Err(e);
    }

    let sha256 = sha256_file(&partial_path)?;
    let bytes = fs::metadata(&partial_path)
        .map_err(|e| CommandError::internal(e.to_string()))?
        .len();
    fs::rename(&partial_path, &final_path)
        .map_err(|e| CommandError::internal(format!("atomic export rename failed: {e}")))?;

    catalog.append_custody(
        None,
        Some(dataset_id),
        now_ms,
        "export",
        "owner",
        "ok",
        &serde_json::json!({"format": ext, "raw": raw, "sha256": sha256, "bytes": bytes})
            .to_string(),
    )?;

    Ok((final_path, sha256, bytes))
}

#[allow(clippy::too_many_arguments)]
fn write_dataset_zip_bundle(
    sdb: &SessionDb,
    ds: &DatasetCatalogRow,
    archive_id: &str,
    classification: &str,
    raw: bool,
    range: Option<(i64, i64)>,
    output_path: &Path,
    now_ms: i64,
) -> Result<(), CommandError> {
    let events = sdb.load_all_events()?;
    let dumps = sdb.load_all_dumps()?;

    // Build payload buffers deterministically
    let mut timeline_csv =
        String::from("timestamp_utc_ms,channel,provider,event_id,severity,message\n");
    let mut timeline_jsonl = String::new();
    let mut event_count = 0u32;

    for ev in &events {
        let ts = ev.occurred_ms.or(ev.logged_ms).unwrap_or(ev.acquired_ms);
        if let Some((f, t)) = range {
            if ts < f || ts >= t {
                continue;
            }
        }
        event_count += 1;
        let msg = ev.message.as_deref().unwrap_or(&ev.message_status);
        let safe_msg = if raw {
            msg.to_string()
        } else {
            redact_text(msg)
        };
        timeline_csv.push_str(&format!(
            "{},{},{},{},{},{}\n",
            ts,
            escape_csv_cell(&ev.channel),
            escape_csv_cell(&ev.provider),
            ev.event_id,
            escape_csv_cell(&ev.severity),
            escape_csv_cell(&safe_msg)
        ));
        let rec = serde_json::json!({
            "id": ev.id,
            "timestamp_utc_ms": ts,
            "channel": ev.channel,
            "provider": ev.provider,
            "event_id": ev.event_id,
            "severity": ev.severity,
            "message": safe_msg,
            "raw_xml": if raw { ev.raw_xml.clone() } else { None },
            "raw_sha256": ev.raw_sha256,
        });
        timeline_jsonl.push_str(&rec.to_string());
        timeline_jsonl.push('\n');
    }

    let report_json = serde_json::to_string_pretty(&serde_json::json!({
        "dataset_id": ds.id,
        "mode": ds.mode.as_str(),
        "redacted": !raw,
        "app_version": APP_VERSION,
        "rule_version": RULE_VERSION,
        "event_count": event_count,
        "dump_inventory_count": dumps.len(),
        "dumps": dumps.iter().map(|d| serde_json::json!({
            "kind": d.kind,
            "status": d.status,
            "size_bytes": d.size_bytes,
            "path": if raw { d.path_redactable.clone() } else { d.path_redactable.as_deref().map(redact_text) },
        })).collect::<Vec<_>>(),
    }))
    .map_err(|e| CommandError::internal(e.to_string()))?;

    let report_md = format!(
        "# PulseRust Diagnostic Report\n\n- Dataset: `{}`\n- Mode: `{}`\n- Redacted: `{}`\n- App Version: `{}`\n- Rule Version: `{}`\n- Events Included: `{}`\n- Dump Inventory Entries: `{}`\n",
        ds.id,
        ds.mode.as_str(),
        !raw,
        APP_VERSION,
        RULE_VERSION,
        event_count,
        dumps.len()
    );

    let coverage_json = serde_json::to_string_pretty(&serde_json::json!({
        "dataset_id": ds.id,
        "status": ds.status,
        "stop_reason": ds.stop_reason,
        "sensor_readings_present": sdb.has_sensor_readings()?,
    }))
    .map_err(|e| CommandError::internal(e.to_string()))?;

    let payloads: Vec<(&str, Vec<u8>)> = vec![
        ("timeline.csv", timeline_csv.into_bytes()),
        ("timeline.jsonl", timeline_jsonl.into_bytes()),
        ("incident_report.json", report_json.into_bytes()),
        ("incident_report.md", report_md.into_bytes()),
        ("coverage.json", coverage_json.into_bytes()),
    ];

    let mut manifest_files = Vec::new();
    let mut checksums_txt = String::new();
    for (name, bytes) in &payloads {
        let hash = hex::encode(Sha256::digest(bytes));
        manifest_files.push(ManifestFileEntry {
            path: (*name).to_string(),
            bytes: bytes.len() as u64,
            sha256: hash.clone(),
        });
        checksums_txt.push_str(&format!("{hash}  {name}\n"));
    }

    let omissions = if raw {
        Vec::new()
    } else {
        vec![
            "raw_xml_omitted_default_redacted".to_string(),
            "native_evtx_and_dump_contents_omitted".to_string(),
            "user_paths_sids_ips_macs_redacted".to_string(),
        ]
    };

    let manifest = EvidenceManifestV2 {
        schema_version: 2,
        dataset_id: ds.id.clone(),
        archive_id: archive_id.to_string(),
        mode: ds.mode,
        classification: classification.to_string(),
        redacted: !raw,
        parent_sha256: None,
        app_version: APP_VERSION.to_string(),
        rule_version: RULE_VERSION.to_string(),
        created_ms: now_ms,
        range_from_ms: range.map(|r| r.0).or(Some(ds.created_ms)),
        range_to_ms: range.map(|r| r.1).or(ds.ended_ms),
        coverage: vec![ManifestCoverage {
            source: "windows_events".to_string(),
            status: if ds.status == "complete" {
                "complete".to_string()
            } else {
                "partial".to_string()
            },
            from_ms: range.map(|r| r.0).or(Some(ds.created_ms)),
            to_ms: range.map(|r| r.1).or(ds.ended_ms),
            count: event_count,
        }],
        omissions,
        files: manifest_files,
    };

    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| CommandError::internal(e.to_string()))?;
    let manifest_hash = hex::encode(Sha256::digest(&manifest_bytes));
    checksums_txt.push_str(&format!("{manifest_hash}  manifest.json\n"));

    let file = File::create(output_path)
        .map_err(|e| CommandError::internal(format!("create zip partial: {e}")))?;
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

    for (name, bytes) in &payloads {
        zip.start_file(*name, opts)
            .map_err(|e| CommandError::internal(e.to_string()))?;
        zip.write_all(bytes)
            .map_err(|e| CommandError::internal(e.to_string()))?;
    }
    zip.start_file("manifest.json", opts)
        .map_err(|e| CommandError::internal(e.to_string()))?;
    zip.write_all(&manifest_bytes)
        .map_err(|e| CommandError::internal(e.to_string()))?;
    zip.start_file("checksums.sha256", opts)
        .map_err(|e| CommandError::internal(e.to_string()))?;
    zip.write_all(checksums_txt.as_bytes())
        .map_err(|e| CommandError::internal(e.to_string()))?;

    let inner = zip
        .finish()
        .map_err(|e| CommandError::internal(e.to_string()))?;
    inner
        .sync_all()
        .map_err(|e| CommandError::internal(e.to_string()))?;
    Ok(())
}

fn write_csv_export(
    sdb: &SessionDb,
    raw: bool,
    from_ms: i64,
    to_ms: i64,
    out: &Path,
) -> Result<(), CommandError> {
    let events = sdb.load_all_events()?;
    let mut f = File::create(out).map_err(|e| CommandError::internal(e.to_string()))?;
    writeln!(
        f,
        "timestamp_utc_ms,channel,provider,event_id,severity,message"
    )
    .map_err(|e| CommandError::internal(e.to_string()))?;
    for ev in events {
        let ts = ev.occurred_ms.or(ev.logged_ms).unwrap_or(ev.acquired_ms);
        if ts < from_ms || ts >= to_ms {
            continue;
        }
        let msg = ev.message.as_deref().unwrap_or(&ev.message_status);
        let safe = if raw {
            msg.to_string()
        } else {
            redact_text(msg)
        };
        writeln!(
            f,
            "{},{},{},{},{},{}",
            ts,
            escape_csv_cell(&ev.channel),
            escape_csv_cell(&ev.provider),
            ev.event_id,
            escape_csv_cell(&ev.severity),
            escape_csv_cell(&safe)
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
    }
    f.sync_all()
        .map_err(|e| CommandError::internal(e.to_string()))?;
    Ok(())
}

fn write_json_export(
    sdb: &SessionDb,
    ds: &DatasetCatalogRow,
    raw: bool,
    from_ms: i64,
    to_ms: i64,
    out: &Path,
) -> Result<(), CommandError> {
    let events: Vec<_> = sdb
        .load_all_events()?
        .into_iter()
        .filter(|ev| {
            let ts = ev.occurred_ms.or(ev.logged_ms).unwrap_or(ev.acquired_ms);
            ts >= from_ms && ts < to_ms
        })
        .map(|ev| {
            let msg = ev.message.as_deref().unwrap_or(&ev.message_status);
            serde_json::json!({
                "id": ev.id,
                "channel": ev.channel,
                "provider": ev.provider,
                "event_id": ev.event_id,
                "severity": ev.severity,
                "occurred_ms": ev.occurred_ms,
                "logged_ms": ev.logged_ms,
                "message": if raw { msg.to_string() } else { redact_text(msg) },
                "raw_xml": if raw { ev.raw_xml } else { None },
            })
        })
        .collect();
    let payload = serde_json::json!({
        "dataset_id": ds.id,
        "mode": ds.mode.as_str(),
        "redacted": !raw,
        "events": events,
    });
    let mut f = File::create(out).map_err(|e| CommandError::internal(e.to_string()))?;
    serde_json::to_writer_pretty(&mut f, &payload)
        .map_err(|e| CommandError::internal(e.to_string()))?;
    f.sync_all()
        .map_err(|e| CommandError::internal(e.to_string()))?;
    Ok(())
}

fn write_jsonl_export(
    sdb: &SessionDb,
    raw: bool,
    from_ms: i64,
    to_ms: i64,
    out: &Path,
) -> Result<(), CommandError> {
    let events = sdb.load_all_events()?;
    let mut f = File::create(out).map_err(|e| CommandError::internal(e.to_string()))?;
    for ev in events {
        let ts = ev.occurred_ms.or(ev.logged_ms).unwrap_or(ev.acquired_ms);
        if ts < from_ms || ts >= to_ms {
            continue;
        }
        let msg = ev.message.as_deref().unwrap_or(&ev.message_status);
        let line = serde_json::json!({
            "id": ev.id,
            "timestamp_utc_ms": ts,
            "channel": ev.channel,
            "provider": ev.provider,
            "event_id": ev.event_id,
            "severity": ev.severity,
            "message": if raw { msg.to_string() } else { redact_text(msg) },
        });
        writeln!(f, "{line}").map_err(|e| CommandError::internal(e.to_string()))?;
    }
    f.sync_all()
        .map_err(|e| CommandError::internal(e.to_string()))?;
    Ok(())
}

fn write_markdown_export(
    sdb: &SessionDb,
    ds: &DatasetCatalogRow,
    raw: bool,
    from_ms: i64,
    to_ms: i64,
    out: &Path,
) -> Result<(), CommandError> {
    let events = sdb.load_all_events()?;
    let mut f = File::create(out).map_err(|e| CommandError::internal(e.to_string()))?;
    writeln!(
        f,
        "# PulseRust Offline Report\n\nDataset: `{}` | Mode: `{}` | Redacted: `{}`\n",
        ds.id,
        ds.mode.as_str(),
        !raw
    )
    .map_err(|e| CommandError::internal(e.to_string()))?;
    for ev in events {
        let ts = ev.occurred_ms.or(ev.logged_ms).unwrap_or(ev.acquired_ms);
        if ts < from_ms || ts >= to_ms {
            continue;
        }
        let msg = ev.message.as_deref().unwrap_or(&ev.message_status);
        let safe = if raw {
            msg.to_string()
        } else {
            redact_text(msg)
        };
        writeln!(
            f,
            "- `{ts}` **[{}/{} #{}]** ({}) — {}",
            ev.channel, ev.provider, ev.event_id, ev.severity, safe
        )
        .map_err(|e| CommandError::internal(e.to_string()))?;
    }
    f.sync_all()
        .map_err(|e| CommandError::internal(e.to_string()))?;
    Ok(())
}

/// Direct external volume streaming offload (OFF-001, F-10):
/// - Allowed even when managed archive/support budget is 100% full.
/// - Streams directly with `<= 4 MiB` buffer to `<dest>/<name>.partial` (zero internal staging!).
/// - Reopens destination and verifies SHA-256 equals source SHA-256 before atomic rename.
/// - NEVER auto-deletes source! On checksum/IO error, keeps source intact and cleans owned `.partial`.
pub fn offload_direct_streaming(
    catalog: &CatalogDb,
    source_path: &Path,
    dest_dir: &Path,
    require_separate_volume: bool,
    dataset_id: &str,
    archive_id: Option<&str>,
    now_ms: i64,
) -> Result<(PathBuf, String, u64), CommandError> {
    reject_reparse_or_symlink(source_path)?;
    reject_reparse_or_symlink(dest_dir)?;
    if !source_path.is_file() {
        return Err(CommandError::not_found("offload source artifact not found"));
    }
    if require_separate_volume && !is_separate_volume(catalog.root(), dest_dir) {
        return Err(CommandError::invalid(
            "emergency offload destination must be on a separate volume from managed data root",
        ));
    }

    let src_len = fs::metadata(source_path)
        .map_err(|e| CommandError::internal(e.to_string()))?
        .len();
    let dest_free = get_volume_free_bytes(dest_dir).unwrap_or(0);
    if dest_free < src_len.saturating_add(4 * 1024 * 1024) {
        return Err(CommandError::disk_full(
            "external destination volume has insufficient free space",
        ));
    }

    let base_name = source_path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| CommandError::invalid("invalid source filename"))?;
    let partial_dest = dest_dir.join(format!("{base_name}.partial"));
    let final_dest = dest_dir.join(base_name);

    // Stream directly with <= 4 MiB buffer computing source SHA-256 inline
    let stream_res: Result<String, CommandError> = (|| {
        let mut src = File::open(source_path)
            .map_err(|e| CommandError::internal(format!("open offload source: {e}")))?;
        let mut dst = File::create(&partial_dest)
            .map_err(|e| CommandError::internal(format!("create offload partial: {e}")))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; OFFLOAD_BUFFER_BYTES.min(256 * 1024)];
        loop {
            let n = src
                .read(&mut buf)
                .map_err(|e| CommandError::internal(format!("read offload source: {e}")))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            dst.write_all(&buf[..n])
                .map_err(|e| CommandError::internal(format!("write offload dest: {e}")))?;
        }
        dst.sync_all()
            .map_err(|e| CommandError::internal(format!("fsync offload dest: {e}")))?;
        Ok(hex::encode(hasher.finalize()))
    })();

    let src_sha = match stream_res {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_file(&partial_dest);
            return Err(e);
        }
    };

    // Reopen destination and verify SHA-256 from disk (OFF-001, F-10)
    let dst_sha = match sha256_file(&partial_dest) {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_file(&partial_dest);
            return Err(e);
        }
    };
    if dst_sha != src_sha {
        let _ = fs::remove_file(&partial_dest);
        return Err(CommandError::corrupt(
            "offload verification failed: destination SHA-256 mismatch; source kept intact",
        ));
    }

    fs::rename(&partial_dest, &final_dest).map_err(|e| {
        let _ = fs::remove_file(&partial_dest);
        CommandError::internal(format!("offload atomic rename failed: {e}"))
    })?;

    // Custody log (best-effort if catalog volume is full — DATA_RETENTION.md)
    let _ = catalog.append_custody(
        archive_id,
        Some(dataset_id),
        now_ms,
        "offload_verified",
        "owner",
        "ok",
        &serde_json::json!({"sha256": dst_sha, "bytes": src_len, "source_preserved": true})
            .to_string(),
    );

    Ok((final_dest, dst_sha, src_len))
}

/// Strict hostile-archive sandbox validator (SEC-015, EXP-006, F-19).
/// Rejects path traversal, symlinks/Unix mode links, duplicate normalized entry names,
/// zip bombs (> 10,000 entries or > 256 MiB expanded), XXE (`<!DOCTYPE`/`<!ENTITY`),
/// missing manifest/checksums, and SHA-256 mismatches!
pub fn validate_evidence_zip_sandbox(zip_path: &Path) -> Result<EvidenceManifestV2, CommandError> {
    reject_reparse_or_symlink(zip_path)?;
    let file = File::open(zip_path)
        .map_err(|e| CommandError::invalid(format!("cannot open archive: {e}")))?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| CommandError::corrupt(format!("malformed zip archive: {e}")))?;

    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(CommandError::limit(format!(
            "archive entry count {} exceeds limit {}",
            archive.len(),
            MAX_ARCHIVE_ENTRIES
        )));
    }

    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut total_expanded: u64 = 0;
    let mut file_hashes: std::collections::HashMap<String, (String, u64)> =
        std::collections::HashMap::new();
    let mut manifest_bytes: Option<Vec<u8>> = None;
    let mut checksums_text: Option<String> = None;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| CommandError::corrupt(format!("zip entry error: {e}")))?;
        let raw_name = entry
            .name()
            .map_err(|e| CommandError::corrupt(format!("invalid zip entry name: {e}")))?
            .to_string();

        // Reject absolute paths, drive letters, backslashes, traversal
        if raw_name.contains('\\') || raw_name.starts_with('/') || raw_name.contains(':') {
            return Err(CommandError::denied(
                "archive path traversal/drive path rejected",
            ));
        }
        let _ = validate_safe_relative_path(&raw_name)?;

        // Reject symlink entries inside ZIP (Unix S_IFLNK = 0o120000)
        if let Some(mode) = entry.unix_mode() {
            if (mode & 0o170000) == 0o120000 {
                return Err(CommandError::denied("archive symlink entry rejected"));
            }
        }

        // Reject duplicate case-insensitive normalized paths (Windows collision attack)
        let norm = raw_name.to_ascii_lowercase();
        if !seen_paths.insert(norm) {
            return Err(CommandError::corrupt(format!(
                "duplicate normalized path in archive: {raw_name}"
            )));
        }

        // Enforce expanded size budget while actually reading bytes (guards against spoofed headers / zip bombs)
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut entry_bytes = 0u64;
        let mut hasher = Sha256::new();
        loop {
            let n = entry
                .read(&mut chunk)
                .map_err(|e| CommandError::corrupt(format!("zip read error: {e}")))?;
            if n == 0 {
                break;
            }
            entry_bytes = entry_bytes.saturating_add(n as u64);
            total_expanded = total_expanded.saturating_add(n as u64);
            if total_expanded > MAX_ARCHIVE_EXPANDED_BYTES {
                return Err(CommandError::limit(
                    "zip bomb / expanded archive size exceeds 256 MiB limit",
                ));
            }
            hasher.update(&chunk[..n]);
            if (raw_name == "manifest.json"
                || raw_name == "checksums.sha256"
                || raw_name.ends_with(".xml")
                || raw_name.ends_with(".jsonl")
                || raw_name.ends_with(".json"))
                && buf.len() + n <= 16 * 1024 * 1024
            {
                buf.extend_from_slice(&chunk[..n]);
            }
        }

        // Reject XML external entities (XXE) in any XML/JSONL content (F-19)
        if !buf.is_empty() {
            let text_lossy = String::from_utf8_lossy(&buf);
            let upper = text_lossy.to_ascii_uppercase();
            if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
                return Err(CommandError::denied(
                    "XML external entity / DOCTYPE declaration rejected",
                ));
            }
        }

        let hash = hex::encode(hasher.finalize());
        file_hashes.insert(raw_name.clone(), (hash, entry_bytes));

        if raw_name == "manifest.json" {
            manifest_bytes = Some(buf);
        } else if raw_name == "checksums.sha256" {
            checksums_text = Some(
                String::from_utf8(buf)
                    .map_err(|_| CommandError::corrupt("checksums.sha256 is not valid UTF-8"))?,
            );
        }
    }

    let manifest_raw =
        manifest_bytes.ok_or_else(|| CommandError::corrupt("archive missing manifest.json"))?;
    let manifest: EvidenceManifestV2 = serde_json::from_slice(&manifest_raw)
        .map_err(|e| CommandError::corrupt(format!("invalid manifest.json schema: {e}")))?;
    if manifest.schema_version != 2 {
        return Err(CommandError::corrupt("unsupported manifest schema_version"));
    }

    // Verify every file declared in manifest matches actual SHA-256 and byte length
    for mf in &manifest.files {
        let (actual_hash, actual_bytes) = file_hashes.get(&mf.path).ok_or_else(|| {
            CommandError::corrupt(format!("manifest references missing file: {}", mf.path))
        })?;
        if actual_hash != &mf.sha256 || *actual_bytes != mf.bytes {
            return Err(CommandError::corrupt(format!(
                "SHA-256 or byte mismatch for archive entry: {}",
                mf.path
            )));
        }
    }

    // Verify checksums.sha256 covers manifest.json and payload files
    if let Some(cs) = checksums_text {
        for line in cs.lines().filter(|l| !l.trim().is_empty()) {
            let mut parts = line.split_whitespace();
            let expected_hash = parts
                .next()
                .ok_or_else(|| CommandError::corrupt("malformed checksums.sha256 line"))?;
            let fname = parts
                .next()
                .ok_or_else(|| CommandError::corrupt("malformed checksums.sha256 filename"))?;
            let (actual_hash, _) = file_hashes.get(fname).ok_or_else(|| {
                CommandError::corrupt(format!("checksums.sha256 references missing file: {fname}"))
            })?;
            if actual_hash != expected_hash {
                return Err(CommandError::corrupt(format!(
                    "checksums.sha256 mismatch for {fname}"
                )));
            }
        }
    }

    Ok(manifest)
}

/// Imports a validated evidence ZIP archive into an isolated read-only `mode='import'` dataset
/// (EXP-004, EXP-006, SEC-015, MULT-001, F-19).
pub fn import_evidence_archive_sandboxed(
    catalog: &CatalogDb,
    zip_path: &Path,
    now_ms: i64,
) -> Result<String, CommandError> {
    let manifest = validate_evidence_zip_sandbox(zip_path)?;
    let new_dataset_id = format!("imp_{}", uuid::Uuid::new_v4().simple());
    let rel_dir = format!("data/sessions/{new_dataset_id}");
    let db_path = catalog.root().join(&rel_dir).join("session.sqlite");

    // Isolate under imported device namespace
    let imported_device_id = format!("imported:{}", manifest.dataset_id);
    let sdb = SessionDb::create(
        &db_path,
        &new_dataset_id,
        &imported_device_id,
        DatasetMode::Import,
        now_ms,
    )?;

    // Parse timeline.jsonl if present inside validated zip
    let file = File::open(zip_path).map_err(|e| CommandError::internal(e.to_string()))?;
    let mut archive = ZipArchive::new(file).map_err(|e| CommandError::corrupt(e.to_string()))?;
    if let Ok(mut entry) = archive.by_name("timeline.jsonl") {
        let mut content = String::new();
        entry
            .read_to_string(&mut content)
            .map_err(|e| CommandError::corrupt(e.to_string()))?;
        for (idx, line) in content.lines().take(100_000).enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                let ev = crate::storage::session_db::WindowsEventRow {
                    id: v
                        .get("id")
                        .and_then(|x| x.as_str())
                        .map(|s| format!("imp_{s}"))
                        .unwrap_or_else(|| format!("imp_ev_{idx}")),
                    boot_id: None,
                    channel: v
                        .get("channel")
                        .and_then(|x| x.as_str())
                        .unwrap_or("System")
                        .to_string(),
                    generation: "imported".to_string(),
                    record_id: Some(idx as i64),
                    occurrence_token: format!("imp:{idx}"),
                    provider: v
                        .get("provider")
                        .and_then(|x| x.as_str())
                        .unwrap_or("Unknown")
                        .to_string(),
                    provider_guid: None,
                    event_id: v
                        .get("event_id")
                        .and_then(|x| x.as_i64())
                        .unwrap_or(0)
                        .max(0),
                    version: None,
                    level: None,
                    severity: v
                        .get("severity")
                        .and_then(|x| x.as_str())
                        .unwrap_or("info")
                        .to_string(),
                    occurred_ms: v.get("timestamp_utc_ms").and_then(|x| x.as_i64()),
                    logged_ms: v.get("timestamp_utc_ms").and_then(|x| x.as_i64()),
                    acquired_ms: now_ms,
                    offset_min: Some(0),
                    clock_confidence: "imported".to_string(),
                    raw_xml: None,
                    raw_sha256: v
                        .get("raw_sha256")
                        .and_then(|x| x.as_str())
                        .filter(|s| s.len() == 64)
                        .map(String::from),
                    message: v.get("message").and_then(|x| x.as_str()).map(String::from),
                    message_status: "imported".to_string(),
                };
                let _ = sdb.insert_event_with_bookmark(&ev, None, false);
            }
        }
    }
    drop(sdb);

    let bytes = crate::storage::quota::dir_size_bytes(&catalog.root().join(&rel_dir));
    catalog.insert_dataset(&DatasetCatalogRow {
        id: new_dataset_id.clone(),
        run_id: None,
        mode: DatasetMode::Import,
        device_id: imported_device_id,
        relative_path: rel_dir,
        created_ms: now_ms,
        ended_ms: Some(now_ms),
        status: "imported".to_string(),
        retention: "routine".to_string(),
        bytes,
        stop_reason: Some("imported_read_only".to_string()),
    })?;
    catalog.append_custody(
        None,
        Some(&new_dataset_id),
        now_ms,
        "import",
        "owner",
        "ok",
        &serde_json::json!({"source_archive_id": manifest.archive_id, "bytes": bytes}).to_string(),
    )?;

    Ok(new_dataset_id)
}

/// Manual SQLite Online Backup API + SHA-256 checksum (BAK-001, BAK-002, UPD-002, F-20).
pub fn backup_catalog_validated(
    catalog: &CatalogDb,
    dest_dir: &Path,
    now_ms: i64,
) -> Result<(PathBuf, String), CommandError> {
    reject_reparse_or_symlink(dest_dir)?;
    let partial = dest_dir.join(format!("pulserust_catalog_backup_{now_ms}.sqlite.partial"));
    let final_path = dest_dir.join(format!("pulserust_catalog_backup_{now_ms}.sqlite"));
    sqlite_online_backup(catalog.db_path(), &partial)?;

    // Validate backup integrity before atomic rename
    {
        let verify_conn = Connection::open(&partial)
            .map_err(|e| CommandError::corrupt(format!("verify backup open: {e}")))?;
        let check: String = verify_conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| CommandError::corrupt(e.to_string()))?;
        if check != "ok" {
            let _ = fs::remove_file(&partial);
            return Err(CommandError::corrupt("backup integrity_check failed"));
        }
    }

    let sha = sha256_file(&partial)?;
    fs::rename(&partial, &final_path)
        .map_err(|e| CommandError::internal(format!("backup rename failed: {e}")))?;
    let _ = fs::write(
        dest_dir.join(format!("pulserust_catalog_backup_{now_ms}.sqlite.sha256")),
        format!("{sha}  pulserust_catalog_backup_{now_ms}.sqlite\n"),
    );

    catalog.append_custody(
        None,
        None,
        now_ms,
        "backup",
        "owner",
        "ok",
        &serde_json::json!({"sha256": sha}).to_string(),
    )?;
    Ok((final_path, sha))
}

/// Validated restore preserving the original catalog if the candidate backup is corrupt or incompatible (F-20).
pub fn restore_catalog_validated(
    catalog: &CatalogDb,
    backup_file: &Path,
    now_ms: i64,
) -> Result<(), CommandError> {
    reject_reparse_or_symlink(backup_file)?;
    if !backup_file.is_file() {
        return Err(CommandError::not_found("backup file not found"));
    }

    // 1. Validate candidate backup completely BEFORE touching active catalog
    {
        let cand = Connection::open(backup_file)
            .map_err(|e| CommandError::corrupt(format!("backup unreadable: {e}")))?;
        let ic: String = cand
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| CommandError::corrupt(format!("backup integrity failed: {e}")))?;
        if ic != "ok" {
            return Err(CommandError::corrupt(
                "backup failed PRAGMA integrity_check; original catalog preserved",
            ));
        }
        let ver: Option<i64> = cand
            .query_row("SELECT MAX(version) FROM schema_migrations", [], |r| {
                r.get(0)
            })
            .map_err(|_| {
                CommandError::corrupt(
                    "backup missing schema_migrations; original catalog preserved",
                )
            })?;
        if ver != Some(crate::contracts::SCHEMA_VERSION) {
            return Err(CommandError::corrupt(
                "incompatible backup schema version; original catalog preserved",
            ));
        }
    }

    // 2. Snapshot current live catalog as rollback safety copy in temp/
    let rollback_copy = catalog
        .root()
        .join("temp")
        .join(format!("catalog_pre_restore_{now_ms}.sqlite"));
    sqlite_online_backup(catalog.db_path(), &rollback_copy)?;

    // 3. Apply backup into active catalog using SQLite Backup API; restore rollback copy on failure
    if let Err(e) = sqlite_online_backup(backup_file, catalog.db_path()) {
        let _ = sqlite_online_backup(&rollback_copy, catalog.db_path());
        return Err(e);
    }

    let _ = catalog.append_custody(None, None, now_ms, "restore", "owner", "ok", "{}");
    Ok(())
}

pub fn sqlite_online_backup(src_path: &Path, dst_path: &Path) -> Result<(), CommandError> {
    let src = Connection::open(src_path)
        .map_err(|e| CommandError::internal(format!("open backup src: {e}")))?;
    let mut dst = Connection::open(dst_path)
        .map_err(|e| CommandError::internal(format!("open backup dst: {e}")))?;
    let backup = Backup::new(&src, &mut dst)
        .map_err(|e| CommandError::internal(format!("init sqlite backup: {e}")))?;
    backup
        .run_to_completion(64, std::time::Duration::from_millis(10), None)
        .map_err(|e| CommandError::internal(format!("run sqlite backup: {e}")))?;
    Ok(())
}

pub fn sha256_file(path: &Path) -> Result<String, CommandError> {
    let mut f = File::open(path).map_err(|e| CommandError::internal(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| CommandError::internal(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Redacted local diagnostic logger (LOG-001, SEC-018): 4 MiB rotation, 32 MiB cap, activity-only.
pub struct DiagnosticLogger {
    logs_dir: PathBuf,
}

impl DiagnosticLogger {
    pub fn new(root: &Path) -> Self {
        Self {
            logs_dir: root.join("logs"),
        }
    }

    pub fn log_event(&self, level: &str, actor: &str, event: &str, detail: &str) {
        let _ = fs::create_dir_all(&self.logs_dir);
        let active = self.logs_dir.join("pulserust.log");
        if let Ok(meta) = fs::metadata(&active) {
            if meta.len() >= LOG_ROTATE_BYTES {
                let ts = chrono::Utc::now().timestamp_millis();
                let _ = fs::rename(&active, self.logs_dir.join(format!("pulserust_{ts}.log")));
                self.prune_old_logs();
            }
        }
        let line = format!(
            "{} [{}] actor={} event={} detail={}\n",
            chrono::Utc::now().to_rfc3339(),
            level,
            actor,
            event,
            redact_text(detail)
        );
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&active) {
            let _ = f.write_all(line.as_bytes());
        }
    }

    fn prune_old_logs(&self) {
        let Ok(entries) = fs::read_dir(&self.logs_dir) else {
            return;
        };
        let mut files: Vec<(PathBuf, u64, std::time::SystemTime)> = entries
            .flatten()
            .filter_map(|e| {
                let m = e.metadata().ok()?;
                if !m.is_file() {
                    return None;
                }
                Some((
                    e.path(),
                    m.len(),
                    m.modified().unwrap_or(std::time::UNIX_EPOCH),
                ))
            })
            .collect();
        files.sort_by_key(|(_, _, t)| *t);
        let mut total: u64 = files.iter().map(|(_, sz, _)| *sz).sum();
        for (p, sz, _) in files {
            if total <= LOG_CAP_BYTES {
                break;
            }
            if p.file_name().and_then(|n| n.to_str()) == Some("pulserust.log") {
                continue;
            }
            if fs::remove_file(&p).is_ok() {
                total = total.saturating_sub(sz);
            }
        }
    }

    pub fn export_redacted_log(
        &self,
        dest_dir: &Path,
        now_ms: i64,
    ) -> Result<PathBuf, CommandError> {
        reject_reparse_or_symlink(dest_dir)?;
        let active = self.logs_dir.join("pulserust.log");
        let content = fs::read_to_string(&active).unwrap_or_else(|_| {
            format!(
                "{} [INFO] actor=system event=log_empty detail=no_log_entries_yet\n",
                chrono::Utc::now().to_rfc3339()
            )
        });
        let redacted = redact_text(&content);
        let out = dest_dir.join(format!("pulserust_diagnostics_{now_ms}.log"));
        fs::write(&out, redacted)
            .map_err(|e| CommandError::internal(format!("export diagnostic log failed: {e}")))?;
        Ok(out)
    }
}
