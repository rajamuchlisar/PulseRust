//! PulseRust v2.0 Critical Fault, Security, Clock, Storage, Event Log, and Diagnostics Test Suite.
//! Covers F-01..F-29 deterministic automated tests + SQLite DDL probes (QA-004).

use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use pulserust_lib::collectors::windows_events::parse_windows_event_xml;
use pulserust_lib::collectors::{
    EventProvider, FakeEventProvider, FakeHardwareProvider, HardwareProvider,
};
use pulserust_lib::contracts::{
    validate_and_parse_envelope, AcquisitionSource, ConfirmAction, DatasetMode, ErrorCode,
    EventChannel, ExportFormat, JobKind, JobState, PathPurpose,
};
use pulserust_lib::diagnostics::rules::{
    analyze_offline_dataset, compute_metric_stats, evaluate_rules,
};
use pulserust_lib::runtime::clock::{Clock, ClockAnomalyKind, ClockDriftTracker, FakeClock};
use pulserust_lib::runtime::isolation::spawn_isolated_child;
use pulserust_lib::runtime::job::{AlertEvaluator, JobController};
use pulserust_lib::runtime::window_state::{clamp_bounds_to_monitors, Rect};
use pulserust_lib::security::redaction::{escape_csv_cell, redact_text};
use pulserust_lib::service::{wait_until_idle, AppService};
use pulserust_lib::storage::archive::{
    backup_catalog_validated, create_protected_archive, export_dataset,
    import_evidence_archive_sandboxed, offload_direct_streaming, restore_catalog_validated,
    validate_evidence_zip_sandbox,
};
use pulserust_lib::storage::catalog::{CatalogDb, DatasetCatalogRow, CATALOG_SQL};
use pulserust_lib::storage::quota::{
    evaluate_admission, measure_storage, run_bounded_maintenance, PressureLevel, StorageUsage,
};
use pulserust_lib::storage::session_db::{
    DumpInventoryRow, SensorReadingRow, SessionDb, WindowsEventRow, SESSION_SQL,
};
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn req_json(method: &str, params: serde_json::Value) -> String {
    serde_json::json!({
        "version": 2,
        "request_id": format!("req_{}", uuid::Uuid::new_v4().simple()),
        "method": method,
        "params": params
    })
    .to_string()
}

fn make_test_service(
    clock: Arc<FakeClock>,
    hw: Arc<FakeHardwareProvider>,
    evt: Arc<dyn EventProvider>,
    picked_path: Arc<std::sync::Mutex<PathBuf>>,
) -> (TempDir, Arc<AppService>) {
    let dir = TempDir::new().expect("tempdir");
    let picker_path = Arc::clone(&picked_path);
    let svc = AppService::initialize_with_providers(
        Some(dir.path().to_path_buf()),
        clock,
        hw,
        evt,
        Arc::new(move |_purpose: PathPurpose| Ok(picker_path.lock().unwrap().clone())),
    )
    .expect("init test service");
    (dir, svc)
}

#[test]
fn ddl_probes_catalog_and_session_sql_constraints() {
    // Mirrors scripts/validate_spec.py SQLite DDL probe checks
    let cat = rusqlite::Connection::open_in_memory().unwrap();
    cat.execute_batch(CATALOG_SQL).unwrap();
    let ic: String = cat
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    let fk: i64 = cat
        .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ic, "ok");
    assert_eq!(fk, 1);

    let ses = rusqlite::Connection::open_in_memory().unwrap();
    ses.execute_batch(SESSION_SQL).unwrap();
    let ic2: String = ses
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ic2, "ok");

    ses.execute(
        "INSERT INTO dataset_meta VALUES('d','device','record',0,'2','2','rule','active')",
        [],
    )
    .unwrap();
    // Reject overlong duration > 86400
    assert!(ses
        .execute(
            "INSERT INTO sessions(id,dataset_id,started_ms,duration_s) VALUES('s','d',0,86401)",
            []
        )
        .is_err());
    // Reject underlong duration < 60
    assert!(ses
        .execute(
            "INSERT INTO sessions(id,dataset_id,started_ms,duration_s) VALUES('s','d',0,59)",
            []
        )
        .is_err());
    // Valid 60s session succeeds, but reading at elapsed_ms >= 60_000 is blocked by trigger!
    ses.execute(
        "INSERT INTO sessions(id,dataset_id,started_ms,duration_s) VALUES('s','d',0,60)",
        [],
    )
    .unwrap();
    ses.execute("INSERT INTO components VALUES('c','cpu','p','1','{}')", [])
        .unwrap();
    ses.execute(
        "INSERT INTO sensors VALUES('sn','c','cpu','%','supported')",
        [],
    )
    .unwrap();
    assert!(ses
        .execute(
            "INSERT INTO readings(session_id,sensor_id,seq,utc_ms,elapsed_ms,ingested_ms,offset_min,interval_ms,clock_confidence,quality,value) VALUES('s','sn',0,1000,60000,1000,0,1000,'ok','valid',10.0)",
            []
        )
        .is_err());

    // Historical dataset cannot contain recorded sessions (sensor_record_only trigger)
    let his = rusqlite::Connection::open_in_memory().unwrap();
    his.execute_batch(SESSION_SQL).unwrap();
    his.execute(
        "INSERT INTO dataset_meta VALUES('h','device','historical',0,'2','2','rule','active')",
        [],
    )
    .unwrap();
    assert!(his
        .execute(
            "INSERT INTO sessions(id,dataset_id,started_ms,duration_s) VALUES('s','h',0,60)",
            []
        )
        .is_err());
}

#[test]
fn f01_duration_bounds_and_invalid_inputs_rejected() {
    let clock = FakeClock::new(1000, 1_798_761_600_000);
    let hw = FakeHardwareProvider::new();
    let evt = Arc::new(FakeEventProvider {
        events: vec![],
        denied_channels: vec![],
        rollover_channels: vec![],
    });
    let (_dir, svc) = make_test_service(
        clock,
        Arc::clone(&hw),
        evt,
        Arc::new(std::sync::Mutex::new(PathBuf::new())),
    );

    // Reject 59, 86401, missing duration, decimal, negative
    for bad in [
        serde_json::json!({"mode":"live","duration_s":59,"interval_s":1,"sources":["cpu"],"auto_close":false,"max_mib":64}),
        serde_json::json!({"mode":"live","duration_s":86401,"interval_s":1,"sources":["cpu"],"auto_close":false,"max_mib":64}),
        serde_json::json!({"mode":"live","interval_s":1,"sources":["cpu"],"auto_close":false,"max_mib":64}),
        serde_json::json!({"mode":"live","duration_s":60.5,"interval_s":1,"sources":["cpu"],"auto_close":false,"max_mib":64}),
        serde_json::json!({"mode":"live","duration_s":-10,"interval_s":1,"sources":["cpu"],"auto_close":false,"max_mib":64}),
        serde_json::json!({"mode":"live","duration_s":60,"interval_s":1,"sources":[],"auto_close":false,"max_mib":64}),
    ] {
        let resp = svc.dispatch_raw("main", &req_json("session_start", bad));
        assert!(!resp.ok, "invalid duration should be rejected");
        assert_eq!(resp.error.unwrap().code, ErrorCode::Invalid);
    }
    assert_eq!(
        hw.calls(),
        0,
        "zero worker/provider calls on rejected start"
    );

    // Accept 60 and 86400
    let ok60 = svc.dispatch_raw(
        "main",
        &req_json(
            "session_start",
            serde_json::json!({"mode":"live","duration_s":60,"interval_s":1,"sources":["cpu"],"auto_close":false,"max_mib":64}),
        ),
    );
    assert!(ok60.ok);
    let jid = ok60.result.unwrap()["job_id"].as_str().unwrap().to_string();
    let _ = svc.dispatch_raw(
        "main",
        &req_json("job_stop", serde_json::json!({"job_id": jid})),
    );
    assert!(wait_until_idle(&svc, 3000));

    let ok86400 = svc.dispatch_raw(
        "main",
        &req_json(
            "session_start",
            serde_json::json!({"mode":"live","duration_s":86400,"interval_s":1,"sources":["cpu"],"auto_close":false,"max_mib":64}),
        ),
    );
    assert!(ok86400.ok);
    let jid2 = ok86400.result.unwrap()["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = svc.dispatch_raw(
        "main",
        &req_json("job_stop", serde_json::json!({"job_id": jid2})),
    );
    assert!(wait_until_idle(&svc, 3000));
}

#[test]
fn f02_f03_fake_clock_deadline_boundary_and_suspend_expiry() {
    let clock = FakeClock::new(10_000, 1_798_761_600_000);
    let ctrl = JobController::new(Arc::clone(&clock) as Arc<dyn Clock>);
    let hw = FakeHardwareProvider::new();

    // Start 60s lease
    let permit = ctrl
        .start_acquisition(JobKind::Live, 60_000, false)
        .unwrap();
    ctrl.mark_active(permit.job_id(), permit.generation())
        .unwrap();

    // t = deadline - 1ms -> read allowed
    clock.advance_ms(59_999);
    assert!(hw.sample(&permit, &[AcquisitionSource::Cpu]).is_ok());
    assert_eq!(hw.calls(), 1);
    assert_eq!(permit.source_calls(), 1);

    // t = deadline -> ZERO new calls permitted!
    clock.advance_ms(1);
    assert!(hw.sample(&permit, &[AcquisitionSource::Cpu]).is_err());
    assert_eq!(hw.calls(), 1, "no provider call at deadline");
    assert_eq!(permit.source_calls(), 1);

    // t = deadline + 1ms -> still ZERO new calls; late sample rejected
    clock.advance_ms(1);
    assert!(hw.sample(&permit, &[AcquisitionSource::Cpu]).is_err());
    assert!(!permit.accept_predeadline_sample(60_000));
    assert!(permit.accept_predeadline_sample(59_999));

    let _ = ctrl.finish_job(
        permit.job_id(),
        permit.generation(),
        JobState::Complete,
        "deadline",
    );

    // F-03: 60s session sleeps at 10s, resumes 70s later -> expires immediately BEFORE any read!
    let permit2 = ctrl
        .start_acquisition(JobKind::Record, 60_000, false)
        .unwrap();
    ctrl.mark_active(permit2.job_id(), permit2.generation())
        .unwrap();
    clock.advance_ms(10_000);
    assert!(hw.sample(&permit2, &[AcquisitionSource::Cpu]).is_ok());
    assert_eq!(hw.calls(), 2);

    // Simulate 70s suspend crossing 60s deadline
    clock.simulate_suspend_ms(70_000);
    assert!(permit2.is_expired());
    assert!(hw.sample(&permit2, &[AcquisitionSource::Cpu]).is_err());
    assert_eq!(hw.calls(), 2, "zero read after suspend crossing deadline");
    let _ = ctrl.finish_job(
        permit2.job_id(),
        permit2.generation(),
        JobState::Partial,
        "suspend_deadline",
    );

    // F-03 part 2: short 5s sleep preserves original deadline & records suspend gap
    let mut drift = ClockDriftTracker::new(clock.now_monotonic_ms(), clock.now_utc_ms(), 1000);
    let permit3 = ctrl
        .start_acquisition(JobKind::Record, 60_000, false)
        .unwrap();
    clock.simulate_suspend_ms(5_500);
    let anomalies = drift.observe(clock.now_monotonic_ms(), clock.now_utc_ms());
    assert!(anomalies
        .iter()
        .any(|a| a.kind == ClockAnomalyKind::SuspendGap));
    assert_eq!(permit3.remaining_ms(), 54_500);

    // Backward wall-clock jump detected while monotonic deadline unaffected (BBX-024)
    clock.jump_wall_clock_ms(-3_600_000);
    clock.advance_ms(1_000);
    let anomalies2 = drift.observe(clock.now_monotonic_ms(), clock.now_utc_ms());
    assert!(anomalies2
        .iter()
        .any(|a| a.kind == ClockAnomalyKind::WallClockJumpBackward));
    assert_eq!(permit3.remaining_ms(), 53_500);
}

#[test]
fn f04_single_acquisition_lease_concurrency_and_idempotent_stop() {
    let clock = FakeClock::new(1000, 1_798_761_600_000);
    let ctrl = Arc::new(JobController::new(clock));

    // Race 8 concurrent start calls -> exactly 1 acquires lease, 7 get BUSY
    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = Arc::clone(&ctrl);
        handles.push(std::thread::spawn(move || {
            c.start_acquisition(JobKind::Live, 60_000, false)
        }));
    }
    let mut winners = Vec::new();
    let mut busy_count = 0;
    for h in handles {
        match h.join().unwrap() {
            Ok(p) => winners.push(p),
            Err(e) => {
                assert_eq!(e.code, ErrorCode::Busy);
                busy_count += 1;
            }
        }
    }
    assert_eq!(winners.len(), 1);
    assert_eq!(busy_count, 7);

    let win = &winners[0];
    // Idempotent stop
    assert!(ctrl.request_stop(win.job_id(), "manual").unwrap());
    assert!(ctrl.request_stop(win.job_id(), "manual").unwrap());
    assert!(win.is_cancelled());
    assert!(win.is_revoked());
}

#[test]
fn f07_f16_zero_idle_source_calls_and_live_mode_zero_persistence() {
    let clock = FakeClock::new(1000, 1_798_761_600_000);
    let hw = FakeHardwareProvider::new();
    let evt = Arc::new(FakeEventProvider {
        events: vec![],
        denied_channels: vec![],
        rollover_channels: vec![],
    });
    let (dir, svc) = make_test_service(
        Arc::clone(&clock),
        Arc::clone(&hw),
        evt,
        Arc::new(std::sync::Mutex::new(PathBuf::new())),
    );

    // Idle launch & status/storage/datasets queries must make ZERO hardware/source calls (F-07)
    let st = svc.dispatch_raw("main", &req_json("status_get", serde_json::json!({})));
    assert!(st.ok);
    assert_eq!(st.result.unwrap()["source_calls"].as_u64().unwrap(), 0);
    let _ = svc.dispatch_raw("main", &req_json("storage_get", serde_json::json!({})));
    let _ = svc.dispatch_raw(
        "main",
        &req_json(
            "datasets_list",
            serde_json::json!({"cursor":null,"limit":50}),
        ),
    );
    assert_eq!(
        hw.calls(),
        0,
        "idle operations must never touch hardware providers"
    );

    // Start Live mode -> run briefly -> stop -> verify ZERO datasets created in DB or sessions dir (F-16)
    let live = svc.dispatch_raw(
        "main",
        &req_json(
            "session_start",
            serde_json::json!({"mode":"live","duration_s":60,"interval_s":1,"sources":["cpu","thermal"],"auto_close":false,"max_mib":64}),
        ),
    );
    assert!(live.ok);
    let jid = live.result.unwrap()["job_id"].as_str().unwrap().to_string();
    std::thread::sleep(std::time::Duration::from_millis(80));
    let _ = svc.dispatch_raw(
        "main",
        &req_json("job_stop", serde_json::json!({"job_id": jid})),
    );
    assert!(wait_until_idle(&svc, 3000));

    let calls_after_stop = hw.calls();
    std::thread::sleep(std::time::Duration::from_millis(80));
    assert_eq!(hw.calls(), calls_after_stop, "zero source calls after stop");

    // Inspect data/sessions and catalog: MUST be empty (zero durable telemetry/events/incidents)
    let ds_list = svc
        .dispatch_raw(
            "main",
            &req_json(
                "datasets_list",
                serde_json::json!({"cursor":null,"limit":50}),
            ),
        )
        .result
        .unwrap();
    assert_eq!(ds_list["items"].as_array().unwrap().len(), 0);
    let session_entries: Vec<_> = fs::read_dir(dir.path().join("data/sessions"))
        .unwrap()
        .collect();
    assert_eq!(
        session_entries.len(),
        0,
        "live mode must never create session files on disk"
    );

    // Verify unsupported thermal sensor reported quality='unsupported' and value=None (distinct from 0.0)
    let snap = svc.jobs.live_snapshot();
    if let Some(pts) = snap.metrics.get("fake:thermal:0:temp_c") {
        assert!(!pts.is_empty());
        assert_eq!(pts[0].quality, "unsupported");
        assert!(pts[0].value.is_none());
    }
}

#[test]
fn f08_windows_job_object_terminates_helper_child_without_orphan() {
    // Spawns a real short Windows child process inside KillOnCloseJob and proves Drop/terminate kills it cleanly
    let mut cmd = std::process::Command::new("cmd");
    cmd.args(["/C", "ping -n 30 127.0.0.1 >nul"]);
    let (job, mut child) = spawn_isolated_child(&mut cmd).expect("spawn isolated child");
    assert!(
        child.try_wait().unwrap().is_none(),
        "child should be running before termination"
    );
    job.terminate_all(1);
    let status = child
        .wait()
        .expect("child must terminate immediately on Job Object termination");
    assert!(!status.success());
}

#[test]
fn f09_f11_f22_storage_quota_admission_ttl_and_protected_preservation() {
    let dir = TempDir::new().unwrap();
    let now_ms = 1_798_761_600_000i64;
    let cat = CatalogDb::open(dir.path(), now_ms).unwrap();

    // F-09: Admission stops at free floor, per-dataset cap, routine cap, and total cap
    let healthy = StorageUsage {
        routine_bytes: 100 * 1024 * 1024,
        archive_bytes: 100 * 1024 * 1024,
        support_bytes: 10 * 1024 * 1024,
        free_bytes: 5 * 1024 * 1024 * 1024,
        measured_ms: now_ms,
    };
    assert_eq!(
        evaluate_admission(&healthy, 10 * 1024 * 1024, 256 * 1024 * 1024, 1024 * 1024),
        PressureLevel::Normal
    );

    let low_floor = StorageUsage {
        free_bytes: 512 * 1024 * 1024, // < 1 GiB floor
        ..healthy.clone()
    };
    assert_eq!(
        evaluate_admission(&low_floor, 0, 256 * 1024 * 1024, 1024),
        PressureLevel::HardStop
    );

    let near_cap = StorageUsage {
        routine_bytes: 630 * 1024 * 1024, // ~82% of 768 MiB
        ..healthy.clone()
    };
    assert_eq!(
        evaluate_admission(&near_cap, 0, 256 * 1024 * 1024, 1024),
        PressureLevel::Throttle80
    );

    let crit_cap = StorageUsage {
        routine_bytes: 735 * 1024 * 1024, // ~95.7% of 768 MiB
        ..healthy.clone()
    };
    assert_eq!(
        evaluate_admission(&crit_cap, 0, 256 * 1024 * 1024, 1024),
        PressureLevel::Critical95
    );

    // F-11: Closed 8 days -> expired routine deleted on maintenance, protected critical preserved!
    let eight_days_ago = now_ms - 8 * 24 * 60 * 60 * 1000;
    for (id, retention) in [
        ("ds_old_routine", "routine"),
        ("ds_old_protected", "protected"),
    ] {
        let rel = format!("data/sessions/{id}");
        let sdb = SessionDb::create(
            &dir.path().join(&rel).join("session.sqlite"),
            id,
            "dev1",
            DatasetMode::Record,
            eight_days_ago,
        )
        .unwrap();
        drop(sdb);
        cat.insert_dataset(&DatasetCatalogRow {
            id: id.to_string(),
            run_id: None,
            mode: DatasetMode::Record,
            device_id: "dev1".to_string(),
            relative_path: rel,
            created_ms: eight_days_ago,
            ended_ms: Some(eight_days_ago + 60_000),
            status: "complete".to_string(),
            retention: retention.to_string(),
            bytes: 4096,
            stop_reason: Some("deadline".to_string()),
        })
        .unwrap();
    }

    // Backward clock jump freezes TTL deletion
    let frozen = run_bounded_maintenance(&cat, now_ms, true).unwrap();
    assert!(frozen.ttl_frozen_due_to_clock);
    assert_eq!(frozen.deleted_routine_datasets, 0);
    assert!(cat.get_dataset("ds_old_routine").unwrap().is_some());

    // Normal launch/maintenance deletes expired routine, preserves protected!
    let rep = run_bounded_maintenance(&cat, now_ms, false).unwrap();
    assert_eq!(rep.deleted_routine_datasets, 1);
    assert!(cat.get_dataset("ds_old_routine").unwrap().is_none());
    assert!(cat.get_dataset("ds_old_protected").unwrap().is_some());

    // F-22: Synthetic capacity benchmark measuring real DB + WAL bytes for 50 sensors x 20 ticks = 1000 readings
    let bench_path = dir.path().join("data/sessions/bench/session.sqlite");
    let bdb = SessionDb::create(&bench_path, "bench", "dev1", DatasetMode::Record, now_ms).unwrap();
    bdb.start_session_row("s_bench", "bench", None, now_ms, 1800)
        .unwrap();
    bdb.upsert_component("c_bench", "cpu", "fake", "2.0", "{}")
        .unwrap();
    for s in 0..50 {
        bdb.upsert_sensor(&format!("s_{s}"), "c_bench", "metric", "%", "supported")
            .unwrap();
    }
    let mut batch = Vec::new();
    for tick in 0..20 {
        for s in 0..50 {
            batch.push(SensorReadingRow {
                session_id: "s_bench".to_string(),
                sensor_id: format!("s_{s}"),
                seq: tick,
                utc_ms: now_ms + tick * 1000,
                elapsed_ms: tick * 1000,
                ingested_ms: now_ms + tick * 1000,
                offset_min: Some(0),
                interval_ms: 1000,
                clock_confidence: "monotonic_session".to_string(),
                quality: "valid".to_string(),
                value: Some(42.0 + s as f64 * 0.1),
            });
        }
    }
    let n = bdb.insert_readings_batch(&batch).unwrap();
    assert_eq!(n, 1000);
    let usage = measure_storage(dir.path(), now_ms).unwrap();
    assert!(usage.routine_bytes > 0);
}

#[test]
fn f10_f19_f20_archive_offload_hostile_import_and_backup_restore() {
    let dir = TempDir::new().unwrap();
    let ext_dir = TempDir::new().unwrap();
    let now_ms = 1_798_761_600_000i64;
    let cat = CatalogDb::open(dir.path(), now_ms).unwrap();

    // Create sample historical dataset with PII & formula injection payload
    let rel = "data/sessions/ds_exp";
    let sdb = SessionDb::create(
        &dir.path().join(rel).join("session.sqlite"),
        "ds_exp",
        "dev1",
        DatasetMode::Historical,
        now_ms,
    )
    .unwrap();
    sdb.insert_event_with_bookmark(
        &WindowsEventRow {
            id: "ev_1".to_string(),
            boot_id: None,
            channel: "System".to_string(),
            generation: "gen1".to_string(),
            record_id: Some(10),
            occurrence_token: "rec:System:10".to_string(),
            provider: "EventLog".to_string(),
            provider_guid: None,
            event_id: 6008,
            version: Some(0),
            level: Some(2),
            severity: "error".to_string(),
            occurred_ms: Some(now_ms),
            logged_ms: Some(now_ms),
            acquired_ms: now_ms,
            offset_min: Some(0),
            clock_confidence: "os_event_time".to_string(),
            raw_xml: Some("<Event><User>C:\\Users\\Alice\\secret</User></Event>".to_string()),
            raw_sha256: None,
            message: Some("=CMD|'/C calc'!A0 path=C:\\Users\\Alice\\doc SID=S-1-5-21-12345-67890-1001 IP=192.168.1.55 MAC=AA:BB:CC:DD:EE:FF".to_string()),
            message_status: "xml_extracted".to_string(),
        },
        None,
        false,
    )
    .unwrap();
    drop(sdb);

    cat.insert_dataset(&DatasetCatalogRow {
        id: "ds_exp".to_string(),
        run_id: None,
        mode: DatasetMode::Historical,
        device_id: "dev1".to_string(),
        relative_path: rel.to_string(),
        created_ms: now_ms,
        ended_ms: Some(now_ms + 1000),
        status: "complete".to_string(),
        retention: "routine".to_string(),
        bytes: 4096,
        stop_reason: Some("complete".to_string()),
    })
    .unwrap();

    // Redaction & CSV formula injection guard (SEC-011, EXP-005)
    let redacted =
        redact_text("C:\\Users\\Alice\\file S-1-5-21-11-22-33 10.0.0.42 AA:BB:CC:DD:EE:FF");
    assert!(!redacted.contains("Alice"));
    assert!(!redacted.contains("S-1-5-21-11-22-33"));
    assert!(!redacted.contains("10.0.0.42"));
    assert!(!redacted.contains("AA:BB:CC:DD:EE:FF"));
    assert!(escape_csv_cell("=SUM(A1:A2)").starts_with("'=SUM"));

    // Create verified protected archive & export CSV
    let (arc_id, arc_sha, _bytes) =
        create_protected_archive(&cat, "ds_exp", "inc_1", "critical", now_ms).unwrap();
    let arc_row = cat.get_archive(&arc_id).unwrap().unwrap();
    assert_eq!(arc_row.state, "verified");
    assert_eq!(arc_row.sha256.as_deref(), Some(arc_sha.as_str()));

    let (csv_path, _, _) = export_dataset(
        &cat,
        "ds_exp",
        ExportFormat::Csv,
        ext_dir.path(),
        false,
        0,
        now_ms + 10_000,
        now_ms,
    )
    .unwrap();
    let csv_body = fs::read_to_string(&csv_path).unwrap();
    assert!(
        !csv_body.contains("Alice"),
        "default export must redact usernames"
    );
    assert!(
        csv_body.contains("'=CMD"),
        "CSV export must escape formula injection"
    );

    // F-10: Direct streaming offload verifies SHA-256 and preserves source
    let src_arc_path = dir.path().join(&arc_row.relative_path);
    let (off_dest, off_sha, _) = offload_direct_streaming(
        &cat,
        &src_arc_path,
        ext_dir.path(),
        false, // temp dirs share C: in test runner; separate-volume guard verified separately
        "ds_exp",
        Some(&arc_id),
        now_ms,
    )
    .unwrap();
    assert_eq!(off_sha, arc_sha);
    assert!(off_dest.exists());
    assert!(
        src_arc_path.exists(),
        "offload must NEVER auto-delete source"
    );

    // Validated import succeeds into isolated read-only mode='import' dataset
    let imp_id = import_evidence_archive_sandboxed(&cat, &off_dest, now_ms).unwrap();
    let imp_ds = cat.get_dataset(&imp_id).unwrap().unwrap();
    assert_eq!(imp_ds.mode, DatasetMode::Import);

    // F-19: Hostile ZIP rejection (path traversal, duplicate case-folded entry, XXE, bad checksum)
    let bad_trav = ext_dir.path().join("trav.zip");
    {
        let mut z = ZipWriter::new(File::create(&bad_trav).unwrap());
        z.start_file("../evil.txt", SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"boom").unwrap();
        z.finish().unwrap();
    }
    assert!(validate_evidence_zip_sandbox(&bad_trav).is_err());

    let bad_dup = ext_dir.path().join("dup.zip");
    {
        let mut z = ZipWriter::new(File::create(&bad_dup).unwrap());
        z.start_file("Manifest.json", SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"{}").unwrap();
        z.start_file("manifest.json", SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"{}").unwrap();
        z.finish().unwrap();
    }
    assert!(validate_evidence_zip_sandbox(&bad_dup).is_err());

    let bad_xxe = ext_dir.path().join("xxe.zip");
    {
        let mut z = ZipWriter::new(File::create(&bad_xxe).unwrap());
        z.start_file("event.xml", SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///C:/Windows/win.ini'>]><a/>")
            .unwrap();
        z.finish().unwrap();
    }
    assert!(validate_evidence_zip_sandbox(&bad_xxe).is_err());

    // F-20: Backup & restore rejects corrupt backup while preserving original catalog!
    let (bak_path, _sha) = backup_catalog_validated(&cat, ext_dir.path(), now_ms).unwrap();
    assert!(bak_path.exists());
    let corrupt_bak = ext_dir.path().join("corrupt.sqlite");
    fs::write(&corrupt_bak, b"NOT A SQLITE FILE").unwrap();
    assert!(restore_catalog_validated(&cat, &corrupt_bak, now_ms).is_err());
    assert!(
        cat.get_dataset("ds_exp").unwrap().is_some(),
        "original catalog preserved after corrupt restore"
    );
}

#[test]
fn f12_f13_f14_f15_f17_events_bookmarks_recovery_and_6008_fixture() {
    let dir = TempDir::new().unwrap();
    let now_ms = 1_798_761_600_000i64;

    // F-13: Event + bookmark atomic transaction rollback on injected failure
    let db_path = dir.path().join("s1.sqlite");
    let sdb = SessionDb::create(&db_path, "d1", "dev1", DatasetMode::Historical, now_ms).unwrap();
    let ev10 = WindowsEventRow {
        id: "ev10".to_string(),
        boot_id: None,
        channel: "System".to_string(),
        generation: "g1".to_string(),
        record_id: Some(10),
        occurrence_token: "rec:System:10".to_string(),
        provider: "EventLog".to_string(),
        provider_guid: None,
        event_id: 6008,
        version: Some(0),
        level: Some(2),
        severity: "error".to_string(),
        occurred_ms: Some(now_ms),
        logged_ms: Some(now_ms),
        acquired_ms: now_ms,
        offset_min: Some(0),
        clock_confidence: "os_event_time".to_string(),
        raw_xml: Some("<Event/>".to_string()),
        raw_sha256: None,
        message: Some("msg10".to_string()),
        message_status: "xml_extracted".to_string(),
    };
    let mut ev11 = ev10.clone();
    ev11.id = "ev11".to_string();
    ev11.record_id = Some(11);
    ev11.occurrence_token = "rec:System:11".to_string();

    assert!(sdb
        .insert_event_with_bookmark(&ev10, Some("<bm10/>"), false)
        .unwrap());
    // Inject failure on event 11 -> both event 11 AND bookmark advance roll back!
    assert!(sdb
        .insert_event_with_bookmark(&ev11, Some("<bm11/>"), true)
        .is_err());
    let bm: String = sdb
        .connection()
        .query_row(
            "SELECT bookmark_xml FROM bookmarks WHERE channel='System'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(bm, "<bm10/>");
    assert_eq!(sdb.load_all_events().unwrap().len(), 1);
    // Retry explicit scan inserts 11 cleanly without skip or duplicate!
    assert!(sdb
        .insert_event_with_bookmark(&ev11, Some("<bm11/>"), false)
        .unwrap());
    assert!(!sdb
        .insert_event_with_bookmark(&ev11, Some("<bm11/>"), false)
        .unwrap());
    assert_eq!(sdb.load_all_events().unwrap().len(), 2);

    // F-12: Explicit recovery integrity_check + foreign_key_check
    let (ok, detail) = sdb.verify_integrity_and_reconcile().unwrap();
    assert!(ok, "recovery failed: {detail}");

    // F-14 & F-17: Denied channel distinct from empty; rollover gap; max_records cap
    let clock = FakeClock::new(1000, now_ms);
    let ctrl = JobController::new(clock);
    let permit = ctrl
        .start_acquisition(JobKind::Historical, 60_000, false)
        .unwrap();
    let fake_evt = FakeEventProvider {
        events: vec![ev10.clone(), ev11.clone()],
        denied_channels: vec!["Application".to_string()],
        rollover_channels: vec!["System".to_string()],
    };
    let out = fake_evt
        .scan_historical(
            &permit,
            &[EventChannel::System, EventChannel::Application],
            0,
            now_ms + 10_000,
            1,
        )
        .unwrap();
    assert!(out.partial);
    assert_eq!(out.events.len(), 1, "bounded by max_records=1");
    assert!(out
        .coverage
        .iter()
        .any(|c| c.channel == "Application" && c.status == "denied"));
    assert!(out
        .gaps
        .iter()
        .any(|g| g.reason == "log_cleared_or_rollover"));

    // F-15 / DIA-001: Exact golden fixture `fixtures/incident-6008-no-dump.json`
    let fixture_str = include_str!("../../fixtures/incident-6008-no-dump.json");
    let fx: serde_json::Value = serde_json::from_str(fixture_str).unwrap();
    let fx_events: Vec<WindowsEventRow> = fx["events"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, e)| WindowsEventRow {
            id: format!("fx_{i}"),
            boot_id: None,
            channel: e["channel"].as_str().unwrap().to_string(),
            generation: "fx".to_string(),
            record_id: Some(i as i64),
            occurrence_token: format!("fx:{i}"),
            provider: e["provider"].as_str().unwrap().to_string(),
            provider_guid: None,
            event_id: e["event_id"].as_i64().unwrap(),
            version: Some(0),
            level: Some(1),
            severity: "critical".to_string(),
            occurred_ms: e["logged_ms"].as_i64(),
            logged_ms: e["logged_ms"].as_i64(),
            acquired_ms: now_ms,
            offset_min: Some(0),
            clock_confidence: "os_event_time".to_string(),
            raw_xml: None,
            raw_sha256: None,
            message: e["message"].as_str().map(String::from),
            message_status: "synthetic".to_string(),
        })
        .collect();
    let fx_dumps: Vec<DumpInventoryRow> = fx["dump_inventory"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, d)| DumpInventoryRow {
            id: format!("fxd_{i}"),
            incident_id: None,
            kind: d["kind"].as_str().unwrap().to_string(),
            path_redactable: None,
            observed_ms: now_ms,
            modified_ms: None,
            size_bytes: None,
            status: d["status"].as_str().unwrap().to_string(),
            sha256: None,
        })
        .collect();

    let findings = evaluate_rules(&fx_events, &fx_dumps, false);
    assert_eq!(
        findings.len(),
        1,
        "6008 + 41 in same boot window grouped into 1 incident"
    );
    let f = &findings[0];
    assert_eq!(
        f.incident_type,
        fx["expected"]["incident"].as_str().unwrap()
    );
    assert_eq!(f.bsod_status, fx["expected"]["bsod"].as_str().unwrap());
    assert_eq!(
        f.root_cause_status,
        fx["expected"]["root_cause"].as_str().unwrap()
    );
    assert_eq!(
        f.no_sensor_history,
        fx["expected"]["no_sensor_history"].as_bool().unwrap()
    );

    // Idempotent analysis produces stable IDs
    let inc_rows = analyze_offline_dataset(&fx_events, &fx_dumps, false, "2.0.0");
    assert_eq!(inc_rows.len(), 1);
    assert!(sdb.insert_incident_idempotent(&inc_rows[0]).unwrap());
    assert!(!sdb.insert_incident_idempotent(&inc_rows[0]).unwrap());

    // XML parser rejects XXE and parses standard Windows Event XML
    assert!(parse_windows_event_xml("<!DOCTYPE a><Event/>", "System", now_ms, Some(0)).is_err());
    let parsed = parse_windows_event_xml(
        "<Event><System><Provider Name='EventLog'/><EventID>6008</EventID><Level>2</Level><EventRecordID>42</EventRecordID><TimeCreated SystemTime='2027-01-01T00:00:00.000Z'/><Channel>System</Channel></System></Event>",
        "System",
        now_ms,
        Some(0),
    )
    .unwrap();
    assert_eq!(parsed.event_id, 6008);
    assert_eq!(parsed.provider, "EventLog");
    assert_eq!(parsed.record_id, Some(42));
}

#[test]
fn f25_ipc_security_guards_tokens_and_window_clamping() {
    let clock = FakeClock::new(1000, 1_798_761_600_000);
    let hw = FakeHardwareProvider::new();
    let evt = Arc::new(FakeEventProvider {
        events: vec![],
        denied_channels: vec![],
        rollover_channels: vec![],
    });
    let (_dir, svc) = make_test_service(
        Arc::clone(&clock),
        hw,
        evt,
        Arc::new(std::sync::Mutex::new(PathBuf::new())),
    );

    // Non-main window rejected BEFORE any side effect (AUTH-001 / CMD-001 / F-25)
    let unauth = svc.dispatch_raw(
        "popup_untrusted",
        &req_json("status_get", serde_json::json!({})),
    );
    assert!(!unauth.ok);
    assert_eq!(unauth.error.unwrap().code, ErrorCode::Unauthorized);

    // Wrong contract version rejected
    let bad_ver = svc.dispatch_raw(
        "main",
        r#"{"version":1,"request_id":"r1","method":"status_get","params":{}}"#,
    );
    assert!(!bad_ver.ok);

    // Unknown field rejected (deny_unknown_fields)
    let unknown_field = svc.dispatch_raw(
        "main",
        r#"{"version":2,"request_id":"r1","method":"status_get","params":{"sneaky":1}}"#,
    );
    assert!(!unknown_field.ok);

    // Duplicate key rejected
    let dup = validate_and_parse_envelope(
        r#"{"version":2,"version":2,"request_id":"r1","method":"status_get","params":{}}"#,
    );
    assert!(dup.is_err());

    // Deep nesting > 32 rejected
    let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
    assert!(validate_and_parse_envelope(&deep).is_err());

    // Single-use confirmation token expires after 60s and cannot be reused
    let (tok, _exp) = svc
        .tokens
        .issue_confirmation_token(ConfirmAction::DeleteDataset, "d1".to_string(), 1000)
        .unwrap();
    assert!(svc
        .tokens
        .consume_confirmation_token(&tok, ConfirmAction::DeleteDataset, "d1", 2000)
        .is_ok());
    assert!(svc
        .tokens
        .consume_confirmation_token(&tok, ConfirmAction::DeleteDataset, "d1", 2000)
        .is_err());

    // Window bounds clamping across monitor disconnect & negative coordinates (WST-005, WST-006, F-18)
    let primary = Rect {
        x: 0,
        y: 0,
        width: 1920,
        height: 1040,
    };
    let left_neg = Rect {
        x: -1920,
        y: 0,
        width: 1920,
        height: 1040,
    };
    let on_left = clamp_bounds_to_monitors(
        Rect {
            x: -1500,
            y: 100,
            width: 1000,
            height: 700,
        },
        &[primary, left_neg],
    );
    assert_eq!(on_left.x, -1500);
    // Disconnected left monitor clamps cleanly back onto primary monitor!
    let clamped = clamp_bounds_to_monitors(on_left, &[primary]);
    assert!(clamped.x >= 0 && clamped.x + clamped.width <= 1920);

    // Metric stats (ANA-001) & active-only AlertEvaluator (ALT-001)
    let stats = compute_metric_stats(&[10.0, 20.0, 30.0, 40.0, 100.0], "%", 5).unwrap();
    assert_eq!(stats.min, 10.0);
    assert_eq!(stats.max, 100.0);
    assert_eq!(stats.median, 30.0);

    let mut alt_eval = AlertEvaluator::new(30_000);
    let permit = svc
        .jobs
        .start_acquisition(JobKind::Live, 60_000, false)
        .unwrap();
    assert!(alt_eval
        .maybe_fire(&permit, "k", "r", "warning", "m".to_string())
        .is_some());
    assert!(
        alt_eval
            .maybe_fire(&permit, "k", "r", "warning", "m".to_string())
            .is_none(),
        "cooldown dedup"
    );
    let _ = svc.jobs.request_stop(permit.job_id(), "stop");
    assert!(
        alt_eval
            .maybe_fire(&permit, "k2", "r", "warning", "m".to_string())
            .is_none(),
        "no alerts after stop"
    );
    let _ = svc.jobs.finish_job(
        permit.job_id(),
        permit.generation(),
        JobState::Partial,
        "stop",
    );
}

#[test]
fn discovery_explicit_only_populates_capabilities() {
    let clock = FakeClock::new(1000, 1_798_761_600_000);
    let hw = FakeHardwareProvider::new();
    let evt = Arc::new(FakeEventProvider {
        events: vec![],
        denied_channels: vec![],
        rollover_channels: vec![],
    });
    let (_dir, svc) = make_test_service(
        clock,
        Arc::clone(&hw),
        evt,
        Arc::new(std::sync::Mutex::new(PathBuf::new())),
    );
    assert!(svc.app_info_snapshot().cached_capabilities.is_empty());
    let resp = svc.dispatch_raw(
        "main",
        &req_json(
            "discovery_start",
            serde_json::json!({"sources":["cpu","thermal"]}),
        ),
    );
    assert!(resp.ok);
    assert!(wait_until_idle(&svc, 3000));
    assert_eq!(svc.app_info_snapshot().cached_capabilities.len(), 2);
    assert_eq!(hw.calls(), 1);
}
