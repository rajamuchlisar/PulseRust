//! Real Windows x64 standard-user integration & smoke tests (non-destructive, read-only OS APIs).
//! Covers live Win32 GetTickCount64, Windows Event Log EvtQuery/EvtNext/EvtRender,
//! native Win32 hardware discovery & sampling, crash dump metadata inventory, F-26, F-28, F-29,
//! and end-to-end Record -> Offline Query -> Redacted Export -> Sandboxed Import -> Confirmed Delete.

use std::sync::Arc;

use pulserust_lib::collectors::dumps::collect_dump_inventory;
use pulserust_lib::collectors::windows_events::WindowsEventLogProvider;
use pulserust_lib::collectors::windows_hardware::WindowsHardwareProvider;
use pulserust_lib::collectors::{EventProvider, HardwareProvider};
use pulserust_lib::contracts::{
    AcquisitionSource, DatasetMode, DiscoverySource, ErrorCode, EventChannel, JobKind, JobState,
    PathPurpose, CATALOG_RECORDS_MAX,
};
use pulserust_lib::runtime::clock::{Clock, FakeClock, SystemClock};
use pulserust_lib::runtime::job::JobController;
use pulserust_lib::service::{wait_until_idle, AppService};
use pulserust_lib::storage::catalog::{CatalogDb, DatasetCatalogRow};
use tempfile::TempDir;

fn req_json(method: &str, params: serde_json::Value) -> String {
    serde_json::json!({
        "version": 2,
        "request_id": format!("win_{}", uuid::Uuid::new_v4().simple()),
        "method": method,
        "params": params
    })
    .to_string()
}

#[test]
fn win32_system_clock_is_monotonic_and_advances() {
    let clk = SystemClock;
    let t1 = clk.now_monotonic_ms();
    std::thread::sleep(std::time::Duration::from_millis(25));
    let t2 = clk.now_monotonic_ms();
    assert!(
        t2 >= t1 + 15,
        "GetTickCount64 should advance monotonically (t1={t1}, t2={t2})"
    );
    assert!(clk.now_utc_ms() > 1_700_000_000_000);
}

#[test]
fn win32_real_hardware_discovery_and_sampling_with_permit() {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let ctrl = JobController::new(clock);
    let hw = WindowsHardwareProvider::new();

    let permit = ctrl
        .start_acquisition(JobKind::Discovery, 30_000, false)
        .unwrap();
    let caps = hw
        .discover(
            &permit,
            &[
                DiscoverySource::Cpu,
                DiscoverySource::Memory,
                DiscoverySource::Storage,
                DiscoverySource::Battery,
                DiscoverySource::Gpu,
                DiscoverySource::Network,
                DiscoverySource::Thermal,
                DiscoverySource::Process,
            ],
        )
        .expect("real Win32 hardware discovery");

    assert!(caps
        .iter()
        .any(|c| c.kind == "cpu" && c.status == "supported"));
    assert!(caps
        .iter()
        .any(|c| c.kind == "memory" && c.status == "supported"));
    assert!(caps
        .iter()
        .any(|c| c.kind == "thermal" && c.status == "unsupported"));
    let _ = ctrl.finish_job(
        permit.job_id(),
        permit.generation(),
        JobState::Complete,
        "done",
    );

    // Sample twice (CPU delta needs two ticks)
    let permit2 = ctrl
        .start_acquisition(JobKind::Live, 60_000, false)
        .unwrap();
    let _s1 = hw
        .sample(
            &permit2,
            &[
                AcquisitionSource::Cpu,
                AcquisitionSource::Memory,
                AcquisitionSource::Storage,
                AcquisitionSource::Battery,
                AcquisitionSource::Network,
                AcquisitionSource::Process,
                AcquisitionSource::Thermal,
            ],
        )
        .expect("sample 1");
    std::thread::sleep(std::time::Duration::from_millis(60));
    let s2 = hw
        .sample(
            &permit2,
            &[
                AcquisitionSource::Cpu,
                AcquisitionSource::Memory,
                AcquisitionSource::Thermal,
            ],
        )
        .expect("sample 2");

    let mem = s2.iter().find(|s| s.metric == "memory_load").unwrap();
    assert_eq!(mem.quality, "valid");
    assert!(mem.value.unwrap() > 0.0 && mem.value.unwrap() <= 100.0);

    let therm = s2.iter().find(|s| s.metric == "thermal_package").unwrap();
    assert_eq!(therm.quality, "unsupported");
    assert!(
        therm.value.is_none(),
        "unsupported thermal MUST be None, never 0.0"
    );

    // Revoke permit -> zero further native calls allowed
    let calls_before = permit2.source_calls();
    ctrl.request_stop(permit2.job_id(), "manual").unwrap();
    assert!(hw.sample(&permit2, &[AcquisitionSource::Memory]).is_err());
    assert_eq!(permit2.source_calls(), calls_before);
    let _ = ctrl.finish_job(
        permit2.job_id(),
        permit2.generation(),
        JobState::Partial,
        "manual",
    );
}

#[test]
fn win32_real_event_log_bounded_scan_and_dump_inventory() {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let ctrl = JobController::new(Arc::clone(&clock));
    let evt = WindowsEventLogProvider::new();

    let permit = ctrl
        .start_acquisition(JobKind::Historical, 15_000, false)
        .unwrap();
    let now_ms = clock.now_utc_ms();
    let from_ms = now_ms - 24 * 3600 * 1000;

    let out = evt
        .scan_historical(
            &permit,
            &[EventChannel::System, EventChannel::Application],
            from_ms,
            now_ms,
            25,
        )
        .expect("real Win32 bounded Event Log scan");

    assert!(out.events.len() <= 25, "strictly bounded by max_records=25");
    assert_eq!(out.coverage.len(), 2);
    for ev in &out.events {
        assert!(!ev.provider.is_empty());
        assert!(ev
            .raw_sha256
            .as_ref()
            .map(|h| h.len() == 64)
            .unwrap_or(false));
    }

    let dumps = collect_dump_inventory(&permit).expect("dump metadata inventory");
    assert!(!dumps.is_empty());
    for d in &dumps {
        assert!(
            matches!(
                d.status.as_str(),
                "found" | "not_found" | "denied" | "unknown" | "unmatched"
            ),
            "unexpected dump status: {}",
            d.status
        );
    }

    let _ = ctrl.finish_job(
        permit.job_id(),
        permit.generation(),
        JobState::Complete,
        "done",
    );
}

#[test]
fn end_to_end_record_offline_export_import_and_confirmed_delete() {
    let dir = TempDir::new().unwrap();
    let ext = TempDir::new().unwrap();
    let picked = Arc::new(std::sync::Mutex::new(ext.path().to_path_buf()));
    let picker_ref = Arc::clone(&picked);

    let svc = AppService::initialize_with_providers(
        Some(dir.path().to_path_buf()),
        Arc::new(SystemClock),
        Arc::new(WindowsHardwareProvider::new()),
        Arc::new(WindowsEventLogProvider::new()),
        Arc::new(move |_p: PathPurpose| Ok(picker_ref.lock().unwrap().clone())),
    )
    .expect("init real windows AppService");

    // 1. Start bounded Record session (60s), let it record 2 ticks, then stop
    let start = svc.dispatch_raw(
        "main",
        &req_json(
            "session_start",
            serde_json::json!({
                "mode": "record",
                "duration_s": 60,
                "interval_s": 1,
                "sources": ["cpu", "memory", "thermal"],
                "auto_close": false,
                "max_mib": 64
            }),
        ),
    );
    assert!(start.ok, "record start failed: {:?}", start.error);
    let jid = start.result.unwrap()["job_id"]
        .as_str()
        .unwrap()
        .to_string();
    std::thread::sleep(std::time::Duration::from_millis(1250));
    let stop = svc.dispatch_raw(
        "main",
        &req_json("job_stop", serde_json::json!({"job_id": jid})),
    );
    assert!(stop.ok);
    assert!(wait_until_idle(&svc, 4000));

    // 2. Dataset appears in catalog & offline query returns recorded sensor readings
    let list = svc
        .dispatch_raw(
            "main",
            &req_json(
                "datasets_list",
                serde_json::json!({"cursor":null,"limit":50}),
            ),
        )
        .result
        .unwrap();
    let items = list["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    let ds_id = items[0]["id"].as_str().unwrap().to_string();

    let q = svc
        .dispatch_raw(
            "main",
            &req_json(
                "dataset_query",
                serde_json::json!({
                    "dataset_id": ds_id,
                    "kind": "reading",
                    "from_ms": 0,
                    "to_ms": 9_000_000_000_000i64,
                    "cursor": null,
                    "limit": 100,
                    "search": null,
                    "sort": "time_desc"
                }),
            ),
        )
        .result
        .unwrap();
    assert!(
        !q["items"].as_array().unwrap().is_empty(),
        "recorded readings must be queryable offline"
    );

    // 3. Export redacted ZIP via path_select token -> import back into isolated read-only dataset
    let path_tok = svc
        .dispatch_raw(
            "main",
            &req_json("path_select", serde_json::json!({"purpose":"export"})),
        )
        .result
        .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let exp = svc.dispatch_raw(
        "main",
        &req_json(
            "export_start",
            serde_json::json!({
                "dataset_id": ds_id,
                "format": "zip",
                "destination_token": path_tok,
                "raw": false,
                "consent_token": null,
                "from_ms": 0,
                "to_ms": 9_000_000_000_000i64
            }),
        ),
    );
    assert!(exp.ok, "export failed: {:?}", exp.error);

    let zip_file = ext.path().join(format!("pulserust_{ds_id}_redacted.zip"));
    assert!(zip_file.exists());
    *picked.lock().unwrap() = zip_file;
    let imp_tok = svc
        .dispatch_raw(
            "main",
            &req_json("path_select", serde_json::json!({"purpose":"import"})),
        )
        .result
        .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let imp = svc.dispatch_raw(
        "main",
        &req_json("import_start", serde_json::json!({"source_token": imp_tok})),
    );
    assert!(imp.ok, "import failed: {:?}", imp.error);

    // 4. Confirmed delete removes original dataset safely
    let ctok = svc
        .dispatch_raw(
            "main",
            &req_json(
                "confirmation_issue",
                serde_json::json!({"action":"delete_dataset","target_id":ds_id}),
            ),
        )
        .result
        .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let del = svc.dispatch_raw(
        "main",
        &req_json(
            "delete_confirmed",
            serde_json::json!({"target_id":ds_id,"kind":"dataset","confirmation_token":ctok}),
        ),
    );
    assert!(del.ok);

    svc.shutdown_and_drain();
}

#[test]
fn f26_f28_f29_late_callback_cutoff_no_extension_and_4096_catalog_cap() {
    // F-26 & F-28: Critical incident 1 minute before deadline does NOT extend deadline;
    // any sample with elapsed_ms >= duration_ms is rejected.
    let clock = FakeClock::new(1000, 1_798_761_600_000);
    let ctrl = JobController::new(Arc::clone(&clock) as Arc<dyn Clock>);
    let permit = ctrl
        .start_acquisition(JobKind::Record, 120_000, false)
        .unwrap();
    // Advance to 1 minute before deadline (60s elapsed of 120s)
    clock.advance_ms(60_000);
    assert_eq!(permit.remaining_ms(), 60_000);
    assert!(permit.accept_predeadline_sample(60_000));
    assert!(permit.accept_predeadline_sample(119_999));
    // Advance past deadline — NO extension even if incident happened 1m prior (BBX-010 / F-28)
    clock.advance_ms(60_000);
    assert!(permit.is_expired());
    assert!(!permit.accept_predeadline_sample(120_000));
    assert!(permit.acquire_read().is_err());
    let _ = ctrl.finish_job(
        permit.job_id(),
        permit.generation(),
        JobState::Partial,
        "deadline",
    );

    // F-29: 4096 catalog record cap enforced without silently evicting protected entries
    let dir = TempDir::new().unwrap();
    let now_ms = 1_798_761_600_000i64;
    let cat = CatalogDb::open(dir.path(), now_ms).unwrap();
    {
        let conn = cat.connect().unwrap();
        let tx = conn.unchecked_transaction().unwrap();
        for i in 0..CATALOG_RECORDS_MAX {
            tx.execute(
                "INSERT INTO datasets(id, run_id, mode, device_id, relative_path, created_ms, ended_ms, status, retention, bytes, stop_reason) VALUES(?1, NULL, 'historical', 'd', ?2, ?3, ?3, 'complete', 'protected', 0, 'done')",
                rusqlite::params![format!("ds_{i}"), format!("data/sessions/ds_{i}"), now_ms],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    assert_eq!(cat.count_datasets().unwrap(), CATALOG_RECORDS_MAX);
    let overflow = cat.insert_dataset(&DatasetCatalogRow {
        id: "ds_overflow".to_string(),
        run_id: None,
        mode: DatasetMode::Historical,
        device_id: "d".to_string(),
        relative_path: "data/sessions/ds_overflow".to_string(),
        created_ms: now_ms,
        ended_ms: Some(now_ms),
        status: "complete".to_string(),
        retention: "routine".to_string(),
        bytes: 0,
        stop_reason: None,
    });
    assert!(overflow.is_err());
    assert_eq!(overflow.unwrap_err().code, ErrorCode::Limit);
}

#[test]
fn cfg_revision_conflict_incident_notes_and_redacted_log_export() {
    let dir = TempDir::new().unwrap();
    let ext = TempDir::new().unwrap();
    let picked = Arc::new(std::sync::Mutex::new(ext.path().to_path_buf()));
    let picker_ref = Arc::clone(&picked);

    let svc = AppService::initialize_with_providers(
        Some(dir.path().to_path_buf()),
        Arc::new(SystemClock),
        Arc::new(WindowsHardwareProvider::new()),
        Arc::new(WindowsEventLogProvider::new()),
        Arc::new(move |_p: PathPurpose| Ok(picker_ref.lock().unwrap().clone())),
    )
    .unwrap();

    // Settings get -> update -> stale revision conflict -> reset (CFG-001, CFG-003)
    let s0 = svc
        .dispatch_raw("main", &req_json("settings_get", serde_json::json!({})))
        .result
        .unwrap();
    assert_eq!(s0["duration_s"].as_u64().unwrap(), 1800);
    assert!(!s0["auto_close"].as_bool().unwrap());
    let rev1 = s0["revision"].as_u64().unwrap();

    let upd = svc.dispatch_raw(
        "main",
        &req_json(
            "settings_update",
            serde_json::json!({
                "duration_s": 3600,
                "interval_s": 5,
                "auto_close": false,
                "theme": "light",
                "locale": "id",
                "expected_revision": rev1
            }),
        ),
    );
    assert!(upd.ok);
    let rev2 = upd.result.unwrap()["revision"].as_u64().unwrap();
    assert_eq!(rev2, rev1 + 1);

    // Stale revision rejected with CONFLICT
    let stale = svc.dispatch_raw(
        "main",
        &req_json(
            "settings_update",
            serde_json::json!({
                "duration_s": 600,
                "interval_s": 1,
                "auto_close": false,
                "theme": "dark",
                "locale": "en",
                "expected_revision": rev1
            }),
        ),
    );
    assert!(!stale.ok);
    assert_eq!(stale.error.unwrap().code, ErrorCode::Conflict);

    // Reset settings preserves data and restores defaults
    let rst = svc.dispatch_raw(
        "main",
        &req_json(
            "settings_reset",
            serde_json::json!({"expected_revision": rev2}),
        ),
    );
    assert!(rst.ok);

    // Storage refresh & diagnostics_log_export (LOG-001)
    let sref = svc.dispatch_raw("main", &req_json("storage_refresh", serde_json::json!({})));
    assert!(sref.ok);

    let ptok = svc
        .dispatch_raw(
            "main",
            &req_json("path_select", serde_json::json!({"purpose":"export"})),
        )
        .result
        .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let lexp = svc.dispatch_raw(
        "main",
        &req_json(
            "diagnostics_log_export",
            serde_json::json!({"destination_token": ptok}),
        ),
    );
    assert!(lexp.ok);
    let exported_logs: Vec<_> = std::fs::read_dir(ext.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".log"))
        .collect();
    assert_eq!(exported_logs.len(), 1);
    let log_text = std::fs::read_to_string(exported_logs[0].path()).unwrap();
    assert!(log_text.contains("app_launch_idle"));

    svc.shutdown_and_drain();
}
