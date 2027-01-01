//! Versioned deterministic incident analysis rules (`rule_version = "2.0.0"`).
//! Strictly separates observed facts, competing hypotheses, contrary evidence, and unknown/gaps.
//! Requirements: INC-001..030, COR-001, RCA-001..003, DIA-001, ANA-001, F-15, F-27.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::storage::session_db::{DumpInventoryRow, IncidentRow, WindowsEventRow};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticFinding {
    pub incident_type: String,
    pub severity: String, // "info" | "warning" | "error" | "critical"
    pub signature: String,
    pub occurred_ms: Option<i64>,
    pub boot_confidence: String,
    pub bsod_status: String, // "supported" | "unknown" | "not_applicable"
    pub root_cause_status: String, // "unknown" | "suspected" | "possible" | "confirmed"
    pub no_sensor_history: bool,
    pub facts: Vec<String>,
    pub hypotheses: Vec<String>,
    pub contrary_evidence: Vec<String>,
    pub gaps_unknown: Vec<String>,
    pub linked_events: Vec<(String, String)>,
}

/// Evaluates saved/imported events + dump inventory + sensor coverage flag deterministically.
/// NEVER fabricates sensor history; NEVER concludes BSOD or PSU fault from 6008/41 alone (DIA-001, F-15).
pub fn analyze_offline_dataset(
    events: &[WindowsEventRow],
    dumps: &[DumpInventoryRow],
    has_sensor_readings: bool,
    rule_version: &str,
) -> Vec<IncidentRow> {
    let findings = evaluate_rules(events, dumps, has_sensor_readings);
    let mut rows = Vec::with_capacity(findings.len());

    for f in findings {
        let id_hash = hex::encode(Sha256::digest(
            format!("{rule_version}|{}", f.signature).as_bytes(),
        ));
        let facts_json = serde_json::json!({
            "incident_type": f.incident_type,
            "boot_confidence": f.boot_confidence,
            "bsod": f.bsod_status,
            "root_cause": f.root_cause_status,
            "no_sensor_history": f.no_sensor_history,
            "facts": f.facts,
        })
        .to_string();
        let hypotheses_json = serde_json::json!({
            "hypotheses": f.hypotheses,
            "contrary_evidence": f.contrary_evidence,
        })
        .to_string();
        let gaps_json = serde_json::json!({
            "gaps_unknown": f.gaps_unknown,
        })
        .to_string();

        rows.push(IncidentRow {
            id: format!("inc_{}", &id_hash[..20]),
            boot_id: None,
            rule_version: rule_version.to_string(),
            signature: f.signature,
            severity: f.severity,
            occurred_ms: f.occurred_ms,
            status: "open".to_string(),
            revision: 1,
            facts_json,
            hypotheses_json,
            gaps_json,
            linked_event_ids: f.linked_events,
        });
    }
    rows
}

pub fn evaluate_rules(
    events: &[WindowsEventRow],
    dumps: &[DumpInventoryRow],
    has_sensor_readings: bool,
) -> Vec<DiagnosticFinding> {
    let mut findings = Vec::new();

    // Check dump inventory summary (DMP-001, DIA-001)
    let found_dumps: Vec<&DumpInventoryRow> =
        dumps.iter().filter(|d| d.status == "found").collect();
    let denied_dumps: Vec<&DumpInventoryRow> =
        dumps.iter().filter(|d| d.status == "denied").collect();
    let not_found_dumps: Vec<&DumpInventoryRow> =
        dumps.iter().filter(|d| d.status == "not_found").collect();

    // 1. Group unexpected shutdown (EventLog 6008) + unclean restart (Kernel-Power 41) within 10 min boot window (INC-001, INC-020, DIA-001, F-15)
    let ev_6008: Vec<&WindowsEventRow> = events
        .iter()
        .filter(|e| e.channel == "System" && e.provider == "EventLog" && e.event_id == 6008)
        .collect();
    let ev_41: Vec<&WindowsEventRow> = events
        .iter()
        .filter(|e| {
            e.channel == "System"
                && e.provider == "Microsoft-Windows-Kernel-Power"
                && e.event_id == 41
        })
        .collect();
    let ev_1001_bugcheck: Vec<&WindowsEventRow> = events
        .iter()
        .filter(|e| {
            e.channel == "System"
                && (e.provider == "Microsoft-Windows-WER-SystemErrorReporting"
                    || e.provider == "BugCheck")
                && e.event_id == 1001
        })
        .collect();
    let ev_1074_planned: Vec<&WindowsEventRow> = events
        .iter()
        .filter(|e| e.channel == "System" && e.provider == "User32" && e.event_id == 1074)
        .collect();

    let mut paired_41_ids: HashMap<String, bool> = HashMap::new();

    for e6008 in &ev_6008 {
        let t6008 = e6008.logged_ms.or(e6008.occurred_ms);
        let mut linked = vec![(
            e6008.id.clone(),
            "eventlog_6008_unexpected_shutdown".to_string(),
        )];
        let mut boot_conf = "medium".to_string();

        // Pair Kernel-Power 41 logged within +/- 10 minutes of 6008 (same boot sequence)
        for e41 in &ev_41 {
            let t41 = e41.logged_ms.or(e41.occurred_ms);
            let close = match (t6008, t41) {
                (Some(a), Some(b)) => (a - b).abs() <= 10 * 60 * 1000,
                _ => false,
            };
            if close {
                paired_41_ids.insert(e41.id.clone(), true);
                linked.push((
                    e41.id.clone(),
                    "kernel_power_41_same_boot_window".to_string(),
                ));
                boot_conf = "high".to_string();
            }
        }

        // Check correlated BugCheck/WER 1001 within +/- 15 minutes
        let mut has_bugcheck = false;
        for e1001 in &ev_1001_bugcheck {
            let t1001 = e1001.logged_ms.or(e1001.occurred_ms);
            let close = match (t6008, t1001) {
                (Some(a), Some(b)) => (a - b).abs() <= 15 * 60 * 1000,
                _ => false,
            };
            if close {
                has_bugcheck = true;
                linked.push((e1001.id.clone(), "bugcheck_1001_correlated".to_string()));
            }
        }

        let mut facts = vec![
            "Windows EventLog 6008 indicates the previous system shutdown was unexpected (occurrence time reported by OS may differ from log time).".to_string(),
        ];
        if linked.iter().any(|(_, r)| r.contains("kernel_power_41")) {
            facts.push(
                "Microsoft-Windows-Kernel-Power 41 logged on subsequent boot confirms the system rebooted without cleanly shutting down first.".to_string(),
            );
        }
        if has_bugcheck {
            facts.push(
                "BugCheck/WER-SystemErrorReporting 1001 event observed near boot window."
                    .to_string(),
            );
        } else {
            facts
                .push("No BugCheck/WER 1001 event was observed in the scanned window.".to_string());
        }

        let mut gaps_unknown = Vec::new();
        if !has_sensor_readings {
            gaps_unknown.push(
                "No pre-incident hardware sensor history was recorded by PulseRust; telemetry outside an active session cannot be reconstructed.".to_string(),
            );
        }
        if !found_dumps.is_empty() {
            facts.push(format!(
                "{} crash dump metadata entry/entries found on disk (raw dump contents not parsed in P0).",
                found_dumps.len()
            ));
        } else {
            if !denied_dumps.is_empty() {
                gaps_unknown.push(format!(
                    "Dump directory access denied for {} target(s); permission denied is distinct from absence.",
                    denied_dumps.len()
                ));
            }
            if !not_found_dumps.is_empty() || dumps.is_empty() {
                gaps_unknown.push(
                    "No crash dump files were found; absence of a dump does NOT prove a BSOD did not occur (dump creation may fail on storage/power loss or configuration).".to_string(),
                );
            }
        }

        let bsod_status = if has_bugcheck || !found_dumps.is_empty() {
            "supported"
        } else {
            "unknown"
        };

        let mut contrary = Vec::new();
        if !ev_1074_planned.is_empty() {
            contrary.push(
                "User32 1074 planned restart event(s) exist in the dataset; check timestamps carefully before attributing unclean reboot.".to_string(),
            );
        }

        let sig_bucket = t6008.map(|t| t / (10 * 60 * 1000)).unwrap_or(0);
        findings.push(DiagnosticFinding {
            incident_type: "unexpected_shutdown_indication".to_string(),
            severity: "critical".to_string(),
            signature: format!("unexpected_shutdown_indication:6008_41:win_{sig_bucket}"),
            occurred_ms: t6008,
            boot_confidence: boot_conf,
            bsod_status: bsod_status.to_string(),
            root_cause_status: "unknown".to_string(),
            no_sensor_history: !has_sensor_readings,
            facts,
            hypotheses: vec![
                "Possible sudden power loss, battery drop, or forced power button reset (unconfirmed without power telemetry).".to_string(),
                "Possible kernel panic / BSOD where crash dump write failed or was disabled (BSOD neither confirmed nor excluded without bugcheck/dump).".to_string(),
                "Possible hardware hang, firmware reset, or thermal trip (unconfirmed without recorded sensor telemetry or WHEA records).".to_string(),
            ],
            contrary_evidence: contrary,
            gaps_unknown,
            linked_events: linked,
        });
    }

    // Standalone Kernel-Power 41 without paired 6008 (INC-001, INC-002)
    for e41 in &ev_41 {
        if paired_41_ids.contains_key(&e41.id) {
            continue;
        }
        let t41 = e41.logged_ms.or(e41.occurred_ms);
        let sig_bucket = t41.map(|t| t / (10 * 60 * 1000)).unwrap_or(0);
        findings.push(DiagnosticFinding {
            incident_type: "unexpected_shutdown_indication".to_string(),
            severity: "critical".to_string(),
            signature: format!("unclean_restart_41_only:win_{sig_bucket}"),
            occurred_ms: t41,
            boot_confidence: "medium".to_string(),
            bsod_status: "unknown".to_string(),
            root_cause_status: "unknown".to_string(),
            no_sensor_history: !has_sensor_readings,
            facts: vec![
                "Microsoft-Windows-Kernel-Power 41 indicates an unclean reboot; Kernel-Power 41 alone does not identify root cause.".to_string(),
            ],
            hypotheses: vec![
                "Possible abrupt power interruption, forced reset, or unlogged kernel stop error.".to_string(),
            ],
            contrary_evidence: vec![],
            gaps_unknown: vec![
                "No paired EventLog 6008 observed in scanned range; BSOD not established or excluded.".to_string(),
            ],
            linked_events: vec![(e41.id.clone(), "kernel_power_41_standalone".to_string())],
        });
    }

    // 2. WHEA-Logger hardware error events (INC-004)
    for ev in events
        .iter()
        .filter(|e| e.channel == "System" && e.provider == "Microsoft-Windows-WHEA-Logger")
    {
        let ts = ev.logged_ms.or(ev.occurred_ms);
        findings.push(DiagnosticFinding {
            incident_type: "whea_hardware_error".to_string(),
            severity: if ev.severity == "critical" || ev.severity == "error" {
                "critical".to_string()
            } else {
                "warning".to_string()
            },
            signature: format!("whea:{}:{}", ev.event_id, ev.id),
            occurred_ms: ts,
            boot_confidence: "high".to_string(),
            bsod_status: "not_applicable".to_string(),
            root_cause_status: "suspected".to_string(),
            no_sensor_history: !has_sensor_readings,
            facts: vec![format!(
                "WHEA-Logger reported hardware error event {} (level={:?}).",
                ev.event_id, ev.level
            )],
            hypotheses: vec![
                "Possible CPU/cache/PCIe/memory bus hardware error or unstable overclock/firmware.".to_string(),
            ],
            contrary_evidence: vec![],
            gaps_unknown: vec!["Verify raw WHEA payload and vendor diagnostics before attributing faulty component.".to_string()],
            linked_events: vec![(ev.id.clone(), "whea_logger_event".to_string())],
        });
    }

    // 3. Display driver timeout/recovery 4101 (INC-005: distinguish TDR from GPU hardware failure)
    for ev in events
        .iter()
        .filter(|e| e.channel == "System" && e.provider == "Display" && e.event_id == 4101)
    {
        let ts = ev.logged_ms.or(ev.occurred_ms);
        findings.push(DiagnosticFinding {
            incident_type: "display_tdr_recovery".to_string(),
            severity: "warning".to_string(),
            signature: format!("display_4101:{}", ev.id),
            occurred_ms: ts,
            boot_confidence: "high".to_string(),
            bsod_status: "not_applicable".to_string(),
            root_cause_status: "possible".to_string(),
            no_sensor_history: !has_sensor_readings,
            facts: vec![
                "Display event 4101 indicates display driver timeout detection and recovery (TDR).".to_string(),
            ],
            hypotheses: vec![
                "Driver bug, shader hang, or GPU resource stall; TDR recovery alone is NOT proof of permanent GPU hardware failure.".to_string(),
            ],
            contrary_evidence: vec![],
            gaps_unknown: vec!["Check GPU driver version and thermal/power telemetry if recorded.".to_string()],
            linked_events: vec![(ev.id.clone(), "display_4101_tdr".to_string())],
        });
    }

    // 4. Storage errors (Disk / storahci / stornvme / Ntfs) (INC-008)
    for ev in events.iter().filter(|e| {
        e.channel == "System"
            && matches!(
                e.provider.as_str(),
                "disk" | "Disk" | "storahci" | "stornvme" | "Ntfs" | "NTFS"
            )
            && matches!(e.severity.as_str(), "error" | "critical")
    }) {
        let ts = ev.logged_ms.or(ev.occurred_ms);
        findings.push(DiagnosticFinding {
            incident_type: "storage_io_error".to_string(),
            severity: "error".to_string(),
            signature: format!("storage:{}:{}:{}", ev.provider, ev.event_id, ev.id),
            occurred_ms: ts,
            boot_confidence: "high".to_string(),
            bsod_status: "not_applicable".to_string(),
            root_cause_status: "possible".to_string(),
            no_sensor_history: !has_sensor_readings,
            facts: vec![format!(
                "Storage provider {} logged {} event #{}.",
                ev.provider, ev.severity, ev.event_id
            )],
            hypotheses: vec![
                "Possible drive media/controller/cable/NVMe reset or filesystem corruption; verify SMART separately.".to_string(),
            ],
            contrary_evidence: vec![],
            gaps_unknown: vec!["Standard-user scan may not include raw SMART counters.".to_string()],
            linked_events: vec![(ev.id.clone(), "storage_provider_error".to_string())],
        });
    }

    // 5. Application Crash 1000 vs Hang 1002 (INC-010, INC-011: never classify hang as crash)
    for ev in events.iter().filter(|e| {
        e.channel == "Application"
            && ((e.provider == "Application Error" && e.event_id == 1000)
                || (e.provider == "Application Hang" && e.event_id == 1002))
    }) {
        let is_hang = ev.event_id == 1002;
        let ts = ev.logged_ms.or(ev.occurred_ms);
        findings.push(DiagnosticFinding {
            incident_type: if is_hang {
                "application_hang".to_string()
            } else {
                "application_crash".to_string()
            },
            severity: if is_hang { "warning" } else { "error" }.to_string(),
            signature: format!("app_{}:{}", ev.event_id, ev.id),
            occurred_ms: ts,
            boot_confidence: "high".to_string(),
            bsod_status: "not_applicable".to_string(),
            root_cause_status: "possible".to_string(),
            no_sensor_history: !has_sensor_readings,
            facts: vec![if is_hang {
                "Application Hang 1002 logged; classified distinctly as hang, NOT application crash.".to_string()
            } else {
                "Application Error 1000 logged for faulting process.".to_string()
            }],
            hypotheses: vec![if is_hang {
                "UI thread deadlock, slow I/O, or resource contention.".to_string()
            } else {
                "Unhandled exception or native access violation in application module.".to_string()
            }],
            contrary_evidence: vec![],
            gaps_unknown: vec!["Process stack trace not captured without user-consented WER report.".to_string()],
            linked_events: vec![(ev.id.clone(), format!("app_event_{}", ev.event_id))],
        });
    }

    // 6. Resource Exhaustion (INC-009: distinct from faulty RAM)
    for ev in events.iter().filter(|e| {
        e.channel == "System"
            && e.provider == "Microsoft-Windows-Resource-Exhaustion-Detector"
            && e.event_id == 2004
    }) {
        let ts = ev.logged_ms.or(ev.occurred_ms);
        findings.push(DiagnosticFinding {
            incident_type: "memory_resource_exhaustion".to_string(),
            severity: "warning".to_string(),
            signature: format!("res_exhaust_2004:{}", ev.id),
            occurred_ms: ts,
            boot_confidence: "high".to_string(),
            bsod_status: "not_applicable".to_string(),
            root_cause_status: "possible".to_string(),
            no_sensor_history: !has_sensor_readings,
            facts: vec!["Windows Resource-Exhaustion-Detector 2004 observed virtual memory exhaustion.".to_string()],
            hypotheses: vec![
                "Memory commit pressure or leak; this is distinct from physical RAM hardware fault.".to_string(),
            ],
            contrary_evidence: vec![],
            gaps_unknown: vec![],
            linked_events: vec![(ev.id.clone(), "resource_exhaustion_2004".to_string())],
        });
    }

    findings
}

/// Offline metric statistics with coverage & method disclosure (ANA-001).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricStats {
    pub unit: String,
    pub count: usize,
    pub expected_count: usize,
    pub coverage_ratio: f64,
    pub min: f64,
    pub max: f64,
    pub mean: f64,
    pub median: f64,
    pub p95: f64,
    pub p99: f64,
    pub method: String,
}

pub fn compute_metric_stats(
    values: &[f64],
    unit: &str,
    expected_count: usize,
) -> Option<MetricStats> {
    let mut clean: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if clean.is_empty() {
        return None;
    }
    clean.sort_by(|a, b| a.total_cmp(b));
    let n = clean.len();
    let min = clean[0];
    let max = clean[n - 1];
    let mean = clean.iter().sum::<f64>() / (n as f64);
    let pct = |p: f64| -> f64 {
        let idx = (((n - 1) as f64) * p).round() as usize;
        clean[idx.min(n - 1)]
    };
    let coverage_ratio = if expected_count > 0 {
        (n as f64 / expected_count as f64).min(1.0)
    } else {
        1.0
    };
    Some(MetricStats {
        unit: unit.to_string(),
        count: n,
        expected_count: expected_count.max(n),
        coverage_ratio,
        min,
        max,
        mean,
        median: pct(0.50),
        p95: pct(0.95),
        p99: pct(0.99),
        method: "nearest_rank_sorted_finite".to_string(),
    })
}
