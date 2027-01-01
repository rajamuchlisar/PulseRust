//! Hardware, Windows Event Log, and crash dump metadata collectors + deterministic fake providers.
//! Every single source read is strictly gated by `AcquisitionPermit::acquire_read()`.
//! Requirements: HAL-001..002, HW-001..016, MON-001..008, EVT-001..021, DMP-001..002, SCAN-001..003.

pub mod dumps;
pub mod windows_events;
pub mod windows_hardware;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::contracts::{AcquisitionSource, CommandError, DiscoverySource, EventChannel};
use crate::runtime::job::{AcquisitionPermit, PermitError};
use crate::storage::session_db::{GapRow, WindowsEventRow};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareCapability {
    pub component_id: String,
    pub kind: String,
    pub name: String,
    pub provider: String,
    pub provider_version: String,
    pub status: String, // "supported" | "unsupported" | "denied" | "unavailable"
    pub attributes_json: String,
    pub sensors: Vec<SensorDescriptor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorDescriptor {
    pub sensor_id: String,
    pub component_id: String,
    pub metric: String,
    pub unit: String,
    pub quality_capability: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SensorSample {
    pub sensor_id: String,
    pub component_id: String,
    pub metric: String,
    pub unit: String,
    pub provider: String,
    pub quality: String, // "valid" | "unsupported" | "unavailable" | "denied" | "stale" | "error"
    pub value: Option<f64>,
    pub utc_ms: i64,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone)]
pub struct ChannelScanCoverage {
    pub channel: String,
    pub status: String, // "complete" | "partial" | "denied" | "unsupported" | "disabled"
    pub records_read: u32,
    pub bytes_read: u64,
    pub stop_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HistoricalScanOutput {
    pub events: Vec<WindowsEventRow>,
    pub gaps: Vec<GapRow>,
    pub coverage: Vec<ChannelScanCoverage>,
    pub partial: bool,
    pub stop_reason: String,
}

pub trait HardwareProvider: Send + Sync {
    fn discover(
        &self,
        permit: &AcquisitionPermit,
        sources: &[DiscoverySource],
    ) -> Result<Vec<HardwareCapability>, CommandError>;

    fn sample(
        &self,
        permit: &AcquisitionPermit,
        sources: &[AcquisitionSource],
    ) -> Result<Vec<SensorSample>, CommandError>;
}

pub trait EventProvider: Send + Sync {
    fn scan_historical(
        &self,
        permit: &AcquisitionPermit,
        channels: &[EventChannel],
        from_ms: i64,
        to_ms: i64,
        max_records: u32,
    ) -> Result<HistoricalScanOutput, CommandError>;
}

pub fn permit_err_to_cmd(err: PermitError) -> CommandError {
    match err {
        PermitError::DeadlineReached => CommandError::new(
            crate::contracts::ErrorCode::Timeout,
            "acquisition stopped: session deadline reached",
        ),
        PermitError::Cancelled | PermitError::Revoked => CommandError::new(
            crate::contracts::ErrorCode::Cancelled,
            "acquisition stopped: permit cancelled or revoked",
        ),
    }
}

/// Deterministic fake hardware provider for unit & fault tests (F-02, F-03, F-07, F-08, TEST-002).
#[derive(Debug, Default)]
pub struct FakeHardwareProvider {
    pub actual_calls: AtomicU32,
    pub simulate_hang_ms: u64,
    pub simulate_unsupported_thermal: bool,
    pub fail_next: AtomicBool,
}

impl FakeHardwareProvider {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            actual_calls: AtomicU32::new(0),
            simulate_hang_ms: 0,
            simulate_unsupported_thermal: true,
            fail_next: AtomicBool::new(false),
        })
    }

    pub fn calls(&self) -> u32 {
        self.actual_calls.load(Ordering::SeqCst)
    }
}

impl HardwareProvider for FakeHardwareProvider {
    fn discover(
        &self,
        permit: &AcquisitionPermit,
        sources: &[DiscoverySource],
    ) -> Result<Vec<HardwareCapability>, CommandError> {
        let _elapsed = permit.acquire_read().map_err(permit_err_to_cmd)?;
        self.actual_calls.fetch_add(1, Ordering::SeqCst);
        let mut caps = Vec::new();
        for src in sources {
            match src {
                DiscoverySource::Cpu => caps.push(HardwareCapability {
                    component_id: "fake:cpu:0".to_string(),
                    kind: "cpu".to_string(),
                    name: "Synthetic Test CPU".to_string(),
                    provider: "fake_hal".to_string(),
                    provider_version: "2.0.0".to_string(),
                    status: "supported".to_string(),
                    attributes_json: r#"{"logical_cores":8}"#.to_string(),
                    sensors: vec![SensorDescriptor {
                        sensor_id: "fake:cpu:0:usage_pct".to_string(),
                        component_id: "fake:cpu:0".to_string(),
                        metric: "cpu_usage".to_string(),
                        unit: "%".to_string(),
                        quality_capability: "supported".to_string(),
                    }],
                }),
                DiscoverySource::Thermal => caps.push(HardwareCapability {
                    component_id: "fake:thermal:0".to_string(),
                    kind: "thermal".to_string(),
                    name: "Synthetic Thermal".to_string(),
                    provider: "fake_hal".to_string(),
                    provider_version: "2.0.0".to_string(),
                    status: if self.simulate_unsupported_thermal {
                        "unsupported".to_string()
                    } else {
                        "supported".to_string()
                    },
                    attributes_json: "{}".to_string(),
                    sensors: vec![SensorDescriptor {
                        sensor_id: "fake:thermal:0:temp_c".to_string(),
                        component_id: "fake:thermal:0".to_string(),
                        metric: "cpu_temp".to_string(),
                        unit: "C".to_string(),
                        quality_capability: if self.simulate_unsupported_thermal {
                            "unsupported".to_string()
                        } else {
                            "supported".to_string()
                        },
                    }],
                }),
                other => caps.push(HardwareCapability {
                    component_id: format!("fake:{other:?}:0").to_ascii_lowercase(),
                    kind: format!("{other:?}").to_ascii_lowercase(),
                    name: format!("Synthetic {other:?}"),
                    provider: "fake_hal".to_string(),
                    provider_version: "2.0.0".to_string(),
                    status: "supported".to_string(),
                    attributes_json: "{}".to_string(),
                    sensors: vec![],
                }),
            }
        }
        Ok(caps)
    }

    fn sample(
        &self,
        permit: &AcquisitionPermit,
        sources: &[AcquisitionSource],
    ) -> Result<Vec<SensorSample>, CommandError> {
        // Strict deadline/cancel gate BEFORE any work
        let elapsed = permit.acquire_read().map_err(permit_err_to_cmd)?;
        if self.simulate_hang_ms > 0 {
            // Simulate cooperative interruptible hang checking permit every 5ms
            let mut waited = 0u64;
            while waited < self.simulate_hang_ms {
                if permit.is_cancelled() || permit.is_revoked() || permit.is_expired() {
                    return Err(permit_err_to_cmd(PermitError::DeadlineReached));
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
                waited += 5;
            }
        }
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Err(CommandError::internal("synthetic provider fault"));
        }
        self.actual_calls.fetch_add(1, Ordering::SeqCst);
        let utc_ms = permit.clock().now_utc_ms();
        let mut out = Vec::new();
        for src in sources {
            match src {
                AcquisitionSource::Cpu => out.push(SensorSample {
                    sensor_id: "fake:cpu:0:usage_pct".to_string(),
                    component_id: "fake:cpu:0".to_string(),
                    metric: "cpu_usage".to_string(),
                    unit: "%".to_string(),
                    provider: "fake_hal".to_string(),
                    quality: "valid".to_string(),
                    value: Some(25.0 + ((elapsed / 1000) % 10) as f64),
                    utc_ms,
                    elapsed_ms: elapsed,
                }),
                AcquisitionSource::Memory => out.push(SensorSample {
                    sensor_id: "fake:memory:0:used_pct".to_string(),
                    component_id: "fake:memory:0".to_string(),
                    metric: "memory_used".to_string(),
                    unit: "%".to_string(),
                    provider: "fake_hal".to_string(),
                    quality: "valid".to_string(),
                    value: Some(48.5),
                    utc_ms,
                    elapsed_ms: elapsed,
                }),
                AcquisitionSource::Thermal => out.push(SensorSample {
                    sensor_id: "fake:thermal:0:temp_c".to_string(),
                    component_id: "fake:thermal:0".to_string(),
                    metric: "cpu_temp".to_string(),
                    unit: "C".to_string(),
                    provider: "fake_hal".to_string(),
                    quality: if self.simulate_unsupported_thermal {
                        "unsupported".to_string()
                    } else {
                        "valid".to_string()
                    },
                    // Unsupported MUST have value=None, distinct from 0.0 (HW-013)
                    value: if self.simulate_unsupported_thermal {
                        None
                    } else {
                        Some(55.0)
                    },
                    utc_ms,
                    elapsed_ms: elapsed,
                }),
                _ => {}
            }
        }
        Ok(out)
    }
}

/// Deterministic fake Windows Event Log provider for F-13, F-14, F-15, F-17 tests.
pub struct FakeEventProvider {
    pub events: Vec<WindowsEventRow>,
    pub denied_channels: Vec<String>,
    pub rollover_channels: Vec<String>,
}

impl EventProvider for FakeEventProvider {
    fn scan_historical(
        &self,
        permit: &AcquisitionPermit,
        channels: &[EventChannel],
        from_ms: i64,
        to_ms: i64,
        max_records: u32,
    ) -> Result<HistoricalScanOutput, CommandError> {
        let mut out_events = Vec::new();
        let mut gaps = Vec::new();
        let mut coverage = Vec::new();
        let mut partial = false;
        let mut stop_reason = "complete".to_string();

        for ch in channels {
            if let Err(pe) = permit.acquire_read() {
                partial = true;
                stop_reason = format!("{pe:?}").to_ascii_lowercase();
                coverage.push(ChannelScanCoverage {
                    channel: ch.as_label().to_string(),
                    status: "partial".to_string(),
                    records_read: 0,
                    bytes_read: 0,
                    stop_reason: Some(stop_reason.clone()),
                });
                break;
            }
            let ch_label = ch.as_label();
            if self.denied_channels.iter().any(|c| c == ch_label) {
                partial = true;
                gaps.push(GapRow {
                    id: format!("gap_{}", uuid::Uuid::new_v4().simple()),
                    source: format!("eventlog:{ch_label}"),
                    from_ms,
                    to_ms: Some(to_ms),
                    reason: "access_denied".to_string(),
                    lost_count: None,
                    confidence: "confirmed".to_string(),
                });
                coverage.push(ChannelScanCoverage {
                    channel: ch_label.to_string(),
                    status: "denied".to_string(),
                    records_read: 0,
                    bytes_read: 0,
                    stop_reason: Some("access_denied".to_string()),
                });
                continue;
            }
            if self.rollover_channels.iter().any(|c| c == ch_label) {
                partial = true;
                gaps.push(GapRow {
                    id: format!("gap_{}", uuid::Uuid::new_v4().simple()),
                    source: format!("eventlog:{ch_label}"),
                    from_ms,
                    to_ms: Some(to_ms),
                    reason: "log_cleared_or_rollover".to_string(),
                    lost_count: None,
                    confidence: "observed".to_string(),
                });
            }

            let mut ch_count = 0u32;
            let mut ch_bytes = 0u64;
            for ev in &self.events {
                if ev.channel != ch_label {
                    continue;
                }
                let ts = ev.occurred_ms.or(ev.logged_ms).unwrap_or(ev.acquired_ms);
                if ts < from_ms || ts >= to_ms {
                    continue;
                }
                if out_events.len() as u32 >= max_records {
                    partial = true;
                    stop_reason = "max_records_reached".to_string();
                    break;
                }
                if permit.is_expired() || permit.is_cancelled() {
                    partial = true;
                    stop_reason = "deadline_or_cancelled".to_string();
                    break;
                }
                ch_bytes += ev.raw_xml.as_ref().map(|s| s.len() as u64).unwrap_or(256);
                out_events.push(ev.clone());
                ch_count += 1;
            }

            coverage.push(ChannelScanCoverage {
                channel: ch_label.to_string(),
                status: if partial { "partial" } else { "complete" }.to_string(),
                records_read: ch_count,
                bytes_read: ch_bytes,
                stop_reason: if partial {
                    Some(stop_reason.clone())
                } else {
                    None
                },
            });
        }

        Ok(HistoricalScanOutput {
            events: out_events,
            gaps,
            coverage,
            partial,
            stop_reason,
        })
    }
}
