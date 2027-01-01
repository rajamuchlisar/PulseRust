//! Native standard-user Windows hardware discovery and telemetry sampler.
//! Requirements: HW-001..016, HAL-001..002, MON-001..008, SEC-019.
//! - Every single read is gated by `AcquisitionPermit::acquire_read()`.
//! - NEVER installs kernel drivers, NEVER wakes dGPU unnecessarily, NEVER probes network externally.
//! - Unsupported sensors explicitly return `quality = "unsupported"` and `value = None` (distinct from 0.0).

use std::sync::Mutex;

use crate::collectors::{
    permit_err_to_cmd, HardwareCapability, HardwareProvider, SensorDescriptor, SensorSample,
};
use crate::contracts::{AcquisitionSource, CommandError, DiscoverySource};
use crate::runtime::job::AcquisitionPermit;

const PROVIDER_NAME: &str = "win32_native_hal";
const PROVIDER_VER: &str = "2.0.0";

#[derive(Debug, Default)]
struct PrevCpuTimes {
    idle: u64,
    kernel: u64,
    user: u64,
    initialized: bool,
}

#[derive(Debug, Default)]
pub struct WindowsHardwareProvider {
    prev_cpu: Mutex<PrevCpuTimes>,
}

impl WindowsHardwareProvider {
    pub fn new() -> Self {
        Self::default()
    }
}

impl HardwareProvider for WindowsHardwareProvider {
    fn discover(
        &self,
        permit: &AcquisitionPermit,
        sources: &[DiscoverySource],
    ) -> Result<Vec<HardwareCapability>, CommandError> {
        let mut caps = Vec::new();
        for src in sources {
            let _elapsed = permit.acquire_read().map_err(permit_err_to_cmd)?;
            match src {
                DiscoverySource::Cpu => caps.push(discover_cpu()),
                DiscoverySource::Memory => caps.push(discover_memory()),
                DiscoverySource::Storage => caps.extend(discover_storage()),
                DiscoverySource::Battery => caps.push(discover_battery()),
                DiscoverySource::Gpu => caps.extend(discover_gpu()),
                DiscoverySource::Network => caps.push(discover_network()),
                DiscoverySource::Thermal => caps.push(discover_thermal()),
                DiscoverySource::Process => caps.push(discover_process()),
            }
        }
        Ok(caps)
    }

    fn sample(
        &self,
        permit: &AcquisitionPermit,
        sources: &[AcquisitionSource],
    ) -> Result<Vec<SensorSample>, CommandError> {
        let mut samples = Vec::new();
        for src in sources {
            let elapsed = permit.acquire_read().map_err(permit_err_to_cmd)?;
            let utc_ms = permit.clock().now_utc_ms();
            match src {
                AcquisitionSource::Cpu => {
                    samples.push(self.sample_cpu(utc_ms, elapsed));
                }
                AcquisitionSource::Memory => {
                    samples.extend(sample_memory(utc_ms, elapsed));
                }
                AcquisitionSource::Storage => {
                    samples.extend(sample_storage(utc_ms, elapsed));
                }
                AcquisitionSource::Battery => {
                    samples.push(sample_battery(utc_ms, elapsed));
                }
                AcquisitionSource::Thermal => {
                    // Standard-user Win32 does not install kernel driver (SEC-019);
                    // report explicit `unsupported` with `value: None`, NEVER fake 0°C!
                    samples.push(SensorSample {
                        sensor_id: "win32:thermal:0:temp_c".to_string(),
                        component_id: "win32:thermal:0".to_string(),
                        metric: "thermal_package".to_string(),
                        unit: "C".to_string(),
                        provider: PROVIDER_NAME.to_string(),
                        quality: "unsupported".to_string(),
                        value: None,
                        utc_ms,
                        elapsed_ms: elapsed,
                    });
                }
                AcquisitionSource::Gpu => {
                    samples.push(SensorSample {
                        sensor_id: "win32:gpu:0:util_pct".to_string(),
                        component_id: "win32:gpu:0".to_string(),
                        metric: "gpu_utilization".to_string(),
                        unit: "%".to_string(),
                        provider: PROVIDER_NAME.to_string(),
                        quality: "unsupported".to_string(),
                        value: None,
                        utc_ms,
                        elapsed_ms: elapsed,
                    });
                }
                AcquisitionSource::Network => {
                    samples.push(sample_network_passive(utc_ms, elapsed));
                }
                AcquisitionSource::Process => {
                    samples.push(sample_process_count(utc_ms, elapsed));
                }
                AcquisitionSource::SystemEvents
                | AcquisitionSource::ApplicationEvents
                | AcquisitionSource::Etw => {}
            }
        }
        Ok(samples)
    }
}

impl WindowsHardwareProvider {
    fn sample_cpu(&self, utc_ms: i64, elapsed_ms: u64) -> SensorSample {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::FILETIME;
            use windows_sys::Win32::System::Threading::GetSystemTimes;

            fn ft_to_u64(ft: FILETIME) -> u64 {
                ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
            }

            let mut idle = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let mut kernel = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let mut user = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            // SAFETY: Pointers to valid stack-allocated FILETIME structs.
            let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
            if ok != 0 {
                let i = ft_to_u64(idle);
                let k = ft_to_u64(kernel);
                let u = ft_to_u64(user);
                if let Ok(mut prev) = self.prev_cpu.lock() {
                    if prev.initialized {
                        let di = i.saturating_sub(prev.idle);
                        let dk = k.saturating_sub(prev.kernel);
                        let du = u.saturating_sub(prev.user);
                        let total = dk.saturating_add(du);
                        prev.idle = i;
                        prev.kernel = k;
                        prev.user = u;
                        if total > 0 {
                            let busy = total.saturating_sub(di);
                            let pct = ((busy as f64) / (total as f64) * 100.0).clamp(0.0, 100.0);
                            return SensorSample {
                                sensor_id: "win32:cpu:0:usage_pct".to_string(),
                                component_id: "win32:cpu:0".to_string(),
                                metric: "cpu_usage".to_string(),
                                unit: "%".to_string(),
                                provider: PROVIDER_NAME.to_string(),
                                quality: "valid".to_string(),
                                value: Some(pct),
                                utc_ms,
                                elapsed_ms,
                            };
                        }
                    } else {
                        prev.idle = i;
                        prev.kernel = k;
                        prev.user = u;
                        prev.initialized = true;
                        // First tick has no prior delta; report unavailable rather than fabricating 0%
                        return SensorSample {
                            sensor_id: "win32:cpu:0:usage_pct".to_string(),
                            component_id: "win32:cpu:0".to_string(),
                            metric: "cpu_usage".to_string(),
                            unit: "%".to_string(),
                            provider: PROVIDER_NAME.to_string(),
                            quality: "unavailable".to_string(),
                            value: None,
                            utc_ms,
                            elapsed_ms,
                        };
                    }
                }
            }
        }
        SensorSample {
            sensor_id: "win32:cpu:0:usage_pct".to_string(),
            component_id: "win32:cpu:0".to_string(),
            metric: "cpu_usage".to_string(),
            unit: "%".to_string(),
            provider: PROVIDER_NAME.to_string(),
            quality: "unavailable".to_string(),
            value: None,
            utc_ms,
            elapsed_ms,
        }
    }
}

fn discover_cpu() -> HardwareCapability {
    let logical_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(0);
    let brand = read_hklm_string(
        "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
        "ProcessorNameString",
    )
    .unwrap_or_else(|| "Unknown CPU".to_string());
    let arch = std::env::consts::ARCH;

    HardwareCapability {
        component_id: "win32:cpu:0".to_string(),
        kind: "cpu".to_string(),
        name: brand.trim().to_string(),
        provider: PROVIDER_NAME.to_string(),
        provider_version: PROVIDER_VER.to_string(),
        status: "supported".to_string(),
        attributes_json: serde_json::json!({
            "logical_cores": logical_cores,
            "architecture": arch,
        })
        .to_string(),
        sensors: vec![SensorDescriptor {
            sensor_id: "win32:cpu:0:usage_pct".to_string(),
            component_id: "win32:cpu:0".to_string(),
            metric: "cpu_usage".to_string(),
            unit: "%".to_string(),
            quality_capability: "supported".to_string(),
        }],
    }
}

fn discover_memory() -> HardwareCapability {
    let (total_mib, avail_mib) = query_memory_mib().unwrap_or((0, 0));
    HardwareCapability {
        component_id: "win32:memory:0".to_string(),
        kind: "memory".to_string(),
        name: format!("System RAM ({total_mib} MiB)"),
        provider: PROVIDER_NAME.to_string(),
        provider_version: PROVIDER_VER.to_string(),
        status: if total_mib > 0 {
            "supported".to_string()
        } else {
            "unavailable".to_string()
        },
        attributes_json: serde_json::json!({
            "total_mib": total_mib,
            "available_mib": avail_mib,
            "speed_mhz": null,
        })
        .to_string(),
        sensors: vec![
            SensorDescriptor {
                sensor_id: "win32:memory:0:load_pct".to_string(),
                component_id: "win32:memory:0".to_string(),
                metric: "memory_load".to_string(),
                unit: "%".to_string(),
                quality_capability: "supported".to_string(),
            },
            SensorDescriptor {
                sensor_id: "win32:memory:0:available_mib".to_string(),
                component_id: "win32:memory:0".to_string(),
                metric: "memory_available".to_string(),
                unit: "MiB".to_string(),
                quality_capability: "supported".to_string(),
            },
        ],
    }
}

fn query_memory_mib() -> Option<(u64, u64)> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut st: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
        st.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if unsafe { GlobalMemoryStatusEx(&mut st) } != 0 {
            return Some((
                st.ullTotalPhys / (1024 * 1024),
                st.ullAvailPhys / (1024 * 1024),
            ));
        }
    }
    None
}

fn sample_memory(utc_ms: i64, elapsed_ms: u64) -> Vec<SensorSample> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut st: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
        st.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if unsafe { GlobalMemoryStatusEx(&mut st) } != 0 {
            let avail_mib = (st.ullAvailPhys as f64) / (1024.0 * 1024.0);
            let load_pct = st.dwMemoryLoad as f64;
            return vec![
                SensorSample {
                    sensor_id: "win32:memory:0:load_pct".to_string(),
                    component_id: "win32:memory:0".to_string(),
                    metric: "memory_load".to_string(),
                    unit: "%".to_string(),
                    provider: PROVIDER_NAME.to_string(),
                    quality: "valid".to_string(),
                    value: Some(load_pct),
                    utc_ms,
                    elapsed_ms,
                },
                SensorSample {
                    sensor_id: "win32:memory:0:available_mib".to_string(),
                    component_id: "win32:memory:0".to_string(),
                    metric: "memory_available".to_string(),
                    unit: "MiB".to_string(),
                    provider: PROVIDER_NAME.to_string(),
                    quality: "valid".to_string(),
                    value: Some(avail_mib),
                    utc_ms,
                    elapsed_ms,
                },
            ];
        }
    }
    vec![SensorSample {
        sensor_id: "win32:memory:0:load_pct".to_string(),
        component_id: "win32:memory:0".to_string(),
        metric: "memory_load".to_string(),
        unit: "%".to_string(),
        provider: PROVIDER_NAME.to_string(),
        quality: "unavailable".to_string(),
        value: None,
        utc_ms,
        elapsed_ms,
    }]
}

fn discover_storage() -> Vec<HardwareCapability> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        for vol in list_logical_volumes() {
            if let Ok((free, total)) = query_volume_space(&vol) {
                let id = format!(
                    "win32:volume:{}",
                    vol.trim_end_matches('\\').replace(':', "")
                );
                out.push(HardwareCapability {
                    component_id: id.clone(),
                    kind: "storage_volume".to_string(),
                    name: format!("Volume {vol}"),
                    provider: PROVIDER_NAME.to_string(),
                    provider_version: PROVIDER_VER.to_string(),
                    status: "supported".to_string(),
                    attributes_json: serde_json::json!({
                        "volume": vol,
                        "total_gib": total as f64 / (1024.0 * 1024.0 * 1024.0),
                        "free_gib": free as f64 / (1024.0 * 1024.0 * 1024.0),
                        "smart_status": "requires_elevated_or_unsupported",
                    })
                    .to_string(),
                    sensors: vec![SensorDescriptor {
                        sensor_id: format!("{id}:free_gib"),
                        component_id: id,
                        metric: "volume_free".to_string(),
                        unit: "GiB".to_string(),
                        quality_capability: "supported".to_string(),
                    }],
                });
            }
        }
    }
    if out.is_empty() {
        out.push(HardwareCapability {
            component_id: "win32:storage:0".to_string(),
            kind: "storage".to_string(),
            name: "Storage".to_string(),
            provider: PROVIDER_NAME.to_string(),
            provider_version: PROVIDER_VER.to_string(),
            status: "unavailable".to_string(),
            attributes_json: "{}".to_string(),
            sensors: vec![],
        });
    }
    out
}

fn sample_storage(utc_ms: i64, elapsed_ms: u64) -> Vec<SensorSample> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        for vol in list_logical_volumes() {
            if let Ok((free, _total)) = query_volume_space(&vol) {
                let id = format!(
                    "win32:volume:{}",
                    vol.trim_end_matches('\\').replace(':', "")
                );
                out.push(SensorSample {
                    sensor_id: format!("{id}:free_gib"),
                    component_id: id,
                    metric: "volume_free".to_string(),
                    unit: "GiB".to_string(),
                    provider: PROVIDER_NAME.to_string(),
                    quality: "valid".to_string(),
                    value: Some(free as f64 / (1024.0 * 1024.0 * 1024.0)),
                    utc_ms,
                    elapsed_ms,
                });
            }
        }
    }
    out
}

#[cfg(windows)]
fn list_logical_volumes() -> Vec<String> {
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDriveStringsW;
    let mut buf = vec![0u16; 256];
    let len = unsafe { GetLogicalDriveStringsW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if len == 0 || len >= buf.len() {
        return Vec::new();
    }
    buf[..len]
        .split(|&c| c == 0)
        .filter(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

#[cfg(windows)]
fn query_volume_space(vol: &str) -> Result<(u64, u64), ()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let mut wide: Vec<u16> = std::ffi::OsStr::new(vol).encode_wide().collect();
    wide.push(0);
    let mut free = 0u64;
    let mut total = 0u64;
    let mut total_free = 0u64;
    if unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, &mut total_free) } != 0 {
        Ok((free, total))
    } else {
        Err(())
    }
}

fn discover_battery() -> HardwareCapability {
    let has_battery = query_battery_status()
        .map(|(present, _, _)| present)
        .unwrap_or(false);
    HardwareCapability {
        component_id: "win32:battery:0".to_string(),
        kind: "battery".to_string(),
        name: if has_battery {
            "System Battery".to_string()
        } else {
            "No Battery Detected".to_string()
        },
        provider: PROVIDER_NAME.to_string(),
        provider_version: PROVIDER_VER.to_string(),
        status: if has_battery {
            "supported".to_string()
        } else {
            "unsupported".to_string()
        },
        attributes_json: serde_json::json!({ "present": has_battery }).to_string(),
        sensors: vec![SensorDescriptor {
            sensor_id: "win32:battery:0:charge_pct".to_string(),
            component_id: "win32:battery:0".to_string(),
            metric: "battery_charge".to_string(),
            unit: "%".to_string(),
            quality_capability: if has_battery {
                "supported".to_string()
            } else {
                "unsupported".to_string()
            },
        }],
    }
}

fn query_battery_status() -> Option<(bool, Option<f64>, u8)> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
        let mut st: SYSTEM_POWER_STATUS = unsafe { std::mem::zeroed() };
        if unsafe { GetSystemPowerStatus(&mut st) } != 0 {
            let no_battery = (st.BatteryFlag & 128) != 0;
            let pct = if !no_battery && st.BatteryLifePercent <= 100 {
                Some(st.BatteryLifePercent as f64)
            } else {
                None
            };
            return Some((!no_battery, pct, st.ACLineStatus));
        }
    }
    None
}

fn sample_battery(utc_ms: i64, elapsed_ms: u64) -> SensorSample {
    match query_battery_status() {
        Some((true, Some(pct), _)) => SensorSample {
            sensor_id: "win32:battery:0:charge_pct".to_string(),
            component_id: "win32:battery:0".to_string(),
            metric: "battery_charge".to_string(),
            unit: "%".to_string(),
            provider: PROVIDER_NAME.to_string(),
            quality: "valid".to_string(),
            value: Some(pct),
            utc_ms,
            elapsed_ms,
        },
        Some((false, _, _)) => SensorSample {
            sensor_id: "win32:battery:0:charge_pct".to_string(),
            component_id: "win32:battery:0".to_string(),
            metric: "battery_charge".to_string(),
            unit: "%".to_string(),
            provider: PROVIDER_NAME.to_string(),
            quality: "unsupported".to_string(),
            value: None,
            utc_ms,
            elapsed_ms,
        },
        _ => SensorSample {
            sensor_id: "win32:battery:0:charge_pct".to_string(),
            component_id: "win32:battery:0".to_string(),
            metric: "battery_charge".to_string(),
            unit: "%".to_string(),
            provider: PROVIDER_NAME.to_string(),
            quality: "unavailable".to_string(),
            value: None,
            utc_ms,
            elapsed_ms,
        },
    }
}

fn discover_gpu() -> Vec<HardwareCapability> {
    let mut caps = Vec::new();
    #[cfg(windows)]
    {
        use std::collections::HashSet;
        use windows_sys::Win32::Graphics::Gdi::{EnumDisplayDevicesW, DISPLAY_DEVICEW};

        let mut seen = HashSet::new();
        let mut idx = 0u32;
        while idx < 16 {
            let mut dd: DISPLAY_DEVICEW = unsafe { std::mem::zeroed() };
            dd.cb = std::mem::size_of::<DISPLAY_DEVICEW>() as u32;
            if unsafe { EnumDisplayDevicesW(std::ptr::null(), idx, &mut dd, 0) } == 0 {
                break;
            }
            idx += 1;
            let name = utf16_z_to_string(&dd.DeviceString);
            let dev_id = utf16_z_to_string(&dd.DeviceID);
            if name.is_empty() || !seen.insert((name.clone(), dev_id.clone())) {
                continue;
            }
            let comp_id = format!("win32:gpu:{}", caps.len());
            caps.push(HardwareCapability {
                component_id: comp_id,
                kind: "gpu".to_string(),
                name,
                provider: PROVIDER_NAME.to_string(),
                provider_version: PROVIDER_VER.to_string(),
                status: "supported".to_string(),
                attributes_json: serde_json::json!({
                    "device_id": dev_id,
                    "telemetry_note": "read-only display enumeration; does not wake dGPU",
                })
                .to_string(),
                sensors: vec![],
            });
        }
    }
    if caps.is_empty() {
        caps.push(HardwareCapability {
            component_id: "win32:gpu:0".to_string(),
            kind: "gpu".to_string(),
            name: "No Display Adapter Enumerated".to_string(),
            provider: PROVIDER_NAME.to_string(),
            provider_version: PROVIDER_VER.to_string(),
            status: "unavailable".to_string(),
            attributes_json: "{}".to_string(),
            sensors: vec![],
        });
    }
    caps
}

fn discover_network() -> HardwareCapability {
    HardwareCapability {
        component_id: "win32:network:0".to_string(),
        kind: "network".to_string(),
        name: "Local Network Adapters (Passive Counters)".to_string(),
        provider: PROVIDER_NAME.to_string(),
        provider_version: PROVIDER_VER.to_string(),
        status: "supported".to_string(),
        attributes_json: r#"{"passive_only":true,"outbound_probes":false}"#.to_string(),
        sensors: vec![SensorDescriptor {
            sensor_id: "win32:network:0:rx_tx_kib".to_string(),
            component_id: "win32:network:0".to_string(),
            metric: "network_total_octets".to_string(),
            unit: "KiB".to_string(),
            quality_capability: "supported".to_string(),
        }],
    }
}

/// Passive local interface counters via `GetIfTable2` — ZERO network egress or probes (MON-007, PORT-004).
fn sample_network_passive(utc_ms: i64, elapsed_ms: u64) -> SensorSample {
    #[cfg(windows)]
    {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            FreeMibTable, GetIfTable2, MIB_IF_TABLE2,
        };
        let mut table_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        // SAFETY: `GetIfTable2` allocates a MIB_IF_TABLE2 freed immediately via `FreeMibTable`.
        let status = unsafe { GetIfTable2(&mut table_ptr) };
        if status == 0 && !table_ptr.is_null() {
            let total_octets = unsafe {
                let count = (*table_ptr).NumEntries as usize;
                let rows = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count);
                let mut sum: u64 = 0;
                for row in rows {
                    sum = sum
                        .saturating_add(row.InOctets)
                        .saturating_add(row.OutOctets);
                }
                FreeMibTable(table_ptr.cast());
                sum
            };
            return SensorSample {
                sensor_id: "win32:network:0:rx_tx_kib".to_string(),
                component_id: "win32:network:0".to_string(),
                metric: "network_total_octets".to_string(),
                unit: "KiB".to_string(),
                provider: PROVIDER_NAME.to_string(),
                quality: "valid".to_string(),
                value: Some(total_octets as f64 / 1024.0),
                utc_ms,
                elapsed_ms,
            };
        }
    }
    SensorSample {
        sensor_id: "win32:network:0:rx_tx_kib".to_string(),
        component_id: "win32:network:0".to_string(),
        metric: "network_total_octets".to_string(),
        unit: "KiB".to_string(),
        provider: PROVIDER_NAME.to_string(),
        quality: "unavailable".to_string(),
        value: None,
        utc_ms,
        elapsed_ms,
    }
}

fn discover_thermal() -> HardwareCapability {
    HardwareCapability {
        component_id: "win32:thermal:0".to_string(),
        kind: "thermal".to_string(),
        name: "Thermal Sensors (No Kernel Driver)".to_string(),
        provider: PROVIDER_NAME.to_string(),
        provider_version: PROVIDER_VER.to_string(),
        status: "unsupported".to_string(),
        attributes_json: r#"{"reason":"standard_user_no_kernel_driver_policy"}"#.to_string(),
        sensors: vec![SensorDescriptor {
            sensor_id: "win32:thermal:0:temp_c".to_string(),
            component_id: "win32:thermal:0".to_string(),
            metric: "thermal_package".to_string(),
            unit: "C".to_string(),
            quality_capability: "unsupported".to_string(),
        }],
    }
}

fn discover_process() -> HardwareCapability {
    HardwareCapability {
        component_id: "win32:process:0".to_string(),
        kind: "process".to_string(),
        name: "Local Process Snapshot".to_string(),
        provider: PROVIDER_NAME.to_string(),
        provider_version: PROVIDER_VER.to_string(),
        status: "supported".to_string(),
        attributes_json: r#"{"command_line_captured":false}"#.to_string(),
        sensors: vec![SensorDescriptor {
            sensor_id: "win32:process:0:count".to_string(),
            component_id: "win32:process:0".to_string(),
            metric: "process_count".to_string(),
            unit: "count".to_string(),
            quality_capability: "supported".to_string(),
        }],
    }
}

fn sample_process_count(utc_ms: i64, elapsed_ms: u64) -> SensorSample {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
            let mut pe: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
            pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut count = 0u32;
            if unsafe { Process32FirstW(snap, &mut pe) } != 0 {
                count += 1;
                while unsafe { Process32NextW(snap, &mut pe) } != 0 {
                    count += 1;
                }
            }
            unsafe { CloseHandle(snap) };
            return SensorSample {
                sensor_id: "win32:process:0:count".to_string(),
                component_id: "win32:process:0".to_string(),
                metric: "process_count".to_string(),
                unit: "count".to_string(),
                provider: PROVIDER_NAME.to_string(),
                quality: "valid".to_string(),
                value: Some(count as f64),
                utc_ms,
                elapsed_ms,
            };
        }
    }
    SensorSample {
        sensor_id: "win32:process:0:count".to_string(),
        component_id: "win32:process:0".to_string(),
        metric: "process_count".to_string(),
        unit: "count".to_string(),
        provider: PROVIDER_NAME.to_string(),
        quality: "unavailable".to_string(),
        value: None,
        utc_ms,
        elapsed_ms,
    }
}

#[cfg(windows)]
fn utf16_z_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn read_hklm_string(subkey: &str, value_name: &str) -> Option<String> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Registry::{
            RegCloseKey, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
            RRF_RT_REG_SZ,
        };
        let mut sk_w: Vec<u16> = std::ffi::OsStr::new(subkey).encode_wide().collect();
        sk_w.push(0);
        let mut vn_w: Vec<u16> = std::ffi::OsStr::new(value_name).encode_wide().collect();
        vn_w.push(0);
        let mut hkey: HKEY = std::ptr::null_mut();
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sk_w.as_ptr(), 0, KEY_READ, &mut hkey) } != 0
        {
            return None;
        }
        let mut buf = vec![0u16; 256];
        let mut bytes_len = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegGetValueW(
                hkey,
                std::ptr::null(),
                vn_w.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut bytes_len,
            )
        };
        unsafe { RegCloseKey(hkey) };
        if rc == 0 {
            return Some(utf16_z_to_string(&buf));
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (subkey, value_name);
    }
    None
}
