//! Bounded Windows Event Log historical scanner using Win32 `wevtapi` (`EvtQuery`, `EvtNext`, `EvtRender`, `EvtClose`).
//! Requirements: EVT-001..021, SCAN-001..003, F-13, F-14, F-17.
//! NEVER clears Windows logs, NEVER enables disabled channels, NEVER probes outside explicit Scan job.

use sha2::{Digest, Sha256};

use crate::collectors::{ChannelScanCoverage, EventProvider, HistoricalScanOutput};
use crate::contracts::{
    CommandError, EventChannel, MAX_RAW_XML_BYTES, PER_DATASET_CAP_BYTES, SCAN_MAX_RECORDS,
};
use crate::runtime::job::AcquisitionPermit;
use crate::storage::session_db::{GapRow, WindowsEventRow};

#[derive(Debug, Default)]
pub struct WindowsEventLogProvider;

impl WindowsEventLogProvider {
    pub fn new() -> Self {
        Self
    }
}

/// Safe bounded XML field extractor rejecting `<!DOCTYPE`/`<!ENTITY` (XXE protection — F-19).
/// Extracts canonical Windows Event identity fields: provider name/guid, event_id, version,
/// level, SystemTime, EventRecordID, Channel, and basic EventData summary.
pub fn parse_windows_event_xml(
    xml: &str,
    fallback_channel: &str,
    acquired_ms: i64,
    offset_min: Option<i32>,
) -> Result<WindowsEventRow, CommandError> {
    if xml.len() > MAX_RAW_XML_BYTES {
        return Err(CommandError::limit("event XML exceeds 1 MiB limit"));
    }
    let upper = xml.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return Err(CommandError::denied("XXE/DOCTYPE rejected in event XML"));
    }

    let provider = extract_attr(xml, "Provider", "Name").unwrap_or_else(|| "Unknown".to_string());
    let provider_guid = extract_attr(xml, "Provider", "Guid");
    let event_id = extract_tag_text(xml, "EventID")
        .and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(0)
        .max(0);
    let version = extract_tag_text(xml, "Version").and_then(|s| s.trim().parse::<i64>().ok());
    let level = extract_tag_text(xml, "Level").and_then(|s| s.trim().parse::<i64>().ok());
    let record_id =
        extract_tag_text(xml, "EventRecordID").and_then(|s| s.trim().parse::<i64>().ok());
    let channel = extract_tag_text(xml, "Channel").unwrap_or_else(|| fallback_channel.to_string());
    let logged_ms = extract_attr(xml, "TimeCreated", "SystemTime")
        .and_then(|ts| chrono::DateTime::parse_from_rfc3339(&ts).ok())
        .map(|dt| dt.timestamp_millis());

    let severity = match level {
        Some(1) => "critical",
        Some(2) => "error",
        Some(3) => "warning",
        _ => "info",
    }
    .to_string();

    let raw_sha256 = hex::encode(Sha256::digest(xml.as_bytes()));
    let generation = "win_evtx_live_gen1".to_string();
    let occurrence_token = match record_id {
        Some(rid) => format!("rec:{channel}:{rid}:v{}", version.unwrap_or(0)),
        None => format!("occ:{channel}:{}:{acquired_ms}", &raw_sha256[..16]),
    };

    // Extract human-readable EventData pairs as fallback message when localized metadata isn't rendered
    let data_summary = extract_event_data_summary(xml);
    let (message, message_status) = if !data_summary.is_empty() {
        (Some(data_summary), "xml_extracted".to_string())
    } else {
        (
            Some(format!("{provider} EventID {event_id}")),
            "fallback_xml_summary".to_string(),
        )
    };

    let id = format!(
        "evt_{}",
        &hex::encode(Sha256::digest(
            format!("{channel}|{generation}|{occurrence_token}").as_bytes()
        ))[..24]
    );

    Ok(WindowsEventRow {
        id,
        boot_id: None,
        channel,
        generation,
        record_id,
        occurrence_token,
        provider,
        provider_guid,
        event_id,
        version,
        level,
        severity,
        occurred_ms: logged_ms,
        logged_ms,
        acquired_ms,
        offset_min,
        clock_confidence: if logged_ms.is_some() {
            "os_event_time".to_string()
        } else {
            "missing_timestamp".to_string()
        },
        raw_xml: Some(xml.to_string()),
        raw_sha256: Some(raw_sha256),
        message,
        message_status,
    })
}

fn extract_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{tag}");
    let start_idx = xml.find(&open_prefix)?;
    let after_open = &xml[start_idx + open_prefix.len()..];
    let gt = after_open.find('>')?;
    if after_open[..gt].ends_with('/') {
        return None;
    }
    let content_start = start_idx + open_prefix.len() + gt + 1;
    let close_tag = format!("</{tag}>");
    let end_rel = xml[content_start..].find(&close_tag)?;
    Some(xml[content_start..content_start + end_rel].to_string())
}

fn extract_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let open_prefix = format!("<{tag}");
    let start_idx = xml.find(&open_prefix)?;
    let after_open = &xml[start_idx + open_prefix.len()..];
    let gt = after_open.find('>')?;
    let header = &after_open[..gt];
    let needle = format!("{attr}='");
    if let Some(pos) = header.find(&needle) {
        let rest = &header[pos + needle.len()..];
        let end = rest.find('\'')?;
        return Some(rest[..end].to_string());
    }
    let needle_dq = format!("{attr}=\"");
    if let Some(pos) = header.find(&needle_dq) {
        let rest = &header[pos + needle_dq.len()..];
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    None
}

fn extract_event_data_summary(xml: &str) -> String {
    let mut parts = Vec::new();
    let mut slice = xml;
    while let Some(idx) = slice.find("<Data") {
        slice = &slice[idx..];
        let Some(gt) = slice.find('>') else {
            break;
        };
        if slice[..gt].ends_with('/') {
            slice = &slice[gt + 1..];
            continue;
        }
        let header = &slice[..gt];
        let name = header
            .find("Name='")
            .and_then(|p| header[p + 6..].split('\'').next())
            .or_else(|| {
                header
                    .find("Name=\"")
                    .and_then(|p| header[p + 6..].split('"').next())
            });
        let rest = &slice[gt + 1..];
        let Some(end) = rest.find("</Data>") else {
            break;
        };
        let val = rest[..end].trim();
        if !val.is_empty() {
            if let Some(n) = name {
                parts.push(format!("{n}={val}"));
            } else {
                parts.push(val.to_string());
            }
        }
        if parts.len() >= 8 {
            break;
        }
        slice = &rest[end + 7..];
    }
    parts.join("; ")
}

impl EventProvider for WindowsEventLogProvider {
    fn scan_historical(
        &self,
        permit: &AcquisitionPermit,
        channels: &[EventChannel],
        from_ms: i64,
        to_ms: i64,
        max_records: u32,
    ) -> Result<HistoricalScanOutput, CommandError> {
        let cap_records = max_records.min(SCAN_MAX_RECORDS);
        let mut events = Vec::new();
        let mut gaps = Vec::new();
        let mut coverage = Vec::new();
        let mut partial = false;
        let mut stop_reason = "complete".to_string();
        let mut total_bytes = 0u64;

        let from_iso = chrono::DateTime::from_timestamp_millis(from_ms)
            .unwrap_or_else(chrono::Utc::now)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let to_iso = chrono::DateTime::from_timestamp_millis(to_ms)
            .unwrap_or_else(chrono::Utc::now)
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let xpath =
            format!("*[System[TimeCreated[@SystemTime>='{from_iso}' and @SystemTime<'{to_iso}']]]");

        for (idx, ch) in channels.iter().enumerate() {
            if events.len() as u32 >= cap_records || total_bytes >= PER_DATASET_CAP_BYTES {
                partial = true;
                coverage.push(ChannelScanCoverage {
                    channel: ch.as_label().to_string(),
                    status: "partial".to_string(),
                    records_read: 0,
                    bytes_read: 0,
                    stop_reason: Some(stop_reason.clone()),
                });
                continue;
            }
            if let Err(pe) = permit.acquire_read() {
                partial = true;
                stop_reason = format!("{pe:?}").to_ascii_lowercase();
                for rem in &channels[idx..] {
                    coverage.push(ChannelScanCoverage {
                        channel: rem.as_label().to_string(),
                        status: "partial".to_string(),
                        records_read: 0,
                        bytes_read: 0,
                        stop_reason: Some(stop_reason.clone()),
                    });
                }
                break;
            }

            #[cfg(windows)]
            {
                let res = scan_channel_win32(
                    permit,
                    *ch,
                    &xpath,
                    from_ms,
                    to_ms,
                    cap_records.saturating_sub(events.len() as u32),
                    PER_DATASET_CAP_BYTES.saturating_sub(total_bytes),
                );
                match res {
                    Ok((ch_events, ch_gaps, ch_cov, hit_limit, reason)) => {
                        total_bytes = total_bytes.saturating_add(ch_cov.bytes_read);
                        events.extend(ch_events);
                        gaps.extend(ch_gaps);
                        coverage.push(ch_cov);
                        if hit_limit {
                            partial = true;
                            stop_reason = reason;
                        }
                    }
                    Err(e) => {
                        partial = true;
                        stop_reason = e.message.clone();
                        gaps.push(GapRow {
                            id: format!("gap_{}", uuid::Uuid::new_v4().simple()),
                            source: format!("eventlog:{}", ch.as_label()),
                            from_ms,
                            to_ms: Some(to_ms),
                            reason: e.message,
                            lost_count: None,
                            confidence: "confirmed".to_string(),
                        });
                        coverage.push(ChannelScanCoverage {
                            channel: ch.as_label().to_string(),
                            status: "partial".to_string(),
                            records_read: 0,
                            bytes_read: 0,
                            stop_reason: Some(stop_reason.clone()),
                        });
                    }
                }
            }

            #[cfg(not(windows))]
            {
                coverage.push(ChannelScanCoverage {
                    channel: ch.as_label().to_string(),
                    status: "unsupported".to_string(),
                    records_read: 0,
                    bytes_read: 0,
                    stop_reason: Some("non_windows_host".to_string()),
                });
            }
        }

        Ok(HistoricalScanOutput {
            events,
            gaps,
            coverage,
            partial,
            stop_reason,
        })
    }
}

#[cfg(windows)]
struct EvtHandleGuard(isize);

#[cfg(windows)]
impl Drop for EvtHandleGuard {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` is a valid EVT_HANDLE returned by EvtQuery or EvtNext.
            unsafe {
                let _ = windows_sys::Win32::System::EventLog::EvtClose(self.0);
            }
        }
    }
}

#[cfg(windows)]
type Win32ChannelScanOutput = (
    Vec<WindowsEventRow>,
    Vec<GapRow>,
    ChannelScanCoverage,
    bool,
    String,
);

#[cfg(windows)]
fn scan_channel_win32(
    permit: &AcquisitionPermit,
    channel: EventChannel,
    xpath: &str,
    from_ms: i64,
    to_ms: i64,
    remaining_records: u32,
    remaining_bytes: u64,
) -> Result<Win32ChannelScanOutput, CommandError> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER,
        ERROR_NO_MORE_ITEMS,
    };
    use windows_sys::Win32::System::EventLog::{
        EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
        EvtRenderEventXml,
    };

    let mut ch_wide: Vec<u16> = std::ffi::OsStr::new(channel.as_windows_channel())
        .encode_wide()
        .collect();
    ch_wide.push(0);
    let mut query_wide: Vec<u16> = std::ffi::OsStr::new(xpath).encode_wide().collect();
    query_wide.push(0);

    // SAFETY: Valid null-terminated UTF-16 strings; session handle is 0 (local machine only — REM-002).
    let raw_query = unsafe {
        EvtQuery(
            0,
            ch_wide.as_ptr(),
            query_wide.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    };
    if raw_query == 0 {
        let err = unsafe { GetLastError() };
        let (status, reason) = if err == ERROR_ACCESS_DENIED {
            ("denied", "access_denied")
        } else if err == ERROR_EVT_CHANNEL_NOT_FOUND {
            ("unsupported", "channel_not_found_or_disabled")
        } else {
            ("partial", "evt_query_error")
        };
        let gap = GapRow {
            id: format!("gap_{}", uuid::Uuid::new_v4().simple()),
            source: format!("eventlog:{}", channel.as_label()),
            from_ms,
            to_ms: Some(to_ms),
            reason: format!("{reason} (win32={err})"),
            lost_count: None,
            confidence: "confirmed".to_string(),
        };
        let cov = ChannelScanCoverage {
            channel: channel.as_label().to_string(),
            status: status.to_string(),
            records_read: 0,
            bytes_read: 0,
            stop_reason: Some(reason.to_string()),
        };
        return Ok((Vec::new(), vec![gap], cov, true, reason.to_string()));
    }

    let query_guard = EvtHandleGuard(raw_query);
    let mut events = Vec::new();
    let mut gaps = Vec::new();
    let mut bytes_read = 0u64;
    let mut hit_limit = false;
    let mut stop_reason = "complete".to_string();
    let offset_min = permit.clock().local_offset_min();

    let mut batch = [0isize; 32];
    loop {
        if events.len() as u32 >= remaining_records {
            hit_limit = true;
            stop_reason = "max_records_reached".to_string();
            break;
        }
        if bytes_read >= remaining_bytes {
            hit_limit = true;
            stop_reason = "byte_cap_reached".to_string();
            break;
        }
        if let Err(pe) = permit.acquire_read() {
            hit_limit = true;
            stop_reason = format!("{pe:?}").to_ascii_lowercase();
            break;
        }

        let want = (remaining_records - events.len() as u32).min(batch.len() as u32);
        let mut returned: u32 = 0;
        // SAFETY: `query_guard.0` is valid, `batch` has space for `want` handles, timeout bounded to 1000ms.
        let ok = unsafe {
            EvtNext(
                query_guard.0,
                want,
                batch.as_mut_ptr(),
                1000,
                0,
                &mut returned,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NO_MORE_ITEMS {
                break;
            }
            hit_limit = true;
            stop_reason = format!("evt_next_error_{err}");
            gaps.push(GapRow {
                id: format!("gap_{}", uuid::Uuid::new_v4().simple()),
                source: format!("eventlog:{}", channel.as_label()),
                from_ms,
                to_ms: Some(to_ms),
                reason: stop_reason.clone(),
                lost_count: None,
                confidence: "observed".to_string(),
            });
            break;
        }

        let acquired_ms = permit.clock().now_utc_ms();
        for &h in &batch[..returned as usize] {
            let _ev_guard = EvtHandleGuard(h);
            let mut buf_used: u32 = 0;
            let mut prop_count: u32 = 0;
            // First probe required UTF-16 buffer size
            unsafe {
                EvtRender(
                    0,
                    h,
                    EvtRenderEventXml,
                    0,
                    std::ptr::null_mut(),
                    &mut buf_used,
                    &mut prop_count,
                );
            }
            let probe_err = unsafe { GetLastError() };
            if probe_err != ERROR_INSUFFICIENT_BUFFER || buf_used == 0 {
                continue;
            }
            if (buf_used as usize) > MAX_RAW_XML_BYTES * 2 {
                gaps.push(GapRow {
                    id: format!("gap_{}", uuid::Uuid::new_v4().simple()),
                    source: format!("eventlog:{}", channel.as_label()),
                    from_ms: acquired_ms,
                    to_ms: Some(acquired_ms),
                    reason: "oversized_event_xml_omitted".to_string(),
                    lost_count: Some(1),
                    confidence: "confirmed".to_string(),
                });
                continue;
            }
            let u16_len = (buf_used as usize).div_ceil(2);
            let mut xml_buf = vec![0u16; u16_len];
            let rendered = unsafe {
                EvtRender(
                    0,
                    h,
                    EvtRenderEventXml,
                    (xml_buf.len() * 2) as u32,
                    xml_buf.as_mut_ptr().cast(),
                    &mut buf_used,
                    &mut prop_count,
                )
            };
            if rendered == 0 {
                continue;
            }
            let nul_pos = xml_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(xml_buf.len());
            let xml_str = String::from_utf16_lossy(&xml_buf[..nul_pos]);
            bytes_read = bytes_read.saturating_add(xml_str.len() as u64);
            if let Ok(row) =
                parse_windows_event_xml(&xml_str, channel.as_label(), acquired_ms, offset_min)
            {
                events.push(row);
            }
        }
    }

    let cov = ChannelScanCoverage {
        channel: channel.as_label().to_string(),
        status: if hit_limit { "partial" } else { "complete" }.to_string(),
        records_read: events.len() as u32,
        bytes_read,
        stop_reason: if hit_limit {
            Some(stop_reason.clone())
        } else {
            None
        },
    };
    Ok((events, gaps, cov, hit_limit, stop_reason))
}
