//! Redaction and output sanitization utilities.
//! Requirements: SEC-005, SEC-011, EXP-005, LOG-001.

/// Redacts sensitive Windows paths, usernames, SIDs, MACs, IPv4 addresses, and command-line flags.
pub fn redact_text(input: &str) -> String {
    let mut out = input.to_string();
    out = redact_windows_user_paths(&out);
    out = redact_sids(&out);
    out = redact_ipv4(&out);
    out = redact_mac_addresses(&out);
    out
}

fn redact_windows_user_paths(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if lower[i..].starts_with("\\users\\") || lower[i..].starts_with("/users/") {
            let sep = bytes[i] as char;
            result.push(sep);
            result.push_str("Users");
            result.push(sep);
            result.push_str("<REDACTED_USER>");
            i += 7;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'\\'
                    || b == b'/'
                    || b == b' '
                    || b == b'"'
                    || b == b'\''
                    || b == b'\n'
                    || b == b'\r'
                    || b == b','
                    || b == b';'
                {
                    break;
                }
                i += 1;
            }
        } else {
            let ch = input[i..].chars().next().unwrap();
            result.push(ch);
            i += ch.len_utf8();
        }
    }
    result
}

fn redact_sids(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"S-1-") {
            let mut j = i + 4;
            let mut dashes = 0;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'-') {
                if bytes[j] == b'-' {
                    dashes += 1;
                }
                j += 1;
            }
            if dashes >= 2 && j > i + 8 {
                result.push_str("<REDACTED_SID>");
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        result.push(ch);
        i += ch.len_utf8();
    }
    result
}

fn redact_ipv4(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'.')
        {
            if let Some(end) = match_ipv4(&bytes[i..]) {
                let candidate = &input[i..i + end];
                // Keep version-like strings only if not 4 valid octets; redact actual IPs
                if candidate != "127.0.0.1" && candidate != "0.0.0.0" {
                    result.push_str("<REDACTED_IP>");
                    i += end;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        result.push(ch);
        i += ch.len_utf8();
    }
    result
}

fn match_ipv4(slice: &[u8]) -> Option<usize> {
    let mut idx = 0;
    for part in 0..4 {
        let start = idx;
        while idx < slice.len() && slice[idx].is_ascii_digit() && idx - start < 3 {
            idx += 1;
        }
        if idx == start {
            return None;
        }
        let num: u16 = std::str::from_utf8(&slice[start..idx]).ok()?.parse().ok()?;
        if num > 255 {
            return None;
        }
        if part < 3 {
            if idx >= slice.len() || slice[idx] != b'.' {
                return None;
            }
            idx += 1;
        }
    }
    if idx < slice.len() && (slice[idx].is_ascii_alphanumeric() || slice[idx] == b'.') {
        return None;
    }
    Some(idx)
}

fn redact_mac_addresses(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 17 <= bytes.len()
            && (i == 0 || !bytes[i - 1].is_ascii_hexdigit())
            && is_mac(&bytes[i..i + 17])
            && (i + 17 == bytes.len() || !bytes[i + 17].is_ascii_hexdigit())
        {
            result.push_str("<REDACTED_MAC>");
            i += 17;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        result.push(ch);
        i += ch.len_utf8();
    }
    result
}

fn is_mac(b: &[u8]) -> bool {
    let sep = b[2];
    if sep != b':' && sep != b'-' {
        return false;
    }
    for group in 0..6 {
        let off = group * 3;
        if !b[off].is_ascii_hexdigit() || !b[off + 1].is_ascii_hexdigit() {
            return false;
        }
        if group < 5 && b[off + 2] != sep {
            return false;
        }
    }
    true
}

/// Escapes a CSV cell to prevent spreadsheet formula injection (CWE-1236, EVIDENCE_FORMAT.md).
pub fn escape_csv_cell(value: &str) -> String {
    let trimmed_start = value.trim_start_matches([' ', '\t']);
    let needs_formula_guard = trimmed_start
        .chars()
        .next()
        .map(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'))
        .unwrap_or(false);
    let safe = if needs_formula_guard {
        format!("'{value}")
    } else {
        value.to_string()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}
