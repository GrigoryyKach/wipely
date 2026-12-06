//! Small helpers shared by the core: wide strings, environment expansion, sizes, time.

use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn wide_os(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn wide_path(p: &Path) -> Vec<u16> {
    wide_os(p.as_os_str())
}

pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn from_wide_path(buf: &[u16]) -> PathBuf {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    PathBuf::from(std::ffi::OsString::from_wide(&buf[..end]))
}

/// Expands `%VAR%` references with the process environment. Unknown variables stay as written.
pub fn expand_env(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    let w = wide(s);
    unsafe {
        let n = ExpandEnvironmentStringsW(w.as_ptr(), std::ptr::null_mut(), 0);
        if n == 0 {
            return s.to_string();
        }
        let mut buf = vec![0u16; n as usize];
        let n2 = ExpandEnvironmentStringsW(w.as_ptr(), buf.as_mut_ptr(), n);
        if n2 == 0 {
            return s.to_string();
        }
        from_wide(&buf)
    }
}

pub fn human_size(bytes: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{} B", bytes) } else { format!("{:.1} {}", v, U[i]) }
}

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `YYYY-MM-DD HH:MM:SS` in UTC for a Unix timestamp (no time-zone database needed).
pub fn format_utc(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    // Civil-from-days (Howard Hinnant).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

/// Seconds since the epoch for a civil UTC date and time.
pub fn unix_from_civil(y: i64, m: i64, d: i64, hh: i64, mm: i64, ss: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    days * 86400 + hh * 3600 + mm * 60 + ss
}

/// The local-time offset from UTC, in seconds, at the moment `unix` (the Windows time-zone rules, DST included).
pub fn local_offset_secs(unix: i64) -> i64 {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::Time::SystemTimeToTzSpecificLocalTime;
    let secs = unix.max(0) as u64;
    let civil = format_utc(secs);
    let n = |a: usize, b: usize| civil[a..b].parse::<u16>().unwrap_or(0);
    let utc = SYSTEMTIME { wYear: n(0, 4), wMonth: n(5, 7), wDay: n(8, 10), wHour: n(11, 13), wMinute: n(14, 16), wSecond: n(17, 19), wDayOfWeek: 0, wMilliseconds: 0 };
    let mut local: SYSTEMTIME = unsafe { std::mem::zeroed() };
    if unsafe { SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) } == 0 {
        return 0;
    }
    unix_from_civil(local.wYear as i64, local.wMonth as i64, local.wDay as i64, local.wHour as i64, local.wMinute as i64, local.wSecond as i64) - unix_from_civil(utc.wYear as i64, utc.wMonth as i64, utc.wDay as i64, utc.wHour as i64, utc.wMinute as i64, utc.wSecond as i64)
}

/// `2026-12-06 14:20:30` in local time.
pub fn format_local(unix: u64) -> String {
    format_utc((unix as i64 + local_offset_secs(unix as i64)).max(0) as u64)
}

/// RFC 3339 with an offset: `2026-12-06T14:20:30+02:00`.
pub fn format_rfc3339(unix: u64, offset: i64) -> String {
    let t = format_utc((unix as i64 + offset).max(0) as u64).replacen(' ', "T", 1);
    let a = offset.abs();
    format!("{}{}{:02}:{:02}", t, if offset < 0 { '-' } else { '+' }, a / 3600, (a % 3600) / 60)
}

/// Reads `2026-12-06T14:20:30+02:00`, `...Z`, or the old zone-less `2026-12-06 12:20:30` (taken as UTC).
pub fn parse_log_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 19 || !(b[10] == b' ' || b[10] == b'T') {
        return None;
    }
    let num = |a: usize, e: usize| s.get(a..e)?.parse::<i64>().ok();
    let t = unix_from_civil(num(0, 4)?, num(5, 7)?, num(8, 10)?, num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let rest = &s[19..];
    let off = match rest.as_bytes().first() {
        Some(b'+') | Some(b'-') if rest.len() >= 6 => {
            let sign = if rest.starts_with('-') { -1 } else { 1 };
            sign * (rest.get(1..3)?.parse::<i64>().ok()? * 3600 + rest.get(4..6)?.parse::<i64>().ok()? * 60)
        }
        _ => 0,
    };
    Some(t - off)
}

/// Rewrites the timestamp at the start of a log line to local time (a fixed `offset` for tests).
pub fn localize_log_line_with(line: &str, offset: impl Fn(i64) -> i64) -> String {
    let end = line.find(' ').map(|i| if line.as_bytes().get(10) == Some(&b' ') { line[11..].find(' ').map(|j| 11 + j).unwrap_or(i) } else { i }).unwrap_or(0);
    match line.get(..end).and_then(parse_log_time) {
        Some(t) => format!("{}{}", format_utc((t + offset(t)).max(0) as u64), &line[end..]),
        None => line.to_string(),
    }
}

pub fn localize_log_line(line: &str) -> String {
    localize_log_line_with(line, local_offset_secs)
}

/// Random lowercase hex of `n` bytes from the system generator.
pub fn random_hex(n: usize) -> String {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
    let mut buf = vec![0u8; n];
    unsafe {
        BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), n as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    }
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

/// A command-line argument quoted for `CreateProcess` (MS C runtime rules).
pub fn quote_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"']) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    let mut bs = 0;
    for c in a.chars() {
        match c {
            '\\' => bs += 1,
            '"' => {
                out.push_str(&"\\".repeat(bs * 2 + 1));
                out.push('"');
                bs = 0;
            }
            _ => {
                out.push_str(&"\\".repeat(bs));
                bs = 0;
                out.push(c);
            }
        }
    }
    out.push_str(&"\\".repeat(bs * 2));
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_format() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14 22:13:20");
    }

    #[test]
    fn log_times_are_unambiguous_and_shown_in_local_time() {
        let t = unix_from_civil(2026, 12, 6, 12, 20, 30) as u64;
        assert_eq!(format_utc(t), "2026-12-06 12:20:30");
        assert_eq!(format_rfc3339(t, 7200), "2026-12-06T14:20:30+02:00");
        assert_eq!(format_rfc3339(t, -5 * 3600), "2026-12-06T07:20:30-05:00");
        assert_eq!(parse_log_time("2026-12-06T14:20:30+02:00"), Some(t as i64));
        assert_eq!(parse_log_time("2026-12-06T12:20:30Z"), Some(t as i64));
        assert_eq!(parse_log_time("2026-12-06 12:20:30"), Some(t as i64), "old lines have no zone: UTC");
        assert_eq!(localize_log_line_with("2026-12-06 12:20:30 [INFO] helper started", |_| 7200), "2026-12-06 14:20:30 [INFO] helper started");
        assert_eq!(localize_log_line_with("2026-12-06T14:20:30+02:00 [INFO] [ui] x y", |_| 7200), "2026-12-06 14:20:30 [INFO] [ui] x y");
        assert_eq!(localize_log_line_with("not a log line", |_| 7200), "not a log line");
    }

    #[test]
    fn quoting() {
        assert_eq!(quote_arg("abc"), "abc");
        assert_eq!(quote_arg("a b"), "\"a b\"");
        assert_eq!(quote_arg("a\\"), "a\\");
        assert_eq!(quote_arg("a b\\"), "\"a b\\\\\"");
    }

    #[test]
    fn sizes() {
        assert_eq!(human_size(10), "10 B");
        assert_eq!(human_size(2048), "2.0 KB");
    }
}
