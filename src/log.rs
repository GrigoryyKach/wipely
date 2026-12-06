//! The action log: one line per action in `%ProgramData%\Wipely\Logs\wipely-YYYY-MM-DD.log`.

use crate::util::{format_rfc3339, format_utc, local_offset_secs, now_secs};
use std::io::Write;

static ROLE: std::sync::Mutex<&'static str> = std::sync::Mutex::new("ui");

/// Which process writes the lines: "ui", "helper", "scenario" (Sandbox tests) or "test".
pub fn set_role(role: &'static str) {
    if let Ok(mut r) = ROLE.lock() {
        *r = role;
    }
}

pub fn line(level: &str, msg: &str) {
    // Unit tests never write into the real ProgramData.
    #[cfg(test)]
    {
        crate::paths::test_init();
        set_role("test");
    }
    let role = ROLE.lock().map(|r| *r).unwrap_or("ui");
    let dir = crate::paths::logs_dir();
    let _ = std::fs::create_dir_all(&dir);
    let now = now_secs();
    let ts = format_rfc3339(now, local_offset_secs(now as i64));
    let day = format_utc(now);
    let file = dir.join(format!("wipely-{}.log", &day[..10]));
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(file) {
        let _ = writeln!(f, "{} [{}] [{}] {}", ts, level, role, msg.replace(['\r', '\n'], " "));
    }
}

pub fn info(msg: &str) {
    line("INFO", msg);
}

pub fn warn(msg: &str) {
    line("WARN", msg);
}

pub fn error(msg: &str) {
    line("ERROR", msg);
}

/// The last `max` lines of the newest log files, newest last.
pub fn tail(max: usize) -> Vec<String> {
    let dir = crate::paths::logs_dir();
    let mut files: Vec<_> = std::fs::read_dir(&dir).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    files.sort();
    let mut out: Vec<String> = Vec::new();
    for f in files.iter().rev() {
        if let Ok(t) = std::fs::read_to_string(f) {
            let mut lines: Vec<String> = t.lines().map(|s| s.to_string()).collect();
            lines.extend(std::mem::take(&mut out));
            out = lines;
            if out.len() >= max {
                break;
            }
        }
    }
    let skip = out.len().saturating_sub(max);
    out.split_off(skip).into_iter().map(|l| crate::util::localize_log_line(&l)).collect()
}
