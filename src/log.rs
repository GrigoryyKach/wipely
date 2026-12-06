//! The action log: one line per action in `%ProgramData%\Wipely\Logs\wipely-YYYY-MM-DD.log`.

use crate::util::{format_utc, now_secs};
use std::io::Write;

pub fn line(level: &str, msg: &str) {
    let dir = crate::paths::logs_dir();
    let _ = std::fs::create_dir_all(&dir);
    let now = now_secs();
    let ts = format_utc(now);
    let file = dir.join(format!("wipely-{}.log", &ts[..10]));
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(file) {
        let _ = writeln!(f, "{} [{}] {}", ts, level, msg.replace(['\r', '\n'], " "));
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
    out.split_off(skip)
}
