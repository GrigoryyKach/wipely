//! The action log: one line per action in a file `wipely-YYYY-MM-DD.log`, in two places.
//!
//! The window (unelevated) writes to `%APPDATA%\Wipely\Logs` and never creates or writes anything under
//! `%ProgramData%\Wipely`. The elevated helper writes to `%ProgramData%\Wipely\Logs`, and only after the folders above
//! it were secured (`secure::ensure_roots`), so an elevated append never goes through a folder a user controls.
//! The log view shows both, in time order.

use crate::util::{format_rfc3339, format_utc, local_offset_secs, now_secs};
use std::io::Write;
use std::path::PathBuf;

static ROLE: std::sync::Mutex<&'static str> = std::sync::Mutex::new("ui");

/// Which process writes the lines: "ui", "helper", "scenario" (Sandbox tests) or "test".
pub fn set_role(role: &'static str) {
    if let Ok(mut r) = ROLE.lock() {
        *r = role;
    }
}

/// Does this role run elevated and write to the shared folder?
fn elevated_role(role: &str) -> bool {
    matches!(role, "helper" | "scenario")
}

/// Where a role writes. An elevated writer gets the shared folder only once it is known to be secure.
pub fn dir_for(role: &str, shared_ready: bool) -> Option<PathBuf> {
    if elevated_role(role) {
        shared_ready.then(crate::paths::logs_dir)
    } else {
        Some(crate::paths::user_logs_dir())
    }
}

pub fn line(level: &str, msg: &str) {
    // Unit tests never write into the real folders.
    #[cfg(test)]
    {
        crate::paths::test_init();
        set_role("test");
    }
    let role = ROLE.lock().map(|r| *r).unwrap_or("ui");
    let ready = elevated_role(role) && crate::secure::logs_ready();
    let Some(dir) = dir_for(role, ready) else { return };
    let now = now_secs();
    let ts = format_rfc3339(now, local_offset_secs(now as i64));
    let day = format_utc(now);
    let file = dir.join(format!("wipely-{}.log", &day[..10]));
    let text = format!("{} [{}] [{}] {}", ts, level, role, msg.replace(['\r', '\n'], " "));
    if elevated_role(role) {
        // The folder is secured and is not created here; the file is opened without following a link and is refused
        // when it has several hard links.
        if let Ok(mut f) = crate::secure::open_log_append(&file) {
            let _ = writeln!(f, "{}", text);
        }
    } else {
        let _ = std::fs::create_dir_all(&dir);
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(file) {
            let _ = writeln!(f, "{}", text);
        }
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

/// The last `max` lines of the newest files of one folder, oldest first.
fn tail_of(dir: &std::path::Path, max: usize) -> Vec<String> {
    let mut files: Vec<_> = std::fs::read_dir(dir).map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "log")).collect()).unwrap_or_default();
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

/// Two logs in time order: the lines start with an RFC 3339 time, and the sort is stable, so lines of one log keep
/// their order.
pub fn merge_by_time(mut a: Vec<String>, b: Vec<String>) -> Vec<String> {
    a.extend(b);
    a.sort_by(|x, y| x.get(..19).unwrap_or(x).cmp(y.get(..19).unwrap_or(y)));
    a
}

/// The last `max` lines of the window's log and the helper's log together, newest last.
pub fn tail(max: usize) -> Vec<String> {
    let all = merge_by_time(tail_of(&crate::paths::user_logs_dir(), max), tail_of(&crate::paths::logs_dir(), max));
    let skip = all.len().saturating_sub(max);
    all.into_iter().skip(skip).map(|l| crate::util::localize_log_line(&l)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_logs_to_the_user_folder_and_the_helper_only_when_ready() {
        crate::paths::test_init();
        assert_eq!(dir_for("ui", false), Some(crate::paths::user_logs_dir()));
        assert_eq!(dir_for("test", true), Some(crate::paths::user_logs_dir()));
        assert_eq!(dir_for("helper", false), None);
        assert_eq!(dir_for("scenario", false), None);
        assert_eq!(dir_for("helper", true), Some(crate::paths::logs_dir()));
        assert_ne!(crate::paths::user_logs_dir(), crate::paths::logs_dir());
    }

    #[test]
    fn writing_a_line_in_the_window_goes_to_the_user_folder_and_never_to_the_shared_one() {
        crate::paths::test_init();
        let mark = format!("a line from the window {}", crate::util::random_hex(8));
        info(&mark);
        let mine = tail_of(&crate::paths::user_logs_dir(), 500);
        assert!(mine.iter().any(|l| l.contains(&mark)));
        let shared = tail_of(&crate::paths::logs_dir(), 500);
        assert!(!shared.iter().any(|l| l.contains(&mark)), "the window wrote into the shared folder");
        assert!(tail(500).iter().any(|l| l.contains(&mark)), "the log view shows it");
    }

    #[test]
    fn the_two_logs_are_merged_in_time_order() {
        let ui = vec!["2026-12-07T10:00:00+03:00 [INFO] [ui] a".to_string(), "2026-12-07T10:00:05+03:00 [INFO] [ui] c".to_string()];
        let helper = vec!["2026-12-07T10:00:02+03:00 [INFO] [helper] b".to_string(), "2026-12-07T10:00:09+03:00 [INFO] [helper] d".to_string()];
        let m = merge_by_time(ui, helper);
        let last: Vec<&str> = m.iter().map(|l| l.rsplit(' ').next().unwrap()).collect();
        assert_eq!(last, ["a", "b", "c", "d"]);
    }
}
