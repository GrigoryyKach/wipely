//! The uninstall flow shared by the window and the headless scenarios:
//! evidence -> restore point -> the built-in uninstaller -> leftover scan -> (review) -> quarantine.

use crate::engine::{ItemResult, ItemSpec, RestorePoint};
use crate::ipc::{Client, Request, Response};
use crate::programs::{Program, Source};
use crate::scan::{self, Evidence, Item, Mode, ScanResult};

#[derive(Clone, Debug)]
pub struct Options {
    pub mode: Mode,
    pub restore_point: bool,
    pub quiet: bool,
    /// Skip the built-in uninstaller (broken entries, or on request).
    pub forced: bool,
    pub dry_run: bool,
    pub timeout_secs: u64,
}

impl Default for Options {
    fn default() -> Self {
        Options { mode: Mode::Safe, restore_point: true, quiet: false, forced: false, dry_run: false, timeout_secs: 1800 }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Prepared {
    pub program_name: String,
    pub evidence: Evidence,
    pub restore: Option<RestorePoint>,
    pub uninstall_note: String,
    pub uninstall_exit: Option<u32>,
    pub reboot_hint: bool,
    pub scan: ScanResult,
    pub mode: Mode,
    /// The tracked-install record that belongs to this program, if any.
    pub tracked_id: Option<String>,
}

/// Items that come from a tracked record carry their record id plus this offset in the review list.
pub const TRACKED_BASE: u32 = 1_000_000;

pub fn restore_text(r: &Option<RestorePoint>) -> String {
    match r {
        None => "not requested".into(),
        Some(RestorePoint::Created(n, t)) => format!("created (#{}, {})", n, t),
        Some(RestorePoint::Skipped(s)) => format!("skipped: {}", s),
        Some(RestorePoint::Failed(s)) => format!("failed: {}", s),
    }
}

fn err(r: Response) -> String {
    match r {
        Response::Err { message } => message,
        _ => "unexpected answer from the helper".into(),
    }
}

/// Makes the restore point once. When Windows skips or refuses, `confirm_continue` decides.
pub fn make_restore_point(client: &Client, description: &str, confirm_continue: &mut dyn FnMut(&str) -> bool) -> Result<Option<RestorePoint>, String> {
    // Ask first: when Windows is going to skip it anyway, say so before anything is uninstalled.
    if let Ok(Response::RestoreStatus { status }) = client.call(Request::RestorePointStatus) {
        if status.throttled {
            let when = status.newest_local.unwrap_or_default();
            let outcome = RestorePoint::Skipped(format!("Windows skips it: a restore point was made at {}, less than 24 hours ago", when));
            return if confirm_continue(&format!("throttle|{}", when)) { Ok(Some(outcome)) } else { Err("cancelled: no restore point was made".into()) };
        }
    }
    match client.call(Request::CreateRestorePoint { description: description.to_string() })? {
        Response::RestorePoint { outcome } => match &outcome {
            RestorePoint::Created(..) => Ok(Some(outcome)),
            RestorePoint::Skipped(m) | RestorePoint::Failed(m) => {
                if confirm_continue(m) {
                    Ok(Some(outcome))
                } else {
                    Err("cancelled: no restore point was made".into())
                }
            }
        },
        r => Err(err(r)),
    }
}

/// Steps 1 to 4 up to the review screen. `restore_done` is set when a restore point already covers a batch.
pub fn prepare(client: &Client, program: &Program, all: &[Program], opts: &Options, restore_done: &mut Option<RestorePoint>, confirm_continue: &mut dyn FnMut(&str) -> bool) -> Result<Prepared, String> {
    let evidence = scan::collect_evidence(program, all);
    let mut p = Prepared { program_name: program.name.clone(), evidence: evidence.clone(), mode: opts.mode, ..Default::default() };
    if opts.restore_point && !opts.dry_run {
        if restore_done.is_none() {
            *restore_done = make_restore_point(client, &format!("Wipely: remove {}", program.name), confirm_continue)?;
        }
        p.restore = restore_done.clone();
    }
    if !opts.forced && !opts.dry_run {
        match program.source {
            Source::Store => {
                let full = program.store_full_name.clone().ok_or("no package name")?;
                match client.call(Request::RemoveStorePackage { full_name: full })? {
                    Response::Ok => p.uninstall_note = "the Store package was removed".into(),
                    r => p.uninstall_note = format!("the Store package could not be removed: {}", err(r)),
                }
            }
            Source::Tracked => {}
            _ => {
                let key = program.key_path.clone().ok_or("the entry has no registry key")?;
                match client.call(Request::RunUninstaller { key_path: key, quiet: opts.quiet, timeout_secs: opts.timeout_secs })? {
                    Response::Uninstall { run } => {
                        p.uninstall_exit = Some(run.exit_code);
                        p.reboot_hint = run.reboot;
                        p.uninstall_note = if run.exit_code == 0 || run.reboot { "the uninstaller finished".into() } else { format!("the uninstaller ended with code {}", run.exit_code) };
                    }
                    r => p.uninstall_note = format!("the uninstaller did not run: {}", err(r)),
                }
            }
        }
    } else if opts.forced {
        p.uninstall_note = "forced uninstall: the built-in uninstaller was skipped".into();
    }
    p.tracked_id = if program.source == Source::Tracked { program.id.strip_prefix("tracked:").map(|s| s.to_string()) } else { crate::tracking::tracked_marker(program) };
    let others = evidence.others.clone();
    if program.source != Source::Tracked {
        match client.call(Request::Scan { evidence })? {
            Response::Scan { result } => p.scan = result,
            r => return Err(err(r)),
        }
    }
    if let Some(rid) = p.tracked_id.clone() {
        match client.call(Request::TrackedScan { record_id: rid, others })? {
            Response::Scan { result } => {
                // The record is authoritative: its items replace a guess about the same thing.
                let same = |a: &Item, b: &Item| a.kind == b.kind && a.target.eq_ignore_ascii_case(&b.target) && a.value == b.value;
                let tracked: Vec<Item> = result.items.into_iter().map(|mut i| { i.id += TRACKED_BASE; i }).collect();
                p.scan.items.retain(|g| !tracked.iter().any(|t| same(g, t)));
                p.scan.notes.extend(result.notes);
                p.scan.items.extend(tracked);
            }
            r if program.source == Source::Tracked => return Err(err(r)),
            r => p.scan.notes.push(format!("The tracked record could not be used: {}", err(r))),
        }
    }
    Ok(p)
}

/// The ids that are ticked by default for a scan mode.
pub fn default_selection(items: &[Item], mode: Mode) -> Vec<u32> {
    items.iter().filter(|i| i.preselected(mode)).map(|i| i.id).collect()
}

pub struct Committed {
    pub session_id: String,
    pub results: Vec<ItemResult>,
    pub reboot_needed: bool,
}

/// Quarantines the chosen items.
/// The items to quarantine: the selected ones that may go. A kept (shared) item goes only when the user
/// unlocked it by hand and the scan mode is Advanced.
pub fn selected_specs(prepared: &Prepared, selected: &[u32], unlocked: &[u32]) -> Vec<ItemSpec> {
    prepared
        .scan
        .items
        .iter()
        .filter(|i| i.id < TRACKED_BASE && selected.contains(&i.id) && (i.selectable() || (unlocked.contains(&i.id) && i.unlockable(prepared.mode))))
        .map(|i| ItemSpec { kind: i.kind, target: i.target.clone(), value: i.value.clone() })
        .collect()
}

pub fn commit(client: &Client, prepared: &Prepared, selected: &[u32], unlocked: &[u32], restore: &Option<RestorePoint>, dry_run: bool) -> Result<Committed, String> {
    let specs = selected_specs(prepared, selected, unlocked);
    // Items of a tracked record are named to the helper by record id and item id, never by path.
    let tracked = prepared.tracked_id.clone().map(|record_id| crate::track_ipc::TrackedSel {
        record_id,
        item_ids: prepared.scan.items.iter().filter(|i| i.id >= TRACKED_BASE && selected.contains(&i.id) && i.selectable()).map(|i| i.id - TRACKED_BASE).collect(),
        others: prepared.evidence.others.clone(),
    });
    let tracked = tracked.filter(|t| !t.item_ids.is_empty());
    match client.call(Request::Quarantine { program: prepared.program_name.clone(), restore_point: restore_text(restore), items: specs, dry_run, tracked })? {
        Response::Quarantine { session_id, results, reboot_needed } => Ok(Committed { session_id, results, reboot_needed }),
        r => Err(err(r)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{Confidence, Kind};

    fn kept(id: u32) -> Item {
        Item { id, kind: Kind::Dir, target: format!("C:\\x\\{}", id), value: None, size: 0, confidence: Confidence::Medium, reason: String::new(), shared_kept: true, user_data: false, shared_with: "Other".into(), shared_similar: false, listed_only: false }
    }

    #[test]
    fn a_kept_item_unlocks_in_advanced_mode_only() {
        let k = kept(1);
        assert!(k.unlockable(Mode::Advanced));
        assert!(!k.unlockable(Mode::Moderate));
        assert!(!k.unlockable(Mode::Safe));
        let mut p = Prepared { mode: Mode::Advanced, ..Default::default() };
        p.scan.items = vec![kept(1)];
        assert!(selected_specs(&p, &[1], &[]).is_empty(), "ticked but never unlocked: stays");
        assert_eq!(selected_specs(&p, &[1], &[1]).len(), 1, "unlocked by hand in Advanced");
        p.mode = Mode::Moderate;
        assert!(selected_specs(&p, &[1], &[1]).is_empty(), "other modes keep it locked even if asked");
        let mut drv = kept(2);
        drv.kind = Kind::Driver;
        assert!(!drv.unlockable(Mode::Advanced));
    }
}
