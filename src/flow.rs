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
}

pub fn restore_text(r: &Option<RestorePoint>) -> String {
    match r {
        None => "not requested".into(),
        Some(RestorePoint::Created(n)) => format!("created (#{})", n),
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
    match client.call(Request::CreateRestorePoint { description: description.to_string() })? {
        Response::RestorePoint { outcome } => match &outcome {
            RestorePoint::Created(_) => Ok(Some(outcome)),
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
    let mut p = Prepared { program_name: program.name.clone(), evidence: evidence.clone(), ..Default::default() };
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
    match client.call(Request::Scan { evidence })? {
        Response::Scan { result } => p.scan = result,
        r => return Err(err(r)),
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
pub fn commit(client: &Client, prepared: &Prepared, selected: &[u32], restore: &Option<RestorePoint>, dry_run: bool) -> Result<Committed, String> {
    let specs: Vec<ItemSpec> = prepared.scan.items.iter().filter(|i| selected.contains(&i.id) && i.selectable()).map(|i| ItemSpec { kind: i.kind, target: i.target.clone(), value: i.value.clone() }).collect();
    match client.call(Request::Quarantine { program: prepared.program_name.clone(), restore_point: restore_text(restore), items: specs, dry_run })? {
        Response::Quarantine { session_id, results, reboot_needed } => Ok(Committed { session_id, results, reboot_needed }),
        r => Err(err(r)),
    }
}
