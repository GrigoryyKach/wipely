//! Headless modes: the Sandbox scenarios (`--scenario <name> --report <path>`) and the read-only host report
//! (`--dry-run-report <path>`). The scenarios do real removals, so they must only be run inside Windows Sandbox.
//! The checks probe the file system and the registry directly, independent of the scan code.

use crate::engine::{self, ItemSpec};
use crate::flow::{self, Options};
use crate::ipc::{self, Client, Request, Response};
use crate::programs::{self, Program};
use crate::registry::*;
use crate::scan::{Kind, Mode};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

mod cleaner_sc;
mod secure_sc;
mod track_sc;

const VENDOR: &str = "WipelyTestlab";

#[derive(Serialize, Default)]
struct Check {
    name: String,
    ok: bool,
    detail: String,
}

#[derive(Serialize, Default)]
struct Report {
    scenario: String,
    passed: bool,
    checks: Vec<Check>,
    notes: Vec<String>,
    items: Vec<String>,
}

impl Report {
    fn new(name: &str) -> Report {
        Report { scenario: name.to_string(), ..Default::default() }
    }
    fn check(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        self.checks.push(Check { name: name.to_string(), ok, detail: detail.into() });
    }
    fn note(&mut self, s: impl Into<String>) {
        self.notes.push(s.into());
    }
    fn finish(mut self) -> Report {
        self.passed = !self.checks.is_empty() && self.checks.iter().all(|c| c.ok);
        self
    }
}

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_default()
}

/// The traces a test application is known to leave. `present()` reports which of them exist right now.
struct App {
    name: &'static str,
    dir: &'static str,
}

const BLUEFIN: App = App { name: "Bluefin Mark", dir: "BluefinMark" };
const CEDAR: App = App { name: "Cedar Quill", dir: "CedarQuill" };
const DUNE: App = App { name: "Dune Harbor", dir: "DuneHarbor" };
const EMBER: App = App { name: "Ember Lantern", dir: "EmberLantern" };
const GARNET: App = App { name: "Garnet Compass", dir: "GarnetCompass" };

fn service_exists(n: &str) -> bool {
    key_exists(Hive::Hklm, &format!("SYSTEM\\CurrentControlSet\\Services\\{}", n))
}

fn task_exists(rel: &str) -> bool {
    crate::scan::tasks_dir(&env("WINDIR")).join(rel.trim_start_matches('\\')).exists()
}

fn firewall_rule_for(dir: &str) -> bool {
    let needle = format!("{}\\{}", VENDOR, dir).to_lowercase();
    Key::open(Hive::Hklm, "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules").map(|k| k.values().iter().any(|(_, v)| v.as_string().is_some_and(|s| s.to_lowercase().contains(&needle)))).unwrap_or(false)
}

fn present(a: &App) -> Vec<(String, bool)> {
    let pf = env("ProgramFiles");
    let appdata = env("APPDATA");
    let local = env("LOCALAPPDATA");
    let mut v = vec![
        (format!("install folder {}", a.dir), Path::new(&pf).join(VENDOR).join(a.dir).exists()),
        (format!("AppData {}", a.dir), Path::new(&appdata).join(VENDOR).join(a.dir).exists()),
        (format!("LocalAppData {}", a.dir), Path::new(&local).join(VENDOR).join(a.dir).exists()),
        (format!("HKCU key {}", a.dir), key_exists(Hive::Hkcu, &format!("SOFTWARE\\{}\\{}", VENDOR, a.dir))),
        (format!("HKLM key {}", a.dir), key_exists(Hive::Hklm, &format!("SOFTWARE\\{}\\{}", VENDOR, a.dir))),
    ];
    match a.dir {
        "CedarQuill" => {
            v.push(("Run value".into(), Key::open(Hive::Hkcu, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run").is_some_and(|k| k.get("CedarQuill").is_some())));
            v.push(("task CedarQuill Updater".into(), task_exists("\\WipelyTestlab\\CedarQuill Updater")));
        }
        "DuneHarbor" => {
            v.push(("service DuneHarborSvc".into(), service_exists("DuneHarborSvc")));
            v.push(("task DuneHarbor Sync".into(), task_exists("\\WipelyTestlab\\DuneHarbor Sync")));
            v.push(("firewall rule".into(), firewall_rule_for("DuneHarbor")));
            v.push(("context-menu verb".into(), key_exists(Hive::Hklm, "SOFTWARE\\Classes\\*\\shell\\DuneHarborOpen")));
            v.push(("App Paths".into(), key_exists(Hive::Hklm, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\DuneHarbor.exe")));
        }
        "EmberLantern" => {
            v.push(("Run value".into(), Key::open(Hive::Hkcu, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run").is_some_and(|k| k.get("EmberLantern").is_some())));
            v.push(("uninstall entry".into(), key_exists(Hive::Hklm, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\EmberLantern")));
        }
        "BluefinMark" => {
            v.push(("file association .bfmk".into(), key_exists(Hive::Hklm, "SOFTWARE\\Classes\\.bfmk")));
        }
        _ => {}
    }
    v
}

/// Names of the traces that exist.
fn existing(a: &App) -> Vec<String> {
    present(a).into_iter().filter(|(_, e)| *e).map(|(n, _)| n).collect()
}

fn find<'a>(all: &'a [Program], name: &str) -> Option<&'a Program> {
    // Inno Setup registers "Name version 1.0.0"; the others register the plain name.
    all.iter().find(|p| p.name == name).or_else(|| all.iter().find(|p| p.name.starts_with(name) && p.name[name.len()..].starts_with(' ')))
}

struct Removed {
    prepared: flow::Prepared,
    results: Vec<engine::ItemResult>,
    session: String,
}

fn remove_app(r: &mut Report, client: &Client, name: &str, opts: &Options, restore: &mut Option<engine::RestorePoint>, before_commit: &mut dyn FnMut(&mut Report, &flow::Prepared)) -> Option<Removed> {
    let all = programs::list_win32();
    let Some(p) = find(&all, name) else {
        r.check(&format!("{} is installed", name), false, "not found in the program list");
        return None;
    };
    r.check(&format!("{} is installed", name), true, "");
    let prepared = match flow::prepare(client, p, &all, opts, restore, &mut |_| true) {
        Ok(x) => x,
        Err(e) => {
            r.check(&format!("{}: prepare", name), false, e);
            return None;
        }
    };
    r.note(format!("{}: {}", name, prepared.uninstall_note));
    for n in &prepared.scan.notes {
        r.note(n.clone());
    }
    for i in &prepared.scan.items {
        r.items.push(format!("[{}] {:?} {} {}{}", name, i.confidence, i.target, i.value.as_deref().map(|v| format!("[{}] ", v)).unwrap_or_default(), if i.shared_kept { "(shared, kept) " } else { "" }) + &format!("- {}", i.reason));
    }
    before_commit(r, &prepared);
    let sel = flow::default_selection(&prepared.scan.items, opts.mode);
    match flow::commit(client, &prepared, &sel, &[], &prepared.restore.clone(), opts.dry_run) {
        Ok(c) => {
            for x in &c.results {
                if !x.ok {
                    r.note(format!("item not removed: {} ({})", x.target, x.note));
                }
            }
            Some(Removed { prepared, results: c.results, session: c.session_id })
        }
        Err(e) => {
            r.check(&format!("{}: commit", name), false, e);
            None
        }
    }
}

fn neighbour_intact(r: &mut Report) {
    let missing: Vec<String> = present(&GARNET).into_iter().filter(|(n, e)| !e && (n.starts_with("install folder") || n.starts_with("AppData") || n.starts_with("HKCU key"))).map(|(n, _)| n).collect();
    r.check("the neighbour app (Garnet Compass) is untouched", missing.is_empty(), format!("missing: {:?}", missing));
    let all = programs::list_win32();
    r.check("the neighbour is still registered", find(&all, GARNET.name).is_some(), "");
}

fn no_traces(r: &mut Report, a: &App) {
    let left = existing(a);
    r.check(&format!("{}: no traces remain", a.name), left.is_empty(), format!("left: {:?}", left));
}

fn mod_opts() -> Options {
    Options { mode: Mode::Moderate, restore_point: false, quiet: true, forced: false, dry_run: false, timeout_secs: 600 }
}

// ───────────────────────── scenarios ─────────────────────────

fn sc_msi_full() -> Report {
    let mut r = Report::new("msi_full");
    let c = Client::local();
    let mut rp = None;
    let res = remove_app(&mut r, &c, BLUEFIN.name, &mod_opts(), &mut rp, &mut |r, p| {
        let false_pos = p.scan.items.iter().filter(|i| i.target.contains(GARNET.dir) && !i.shared_kept).count();
        r.check("no item belongs to the neighbour", false_pos == 0, format!("{} items", false_pos));
    });
    if let Some(x) = &res {
        r.check("the uninstaller finished", matches!(x.prepared.uninstall_exit, Some(0) | Some(3010) | Some(1641)), format!("{:?}", x.prepared.uninstall_exit));
        r.check("every selected item was removed", x.results.iter().all(|i| i.ok), format!("{} items", x.results.len()));
    }
    no_traces(&mut r, &BLUEFIN);
    neighbour_intact(&mut r);
    r.finish()
}

fn sc_inno_leftovers() -> Report {
    let mut r = Report::new("inno_leftovers");
    let c = Client::local();
    let mut rp = None;
    let res = remove_app(&mut r, &c, CEDAR.name, &mod_opts(), &mut rp, &mut |r, p| {
        r.check("the AppData settings are found as leftovers", p.scan.items.iter().any(|i| i.kind == Kind::Dir && i.target.to_lowercase().contains("appdata") && i.target.contains(CEDAR.dir)), "");
        r.check("the scheduled task is found", p.scan.items.iter().any(|i| i.kind == Kind::Task && i.target.contains("CedarQuill")), "");
        r.check("the autostart value is found", p.scan.items.iter().any(|i| i.kind == Kind::RegValue && i.value.as_deref() == Some("CedarQuill")), "");
    });
    if let Some(x) = &res {
        r.check("every selected item was removed", x.results.iter().all(|i| i.ok), "");
    }
    no_traces(&mut r, &CEDAR);
    neighbour_intact(&mut r);
    r.finish()
}

fn sc_nsis_leftovers() -> Report {
    let mut r = Report::new("nsis_leftovers");
    let c = Client::local();
    let mut rp = None;
    let res = remove_app(&mut r, &c, DUNE.name, &mod_opts(), &mut rp, &mut |r, p| {
        // Right after the NSIS uninstaller: the deliberate leftovers are still there and must be found.
        for (n, e) in present(&DUNE) {
            if n.starts_with("service") || n.starts_with("task") || n.starts_with("firewall") || n.starts_with("AppData") || n.starts_with("LocalAppData") {
                r.check(&format!("leftover exists before cleanup: {}", n), e, "");
            }
        }
        r.check("the service is found", p.scan.items.iter().any(|i| i.kind == Kind::Service && i.target == "DuneHarborSvc"), "");
        r.check("the task is found", p.scan.items.iter().any(|i| i.kind == Kind::Task && i.target.contains("DuneHarbor")), "");
        r.check("the firewall rule is found", p.scan.items.iter().any(|i| i.kind == Kind::RegValue && i.target.contains("FirewallRules")), "");
        r.check("AppData is found", p.scan.items.iter().any(|i| i.kind == Kind::Dir && i.target.contains("DuneHarbor")), "");
    });
    if let Some(x) = &res {
        r.check("every selected item was removed", x.results.iter().all(|i| i.ok), format!("{:?}", x.results.iter().filter(|i| !i.ok).map(|i| i.note.clone()).collect::<Vec<_>>()));
    }
    no_traces(&mut r, &DUNE);
    neighbour_intact(&mut r);
    r.finish()
}

fn sc_forced_broken() -> Report {
    let mut r = Report::new("forced_broken");
    let c = Client::local();
    let all = programs::list_win32();
    if let Some(p) = find(&all, EMBER.name) {
        r.check("the entry is detected as broken (its uninstaller is missing)", programs::is_broken(p), "");
    }
    let mut rp = None;
    let opts = Options { forced: true, ..mod_opts() };
    let res = remove_app(&mut r, &c, EMBER.name, &opts, &mut rp, &mut |r, p| {
        r.check("the install folder is found by the entry data", p.scan.items.iter().any(|i| i.kind == Kind::Dir && i.target.contains(EMBER.dir)), "");
        r.check("the uninstall entry is offered", p.scan.items.iter().any(|i| i.kind == Kind::RegKey && i.target.ends_with("\\EmberLantern")), "");
    });
    if let Some(x) = &res {
        r.check("every selected item was removed", x.results.iter().all(|i| i.ok), "");
    }
    no_traces(&mut r, &EMBER);
    neighbour_intact(&mut r);
    r.finish()
}

fn sc_batch_two() -> Report {
    let mut r = Report::new("batch_two");
    let c = Client::local();
    let mut rp = None;
    let opts = Options { restore_point: true, ..mod_opts() };
    let a = remove_app(&mut r, &c, CEDAR.name, &opts, &mut rp, &mut |_, _| {});
    let first = format!("{:?}", rp);
    let b = remove_app(&mut r, &c, DUNE.name, &opts, &mut rp, &mut |_, _| {});
    r.check("one restore point attempt covers the batch", format!("{:?}", rp) == first && rp.is_some(), first.clone());
    r.note(format!("restore point: {}", flow::restore_text(&rp)));
    r.check("both removals ran", a.is_some() && b.is_some(), "");
    no_traces(&mut r, &CEDAR);
    no_traces(&mut r, &DUNE);
    neighbour_intact(&mut r);
    r.finish()
}

fn snap_tree(p: &Path) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    if !p.exists() {
        return m;
    }
    if let Ok((files, _, _)) = crate::quarantine::inventory(p) {
        for f in files {
            m.insert(format!("{}|{}", p.display(), f.rel), f.sha256);
        }
    }
    m
}

fn snap_all() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for root in [Path::new(&env("ProgramFiles")).join(VENDOR), Path::new(&env("APPDATA")).join(VENDOR), Path::new(&env("LOCALAPPDATA")).join(VENDOR), Path::new(&env("ProgramData")).join(VENDOR)] {
        m.extend(snap_tree(&root));
    }
    for (h, sub) in [(Hive::Hklm, format!("SOFTWARE\\{}", VENDOR)), (Hive::Hkcu, format!("SOFTWARE\\{}", VENDOR)), (Hive::Hklm, "SYSTEM\\CurrentControlSet\\Services\\DuneHarborSvc".to_string()), (Hive::Hklm, "SOFTWARE\\Classes\\*\\shell\\DuneHarborOpen".to_string()), (Hive::Hklm, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\DuneHarbor.exe".to_string()), (Hive::Hklm, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall".to_string()), (Hive::Hkcu, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run".to_string())] {
        if let Some(d) = crate::regfile::dump_key(h, &sub) {
            m.insert(format!("reg|{}", d.path), crate::regfile::to_text(&d));
        }
    }
    if let Some(k) = Key::open(Hive::Hklm, "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules") {
        for (n, v) in k.values() {
            if v.as_string().is_some_and(|s| s.to_lowercase().contains("wipelytestlab")) {
                m.insert(format!("fw|{}", n), v.as_string().unwrap_or_default());
            }
        }
    }
    let td = crate::scan::tasks_dir(&env("WINDIR")).join(VENDOR);
    if let Ok(rd) = std::fs::read_dir(&td) {
        for e in rd.flatten() {
            m.insert(format!("task|{}", e.file_name().to_string_lossy()), crate::quarantine::hash_file(&e.path()).unwrap_or_default());
        }
    }
    m
}

fn diff(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Vec<String> {
    let mut d = Vec::new();
    for (k, v) in a {
        match b.get(k) {
            None => d.push(format!("missing: {}", k)),
            Some(v2) if v2 != v => {
                let first = v.lines().zip(v2.lines()).find(|(x, y)| x != y).map(|(x, y)| format!(" (was `{}`, now `{}`)", x.trim(), y.trim())).unwrap_or_default();
                d.push(format!("changed: {}{}", k, first));
            }
            _ => {}
        }
    }
    for k in b.keys() {
        if !a.contains_key(k) {
            d.push(format!("new: {}", k));
        }
    }
    d
}

fn sc_dry_run() -> Report {
    let mut r = Report::new("dry_run_nochange");
    let c = Client::local();
    let before = snap_all();
    r.check("the snapshot is not empty", !before.is_empty(), format!("{} entries", before.len()));
    let mut rp = None;
    let opts = Options { dry_run: true, forced: true, ..mod_opts() };
    let res = remove_app(&mut r, &c, DUNE.name, &opts, &mut rp, &mut |_, _| {});
    if let Some(x) = &res {
        r.check("the dry run reported what it would do", !x.results.is_empty() && x.results.iter().all(|i| !i.ok || i.status.starts_with("would")), format!("{} items", x.results.len()));
        r.check("no quarantine session was created", !crate::paths::quarantine_dir().join(&x.session).exists(), "");
    }
    let after = snap_all();
    let d = diff(&before, &after);
    r.check("the snapshot diff is empty", d.is_empty(), format!("{:?}", d.iter().take(5).collect::<Vec<_>>()));
    r.finish()
}

fn sc_undo() -> Report {
    let mut r = Report::new("undo_restores");
    let c = Client::local();
    let before = snap_all();
    let mut rp = None;
    let opts = Options { forced: true, ..mod_opts() };
    let res = remove_app(&mut r, &c, DUNE.name, &opts, &mut rp, &mut |_, _| {});
    let Some(x) = res else { return r.finish() };
    r.check("removed", x.results.iter().all(|i| i.ok), format!("{:?}", x.results.iter().filter(|i| !i.ok).map(|i| i.note.clone()).collect::<Vec<_>>()));
    if let Ok(sess) = crate::quarantine::Session::open(&crate::paths::quarantine_dir().join(&x.session)) {
        for i in &sess.manifest.items {
            r.note(format!("manifest: #{} {:?} {} [{:?}]", i.id, i.kind, i.original, i.status));
        }
    }
    let mid = snap_all();
    let left: Vec<_> = existing(&DUNE);
    r.check("the traces are gone after removal", left.is_empty(), format!("{:?}", left));
    r.check("the snapshot shrank", mid.len() < before.len(), format!("{} -> {}", before.len(), mid.len()));
    match engine::restore_session(&x.session, None, false) {
        Ok(rs) => {
            let bad: Vec<String> = rs.iter().filter(|i| !i.ok).map(|i| format!("{}: {}", i.target, i.note)).collect();
            r.check("every item restored", bad.is_empty(), format!("{:?}", bad));
        }
        Err(e) => r.check("restore ran", false, e),
    }
    let after = snap_all();
    let d = diff(&before, &after);
    // The task file is rewritten by the Task Scheduler; compare it by presence instead of bytes.
    let d: Vec<String> = d.into_iter().filter(|x| !x.starts_with("changed: task|")).collect();
    r.check("files have the same hashes and registry values the same types and data", d.is_empty(), format!("{:?}", d.iter().take(8).collect::<Vec<_>>()));
    r.check("the service exists again", service_exists("DuneHarborSvc"), "");
    r.check("the scheduled task exists again", task_exists("\\WipelyTestlab\\DuneHarbor Sync"), "");
    r.check("the firewall rule exists again", firewall_rule_for("DuneHarbor"), "");
    neighbour_intact(&mut r);
    r.finish()
}

fn pending_rename_has(needle: &str) -> bool {
    let pend = Key::open(Hive::Hklm, "SYSTEM\\CurrentControlSet\\Control\\Session Manager").and_then(|k| k.get("PendingFileRenameOperations")).and_then(|v| v.as_multi()).unwrap_or_default();
    pend.iter().any(|p| p.to_lowercase().contains(needle))
}

fn quarantine_locked(r: &mut Report, root: &Path, label: &str) -> Option<(crate::quarantine::Session, Vec<engine::ItemResult>, bool, PathBuf)> {
    use std::os::windows::fs::OpenOptionsExt;
    let _ = std::fs::remove_dir_all(root);
    let dir = root.join("Locked Tool");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("free.dat"), b"free").unwrap();
    std::fs::write(dir.join("held.dat"), b"held content").unwrap();
    // Hold the file open for reading by others but without delete sharing: it cannot be moved or deleted.
    let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(dir.join("held.dat")).unwrap();
    let c = Client::local();
    let spec = ItemSpec { kind: Kind::Dir, target: dir.to_string_lossy().to_string(), value: None };
    let resp = c.call(Request::Quarantine { program: "Locked Tool".into(), restore_point: String::new(), items: vec![spec], dry_run: false, tracked: None });
    drop(held);
    match resp {
        Ok(Response::Quarantine { results, reboot_needed, session_id }) => {
            let s = crate::quarantine::Session::open(&crate::paths::quarantine_dir().join(&session_id)).ok()?;
            Some((s, results, reboot_needed, dir))
        }
        other => {
            r.check(&format!("{}: the request ran", label), false, format!("{:?}", other.map(|_| ())));
            None
        }
    }
}

fn sc_locked_file() -> Report {
    use crate::quarantine::Status;
    let mut r = Report::new("locked_file");
    // 1. A folder the user can write to (the root of the system drive lets every user create folders that
    //    every user may change): Windows must NOT be asked to delete the file at the next restart, because a folder
    //    swapped before the restart would make SYSTEM delete somebody else's file.
    let root = PathBuf::from(env("SystemDrive")).join("\\").join("WipelyLockTest");
    if let Some((s, results, reboot_needed, dir)) = quarantine_locked(&mut r, &root, "user-writable folder") {
        let item = s.manifest.items.first().cloned();
        r.check("user-writable: the item was handled", results.iter().all(|i| i.ok), format!("{:?}", results.iter().map(|i| (i.status.clone(), i.note.clone())).collect::<Vec<_>>()));
        r.check("user-writable: the status is Partial (the file stayed)", item.as_ref().is_some_and(|i| i.status == Status::Partial), format!("{:?}", item.as_ref().map(|i| i.status)));
        r.check("user-writable: no restart is requested", !reboot_needed, "");
        r.check("user-writable: no delete at restart was scheduled", !pending_rename_has("held.dat"), "");
        r.check("user-writable: the note says it is in use and asks to try again", item.as_ref().is_some_and(|i| i.note.contains("in use") && i.note.contains("try again")), format!("{:?}", item.as_ref().map(|i| i.note.clone())));
        r.check("user-writable: the locked file is still where it was", dir.join("held.dat").exists(), "");
        r.check("user-writable: the free file was removed at once", !dir.join("free.dat").exists(), "");
        r.check("user-writable: the copy in quarantine has the same hash", item.as_ref().is_some_and(|i| s.payload_path(i).is_some_and(|p| crate::quarantine::hash_file(&p.join("held.dat")).ok().as_deref() == crate::quarantine::hash_file(&dir.join("held.dat")).ok().as_deref())), "");
        r.note(format!("locked by: {:?}", item.map(|i| i.locked_by)));
    }
    let _ = std::fs::remove_dir_all(&root);
    // 2. A folder only administrators can change (under ProgramData): the restart delete is scheduled as before.
    let root2 = PathBuf::from(env("ProgramData")).join("WipelyLockTestAdmin");
    if let Some((s, results, reboot_needed, dir)) = quarantine_locked(&mut r, &root2, "admin-only folder") {
        let item = s.manifest.items.first().cloned();
        r.check("admin-only: the item was handled", results.iter().all(|i| i.ok), format!("{:?}", results.iter().map(|i| (i.status.clone(), i.note.clone())).collect::<Vec<_>>()));
        r.check("admin-only: a restart is needed", reboot_needed, "");
        r.check("admin-only: the status says it is pending a restart", item.as_ref().is_some_and(|i| i.status == Status::PendingReboot), format!("{:?}", item.as_ref().map(|i| i.status)));
        r.check("admin-only: delete-on-reboot is scheduled for the locked file", pending_rename_has("held.dat"), "");
        r.check("admin-only: the free file was removed at once", !dir.join("free.dat").exists(), "");
    }
    let _ = std::fs::remove_dir_all(&root2);
    r.finish()
}

/// A junction planted where an item came from, after it was quarantined: Undo through the real elevated helper must
/// refuse and put nothing into the folder the junction leads to, and must work once the junction is gone.
fn sc_planted_restore() -> Report {
    let mut r = Report::new("planted_restore");
    let root = PathBuf::from(env("SystemDrive")).join("\\").join("WipelyPlant");
    let _ = std::fs::remove_dir_all(&root);
    let app = root.join("Apps\\Vendor");
    let other = root.join("OtherApp"); // stands in for C:\Program Files\OtherApp, a normal, unprotected folder
    std::fs::create_dir_all(app.join("inner")).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(app.join("one.dat"), vec![5u8; 4096]).unwrap();
    std::fs::write(app.join("inner").join("two.txt"), b"two").unwrap();
    std::fs::write(other.join("theirs.dat"), b"not ours").unwrap();
    let helper = match ipc::connect_helper() {
        Ok(h) => h,
        Err(e) => {
            r.check("the elevated helper started", false, e);
            return r.finish();
        }
    };
    let spec = ItemSpec { kind: Kind::Dir, target: app.to_string_lossy().to_string(), value: None };
    let session = match helper.call(Request::Quarantine { program: "Planted".into(), restore_point: String::new(), items: vec![spec], dry_run: false, tracked: None }) {
        Ok(Response::Quarantine { results, session_id, .. }) => {
            r.check("quarantined through the helper", results.iter().all(|i| i.ok) && !app.exists(), format!("{:?}", results.iter().map(|i| i.note.clone()).collect::<Vec<_>>()));
            session_id
        }
        other => {
            r.check("quarantine ran", false, format!("{:?}", other.map(|_| ())));
            return r.finish();
        }
    };
    // Plant: the original parent folder becomes a junction to the other program's folder.
    let parent = root.join("Apps");
    let _ = std::fs::remove_dir_all(&parent);
    r.check("junction planted", cleaner_sc::mklink(&parent, &other), "");
    let restore = |overwrite: bool| helper.call(Request::RestoreFromQuarantine { session_id: session.clone(), only: None, overwrite });
    match restore(false) {
        Ok(Response::Restore { results }) => {
            r.check("the restore was refused", results.iter().all(|i| !i.ok), format!("{:?}", results.iter().map(|i| (i.ok, i.note.clone())).collect::<Vec<_>>()));
            r.check("the refusal says the folder is not where it was", results.iter().any(|i| i.note.contains("not where it was") || i.note.contains("link")), format!("{:?}", results.iter().map(|i| i.note.clone()).collect::<Vec<_>>()));
        }
        other => r.check("the restore request ran", false, format!("{:?}", other.map(|_| ()))),
    }
    r.check("nothing was written into the other program's folder", !other.join("Vendor").exists() && std::fs::read_dir(&other).map(|d| d.count()).unwrap_or(0) == 1, "");
    r.check("the other program's file is untouched", std::fs::read(other.join("theirs.dat")).ok().as_deref() == Some(b"not ours".as_slice()), "");
    let saved = crate::quarantine::Session::open(&crate::paths::quarantine_dir().join(&session)).ok();
    r.check("the saved copy was kept", saved.as_ref().is_some_and(|s| s.manifest.items.first().is_some_and(|i| s.payload_path(i).is_some_and(|p| p.exists()) && i.status == crate::quarantine::Status::Quarantined)), "");
    // Without the junction the same Undo works.
    let _ = std::fs::remove_dir(&parent);
    match restore(false) {
        Ok(Response::Restore { results }) => r.check("Undo works once the junction is gone", results.iter().all(|i| i.ok) && app.join("one.dat").exists() && app.join("inner").join("two.txt").exists(), format!("{:?}", results.iter().map(|i| i.note.clone()).collect::<Vec<_>>())),
        other => r.check("the second restore ran", false, format!("{:?}", other.map(|_| ()))),
    }
    let _ = helper.call(Request::Shutdown);
    let _ = std::fs::remove_dir_all(&root);
    r.finish()
}

fn sc_helper_ipc() -> Report {
    use std::io::{BufRead, BufReader, Write};
    let mut r = Report::new("helper_ipc");
    r.note(format!("elevated: {}", ipc::is_elevated()));
    // 1. A client with the wrong token is rejected, the right one is accepted afterwards.
    let name = format!("wipely-test-{}", crate::util::random_hex(6));
    let token = crate::util::random_hex(24);
    let sid = ipc::current_user_sid().unwrap_or_default();
    let exe = ipc::helper_path();
    r.check("the helper exe exists", exe.exists(), exe.display().to_string());
    let child = std::process::Command::new(&exe).args(["--pipe", &name, "--token", &token, "--parent", &std::process::id().to_string(), "--sid", &sid]).spawn();
    let Ok(mut child) = child else {
        r.check("the helper started", false, "spawn failed");
        return r.finish();
    };
    let path = format!("\\\\.\\pipe\\{}", name);
    let open = || {
        for _ in 0..100 {
            if let Ok(f) = std::fs::OpenOptions::new().read(true).write(true).open(&path) {
                return Some(f);
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        None
    };
    let talk = |f: &std::fs::File, line: &str| -> String {
        let mut w = f.try_clone().unwrap();
        let _ = writeln!(w, "{}", line);
        let mut rd = BufReader::new(f.try_clone().unwrap());
        let mut s = String::new();
        let _ = rd.read_line(&mut s);
        s
    };
    if let Some(f) = open() {
        let bad = serde_json::to_string(&Request::Hello { token: "0".repeat(24), dirs: Default::default() }).unwrap();
        let ans = talk(&f, &bad);
        r.check("a client with a wrong token is rejected", ans.contains("not authorised"), ans.trim().to_string());
        drop(f);
        std::thread::sleep(std::time::Duration::from_millis(300));
        if let Some(f2) = open() {
            let good = serde_json::to_string(&Request::Hello { token: token.clone(), dirs: Default::default() }).unwrap();
            let a = talk(&f2, &good);
            r.check("the right token is accepted", a.contains("\"Ok\""), a.trim().to_string());
            let q = serde_json::to_string(&Request::Quarantine { program: "x".into(), restore_point: String::new(), items: vec![ItemSpec { kind: Kind::Dir, target: "C:\\Windows\\System32".into(), value: None }], dry_run: false, tracked: None }).unwrap();
            let a = talk(&f2, &q);
            r.check("the helper rejects a protected path itself", a.contains("Err") && !a.contains("Quarantine"), a.trim().chars().take(120).collect::<String>());
            let bad_unins = serde_json::to_string(&Request::RunUninstaller { key_path: "C:\\evil.exe".into(), quiet: false, timeout_secs: 5 }).unwrap();
            let a = talk(&f2, &bad_unins);
            r.check("the helper refuses to run an arbitrary command", a.contains("Err"), a.trim().chars().take(120).collect::<String>());
            let a = talk(&f2, &serde_json::to_string(&Request::ListPrograms).unwrap());
            r.check("it lists programs", a.contains("Programs"), format!("{} bytes", a.len()));
            let _ = talk(&f2, &serde_json::to_string(&Request::Shutdown).unwrap());
        } else {
            r.check("a second connection after the rejected one", false, "no connection");
        }
    } else {
        r.check("connect to the helper", false, "pipe not found");
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    let exited = child.try_wait().ok().flatten().is_some();
    r.check("the helper exits after Shutdown", exited, "");
    if !exited {
        let _ = child.kill();
    }
    // 2. connect_helper() as the UI does it.
    match ipc::connect_helper() {
        Ok(c) => {
            r.check("connect_helper works (no prompt when already elevated)", matches!(c.call(Request::Ping), Ok(Response::Ok)), "");
            let _ = c.call(Request::Shutdown);
        }
        Err(e) => r.check("connect_helper works", false, e),
    }
    r.finish()
}

fn sc_regfile_live() -> Report {
    let mut r = Report::new("regfile_live");
    let base = "SOFTWARE\\WipelyScenarioTest";
    let _ = delete_tree(Hive::Hkcu, base);
    {
        let k = Key::create(Hive::Hkcu, &format!("{}\\Sub", base)).unwrap();
        let top = Key::create(Hive::Hkcu, base).unwrap();
        top.set("", &Value::sz("default"));
        top.set("S", &Value::sz("text \"q\" \\ x"));
        top.set("E", &Value::expand_sz("%ProgramFiles%\\X"));
        top.set("M", &Value::multi_sz(&["a", "b", "c"]));
        top.set("B", &Value::binary(&[0, 1, 2, 255]));
        top.set("D", &Value::dword(0xFFFF_FFFE));
        top.set("Q", &Value::qword(0x1122_3344_5566_7788));
        top.set("N", &Value { ty: REG_NONE_T, data: vec![1, 2] });
        k.set("inner", &Value::dword(5));
    }
    let a = crate::regfile::dump_key(Hive::Hkcu, base).unwrap();
    let text = crate::regfile::to_text(&a);
    let bytes = crate::regfile::to_file_bytes(&text);
    r.check("the key was exported", a.values.len() == 8 && a.subkeys.len() == 1, format!("{} values", a.values.len()));
    delete_tree(Hive::Hkcu, base);
    r.check("the key is gone", !key_exists(Hive::Hkcu, base), "");
    let ok = crate::regfile::import_text(&crate::regfile::text_from_bytes(&bytes));
    r.check("the import worked", ok.is_ok(), format!("{:?}", ok));
    let b = crate::regfile::dump_key(Hive::Hkcu, base);
    r.check("every value has the same type and data after the round trip", b.as_ref() == Some(&a), "");
    delete_tree(Hive::Hkcu, base);
    r.finish()
}

fn sc_restore_point() -> Report {
    use std::os::windows::process::CommandExt;
    let mut r = Report::new("restore_point");
    // The opt-in frequency setting must round-trip exactly, whatever System Restore does.
    let before = engine::read_frequency();
    r.note(format!("frequency value at the start: {:?}", before));
    r.check("opting in sets the value to 0", engine::set_multi_restore(true).is_ok() && engine::read_frequency() == Some(0), format!("{:?}", engine::read_frequency()));
    r.check("opting out puts the previous value back", engine::set_multi_restore(false).is_ok() && engine::read_frequency() == before, format!("{:?} vs {:?}", engine::read_frequency(), before));
    // Try to turn System Restore on (inside the Sandbox only), then check the real list.
    let sys = env("WINDIR");
    let ps = Path::new(&sys).join("System32").join("WindowsPowerShell").join("v1.0").join("powershell.exe");
    let _ = std::process::Command::new(ps).args(["-NoProfile", "-Command", "Enable-ComputerRestore -Drive 'C:\\'"]).creation_flags(0x0800_0000).output();
    let first = engine::create_restore_point("Wipely test point A");
    r.note(format!("first: {:?}", first));
    match &first {
        engine::RestorePoint::Created(seq, t) => {
            r.check("a created point is really in the list", engine::list_restore_points().map(|l| l.iter().any(|p| p.seq == *seq && p.desc == "Wipely test point A")).unwrap_or(false), format!("#{} {}", seq, t));
            let st = engine::restore_status();
            r.check("Windows would now skip a new point (24-hour limit)", st.as_ref().map(|s| s.throttled).unwrap_or(false), format!("{:?}", st));
            let second = engine::create_restore_point("Wipely test point B");
            r.note(format!("second: {:?}", second));
            r.check("a second point is reported as skipped, never as created", matches!(second, engine::RestorePoint::Skipped(_)), format!("{:?}", second));
            engine::set_multi_restore(true).ok();
            let third = engine::create_restore_point("Wipely test point C");
            engine::set_multi_restore(false).ok();
            r.check("with the opt-in on, another point is created", matches!(third, engine::RestorePoint::Created(..)), format!("{:?}", third));
            r.check("opting out again restored the value", engine::read_frequency() == before, "");
        }
        other => {
            r.note(format!("System Restore could not be turned on in this Sandbox, so creation was not verified: {:?}", other));
            r.check("without System Restore the outcome is skipped or failed, never created", matches!(other, engine::RestorePoint::Skipped(_) | engine::RestorePoint::Failed(_)), format!("{:?}", other));
        }
    }
    r.finish()
}

fn sc_neighbour() -> Report {
    let mut r = Report::new("neighbour_survives");
    neighbour_intact(&mut r);
    let all = programs::list_win32();
    r.check("only the neighbour of the test vendor is left", !all.iter().any(|p| [BLUEFIN.name, CEDAR.name, DUNE.name, EMBER.name].contains(&p.name.as_str())), "");
    r.finish()
}

/// Runs a named scenario and writes the JSON report. Returns the process exit code.
pub fn run_scenario(name: &str, report: &Path) -> i32 {
    // The scenarios remove things for real. They run only inside Windows Sandbox, whose user is WDAGUtilityAccount.
    if !env("USERNAME").eq_ignore_ascii_case("WDAGUtilityAccount") {
        eprintln!("Refusing to run scenario '{}': this machine is not Windows Sandbox. Use testbed/run-sandbox.ps1.", name);
        return 3;
    }
    crate::paths::init_protection();
    let start = std::time::Instant::now();
    let rep = match name {
        "msi_full" => sc_msi_full(),
        "inno_leftovers" => sc_inno_leftovers(),
        "nsis_leftovers" => sc_nsis_leftovers(),
        "forced_broken" => sc_forced_broken(),
        "batch_two" => sc_batch_two(),
        "dry_run_nochange" => sc_dry_run(),
        "undo_restores" => sc_undo(),
        "locked_file" => sc_locked_file(),
        "planted_restore" => sc_planted_restore(),
        "secure_root" => secure_sc::sc_secure_root(),
        "helper_ipc" => sc_helper_ipc(),
        "regfile_live" => sc_regfile_live(),
        "restore_point" => sc_restore_point(),
        "neighbour_survives" => sc_neighbour(),
        "cleaner_all" => cleaner_sc::sc_cleaner_all(),
        "cleaner_links" => cleaner_sc::sc_cleaner_links(),
        "track_inno" => track_sc::sc_track_inno(),
        "track_nsis" => track_sc::sc_track_nsis(),
        "track_portable" => track_sc::sc_track_portable(),
        "track_tamper" => track_sc::sc_track_tamper(),
        "track_resume" => track_sc::sc_track_resume(),
        "track_nojournal" => track_sc::sc_track_nojournal(),
        "track_msi" => track_sc::sc_track_msi(),
        "track_shared" => track_sc::sc_track_shared(),
        other => {
            let mut r = Report::new(other);
            r.check("known scenario", false, "unknown scenario name");
            r.finish()
        }
    };
    #[derive(Serialize)]
    struct Out<'a> {
        #[serde(flatten)]
        r: &'a Report,
        seconds: f64,
    }
    let json = serde_json::to_string_pretty(&Out { r: &rep, seconds: start.elapsed().as_secs_f64() }).unwrap_or_default();
    if let Some(p) = report.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    let _ = std::fs::write(report, json);
    if rep.passed { 0 } else { 1 }
}

/// Analysis-only report of the junk categories for the host. The report must be written under the temp folder,
/// holds sizes and counts but no user paths, and no cleaning function is reachable from here.
pub fn host_cleaner_report(path: &Path) -> i32 {
    cleaner_sc::host_cleaner_report(path)
}

// ───────────────────────── host report (read-only) ─────────────────────────

/// A read-only report for the host: the program list and the leftover scan of a few programs. Nothing is changed.
/// `names` selects programs by a case-insensitive part of the name; empty means the first `limit` programs.
/// The report keeps program names but not user names: profile paths are written as `%USERPROFILE%` etc.
pub fn host_report(path: &Path, names: &[String], limit: usize) -> i32 {
    crate::paths::init_protection();
    let t0 = std::time::Instant::now();
    let mut all = programs::list_win32();
    let list_ms = t0.elapsed().as_millis();
    let t1 = std::time::Instant::now();
    let store = crate::winrt::list_store();
    let store_ms = t1.elapsed().as_millis();
    let mut out = String::new();
    let anon = |s: &str| -> String {
        let mut s = s.to_string();
        for (k, rep) in [("USERPROFILE", "%USERPROFILE%"), ("LOCALAPPDATA", "%LOCALAPPDATA%"), ("APPDATA", "%APPDATA%"), ("USERNAME", "<user>")] {
            let v = env(k);
            if !v.is_empty() {
                let from = 0;
                let low = s.to_lowercase();
                let vl = v.to_lowercase();
                while let Some(pos) = low[from..].find(&vl) {
                    let start = from + pos;
                    s.replace_range(start..start + v.len(), rep);
                    break;
                }
            }
        }
        s
    };
    out.push_str(&format!("Wipely host dry-run report\nWin32 programs: {} ({} ms)\nStore apps: {} ({} ms)\n\n", all.len(), list_ms, store.len(), store_ms));
    let chosen: Vec<Program> = if names.is_empty() {
        all.iter().filter(|p| !p.system_component && !p.is_update).take(limit).cloned().collect()
    } else {
        all.iter().filter(|p| names.iter().any(|n| p.name.to_lowercase().contains(&n.to_lowercase()))).cloned().collect()
    };
    all.extend(store);
    for p in &chosen {
        let t = std::time::Instant::now();
        let ev = crate::scan::collect_evidence(p, &all);
        let res = crate::scan::scan(&ev);
        out.push_str(&format!("== {} | {} | {} | scan {} ms\n", p.name, p.publisher, p.version, t.elapsed().as_millis()));
        out.push_str(&format!("   install folder: {}\n", anon(ev.install_location.as_deref().unwrap_or("(unknown)"))));
        for n in &res.notes {
            out.push_str(&format!("   note: {}\n", n));
        }
        for i in &res.items {
            out.push_str(&format!("   [{:?}{}] {:?} {}{} -- {}\n", i.confidence, if i.shared_kept { ", shared" } else { "" }, i.kind, anon(&i.target), i.value.as_deref().map(|v| format!(" [{}]", v)).unwrap_or_default(), anon(&i.reason)));
        }
        if res.items.is_empty() {
            out.push_str("   (nothing found)\n");
        }
    }
    out.push_str(&format!("\nTotal time: {} ms\n", t0.elapsed().as_millis()));
    if let Some(p) = path.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    let _ = std::fs::write(path, out);
    0
}
