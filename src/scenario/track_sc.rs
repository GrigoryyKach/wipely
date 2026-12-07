//! Sandbox scenarios of install tracking. The helper's code runs in this process (the Sandbox user is an
//! administrator), the installers run silently as children of this process, and the process tree is followed with the
//! same watcher the window uses. Like every scenario they run only inside Windows Sandbox.

use super::*;
use crate::procwatch::Watcher;
use crate::scan::{Confidence, Item};
use crate::track_ipc::TrackedSel;
use crate::tracking::TrackedSummary;

const OUT: &str = "C:\\testbed\\out";
const BG_DIR: &str = "C:\\WipelyBg";

/// Progress lines for the person watching a long scenario (the Sandbox results folder is shared with the host).
fn dbg(msg: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open("C:\\results\\track-debug.txt") {
        let _ = writeln!(f, "{} {}", crate::util::format_utc(crate::util::now_secs()), msg);
    }
}

fn start(r: &mut Report, c: &Client, name: &str, installer: &str) -> Option<String> {
    match c.call(Request::TrackStart { name: name.into(), installer: installer.into() }) {
        Ok(Response::TrackStarted { id, method, notes, stats }) => {
            r.note(format!("{}: method {}, baseline {} ms, registry {} keys / {} values / about {} MB in memory", name, method, stats.baseline_ms, stats.reg_keys, stats.reg_values, stats.reg_bytes >> 20));
            for n in notes {
                r.note(format!("start note: {}", n));
            }
            Some(id)
        }
        Ok(x) => {
            r.check(&format!("{}: tracking starts", name), false, format!("{:?}", x));
            None
        }
        Err(e) => {
            r.check(&format!("{}: tracking starts", name), false, e);
            None
        }
    }
}

/// Runs an installer as a child of this process and follows its tree until it has ended.
fn run_tree(exe: &str, args: &[&str]) -> (bool, usize) {
    let mut w = Watcher::new(std::process::id());
    let Ok(mut child) = std::process::Command::new(exe).args(args).spawn() else { return (false, 0) };
    let t0 = std::time::Instant::now();
    let mut quiet = None::<std::time::Instant>;
    let mut max_alive = 0;
    loop {
        let p = w.poll();
        max_alive = max_alive.max(p.alive);
        if p.seen && p.alive == 0 {
            if quiet.get_or_insert_with(std::time::Instant::now).elapsed().as_secs() >= 3 {
                break;
            }
        } else {
            quiet = None;
        }
        if t0.elapsed().as_secs() > 240 {
            let _ = child.kill();
            return (false, max_alive);
        }
        std::thread::sleep(std::time::Duration::from_millis(400));
    }
    let _ = child.wait();
    (true, max_alive)
}

struct Draft {
    id: String,
    items: Vec<Item>,
    notes: Vec<String>,
    method: String,
}

fn finish(r: &mut Report, c: &Client, id: &str, label: &str) -> Option<Draft> {
    match c.call(Request::TrackFinish { id: id.into() }) {
        Ok(Response::TrackDraft { id, items, notes, method, stats, .. }) => {
            let low = items.iter().filter(|i| i.confidence == Confidence::Low).count();
            r.note(format!("{}: {} items ({} Low), {} file changes seen, {} filtered as noise, diff took {} ms", label, items.len(), low, stats.fs_seen, stats.fs_noise, stats.finish_ms));
            for i in &items {
                r.items.push(format!("[{}] {:?} {:?} {} {}", label, i.confidence, i.kind, i.target, i.value.as_deref().unwrap_or("")));
            }
            Some(Draft { id, items, notes, method })
        }
        other => {
            r.check(&format!("{}: result", label), false, format!("{:?}", other));
            None
        }
    }
}

fn save(r: &mut Report, c: &Client, d: &Draft, keep: &[u32], name: &str) -> Option<String> {
    match c.call(Request::TrackSave { id: d.id.clone(), keep: keep.to_vec(), name: name.into() }) {
        Ok(Response::TrackSaved { record_id }) => Some(record_id),
        other => {
            r.check(&format!("{}: record saved", name), false, format!("{:?}", other));
            None
        }
    }
}

fn preselected(d: &Draft) -> Vec<u32> {
    d.items.iter().filter(|i| i.preselected(Mode::Moderate)).map(|i| i.id).collect()
}

/// Uninstalls from the record alone (as a program without an uninstall entry): nothing else is run.
fn uninstall(r: &mut Report, c: &Client, rid: &str, label: &str) -> Option<flow::Committed> {
    let Ok(Response::TrackedList { records, problems }) = c.call(Request::TrackList) else {
        r.check(&format!("{}: records listed", label), false, "");
        return None;
    };
    r.check(&format!("{}: no record was refused", label), problems.is_empty(), format!("{:?}", problems));
    let recs: Vec<TrackedSummary> = records.into_iter().filter(|x| x.id == rid).collect();
    r.check(&format!("{}: the record is listed", label), recs.len() == 1, "");
    let mut progs = Vec::new();
    // The summary of a record that has a live uninstall entry would link to that entry; a program of its own is wanted here.
    let mut recs = recs;
    for x in &mut recs {
        x.link_keys.clear();
    }
    crate::tracking::merge_tracked(&mut progs, &recs);
    let Some(p) = progs.first() else { return None };
    r.check(&format!("{}: it appears in the program list as tracked", label), p.source == crate::programs::Source::Tracked, "");
    let mut rp = None;
    let opts = mod_opts();
    let prepared = match flow::prepare(c, p, &progs, &opts, &mut rp, &mut |_| true) {
        Ok(x) => x,
        Err(e) => {
            r.check(&format!("{}: prepare", label), false, e);
            return None;
        }
    };
    r.check(&format!("{}: the record is authoritative (no item is Medium or Low)", label), prepared.scan.items.iter().all(|i| i.confidence == Confidence::High || i.confidence == Confidence::Low && !i.preselected(Mode::Advanced)), "");
    let sel = flow::default_selection(&prepared.scan.items, Mode::Moderate);
    match flow::commit(c, &prepared, &sel, &[], &None, false) {
        Ok(x) => {
            for i in x.results.iter().filter(|i| !i.ok) {
                r.note(format!("{}: not removed: {} ({})", label, i.target, i.note));
            }
            r.check(&format!("{}: every selected item was removed", label), x.results.iter().all(|i| i.ok), "");
            Some(x)
        }
        Err(e) => {
            r.check(&format!("{}: commit", label), false, e);
            None
        }
    }
}

fn set_hklm(sub: &str, name: &str, v: &str) {
    if let Some(k) = Key::create(Hive::Hklm, sub) {
        k.set(name, &Value::sz(v));
    }
}

fn hklm_str(sub: &str, name: &str) -> Option<String> {
    Key::open(Hive::Hklm, sub).and_then(|k| k.get_string(name))
}

/// Everything an installer scenario shares: baseline, a modified shared value, background noise, the install, the result.
fn tracked_install(r: &mut Report, c: &Client, label: &str, exe: &str, args: &[&str], with_bg: bool) -> Option<Draft> {
    set_hklm("SOFTWARE\\WipelyTestlab\\Shared", "Mode", "before");
    set_hklm("SOFTWARE\\WipelyTestlab\\Shared", "UserChoice", "mine");
    if with_bg {
        let _ = std::fs::create_dir_all(BG_DIR);
        if let Some(k) = Key::create(Hive::Hkcu, "Software\\WipelyBgExisting") {
            k.set("Existing", &Value::sz("x"));
        }
    }
    dbg(&format!("{}: starting the session", label));
    let id = start(r, c, label, Path::new(exe).file_name().and_then(|n| n.to_str()).unwrap_or("setup.exe"))?;
    // Background activity of other programs while the installer runs.
    if with_bg {
        let docs = format!("{}\\Documents", env("USERPROFILE"));
        let _ = std::fs::create_dir_all(&docs);
        let _ = std::fs::write(format!("{}\\a.dat", BG_DIR), vec![1u8; 4096]);
        let _ = std::fs::write(format!("{}\\b.log", BG_DIR), "log");
        let _ = std::fs::write(format!("{}\\WipelyBgNotes.docx", docs), "my notes");
        let _ = std::fs::write(format!("{}\\wipely-bg-temp.tmp", env("TEMP")), "tmp");
        if let Some(k) = Key::open_write(Hive::Hkcu, "Software\\WipelyBgExisting") {
            k.set("FromBackground", &Value::sz("noise"));
        }
    }
    dbg(&format!("{}: baseline taken, running the installer", label));
    // What the installer does to an existing value.
    set_hklm("SOFTWARE\\WipelyTestlab\\Shared", "Mode", "after");
    let (ok, max_alive) = run_tree(exe, args);
    r.check(&format!("{}: the installer ran and its process tree ended", label), ok, "");
    r.note(format!("{}: up to {} processes in the installer tree", label, max_alive));
    dbg(&format!("{}: installer tree ended ({}), finishing", label, ok));
    let d = finish(r, c, &id, label);
    dbg(&format!("{}: result ready", label));
    d
}

fn background_checks(r: &mut Report, d: &Draft) {
    let by = |end: &str| d.items.iter().filter(|i| i.target.to_lowercase().ends_with(&end.to_lowercase())).collect::<Vec<_>>();
    for end in ["a.dat", "b.log", "WipelyBgNotes.docx"] {
        let v = by(end);
        r.check(&format!("background file {} is Low confidence or filtered", end), v.iter().all(|i| i.confidence == Confidence::Low && !i.preselected(Mode::Advanced)), format!("{:?}", v.iter().map(|i| i.confidence).collect::<Vec<_>>()));
    }
    r.check("the temp file of another process is filtered as noise", by("wipely-bg-temp.tmp").is_empty(), "");
    let bgv: Vec<&Item> = d.items.iter().filter(|i| i.target.contains("WipelyBgExisting")).collect();
    r.check("a background registry value is Low and not selected", bgv.iter().all(|i| i.confidence == Confidence::Low && !i.preselected(Mode::Advanced)), format!("{} items", bgv.len()));
    r.check("the honest-attribution note is shown", d.notes.iter().any(|n| n.contains("do not say which program")), "");
    let low_pre = d.items.iter().filter(|i| i.confidence == Confidence::Low && i.preselected(Mode::Advanced)).count();
    r.check("no Low item is pre-selected", low_pre == 0, format!("{}", low_pre));
}

fn background_survives(r: &mut Report) {
    r.check("the background files survived the tracked uninstall", ["a.dat", "b.log"].iter().all(|f| Path::new(BG_DIR).join(f).exists()) && Path::new(&format!("{}\\Documents\\WipelyBgNotes.docx", env("USERPROFILE"))).exists(), "");
    r.check("the background registry value survived", Key::open(Hive::Hkcu, "Software\\WipelyBgExisting").is_some_and(|k| k.get("FromBackground").is_some()), "");
}

fn shared_restored(r: &mut Report, label: &str) {
    r.check(&format!("{}: the value the installer changed is back to what it was", label), hklm_str("SOFTWARE\\WipelyTestlab\\Shared", "Mode").as_deref() == Some("before"), format!("{:?}", hklm_str("SOFTWARE\\WipelyTestlab\\Shared", "Mode")));
    r.check(&format!("{}: an untouched value in the same key is untouched", label), hklm_str("SOFTWARE\\WipelyTestlab\\Shared", "UserChoice").as_deref() == Some("mine"), "");
}

/// The modified value is ticked by the user at review time (it is Medium or Low: the log cannot say who changed it).
fn keep_with_modified(d: &Draft) -> Vec<u32> {
    let mut k = preselected(d);
    for i in &d.items {
        if i.value.as_deref() == Some("Mode") && i.target.contains("WipelyTestlab\\Shared") && !k.contains(&i.id) {
            k.push(i.id);
        }
    }
    k
}

pub fn sc_track_inno() -> Report {
    let mut r = Report::new("track_inno");
    let c = Client::local();
    r.check("test setup: Cedar Quill is not installed yet", existing(&CEDAR).is_empty(), format!("{:?}", existing(&CEDAR)));
    neighbour_intact(&mut r);
    let exe = format!("{}\\CedarQuill-setup.exe", OUT);
    let Some(d) = tracked_install(&mut r, &c, "Cedar Quill", &exe, &["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"], true) else { return r.finish() };
    r.check("method is the change journal", d.method == "usn", d.method.clone());
    r.check("the install folder is found with High confidence", d.items.iter().any(|i| i.kind == Kind::Dir && i.target.contains("WipelyTestlab\\CedarQuill") && i.confidence == Confidence::High), "");
    r.check("the uninstall entry is found", d.items.iter().any(|i| i.kind == Kind::RegKey && i.target.to_lowercase().contains("uninstall")), "");
    r.check("the modified value was recorded with its old value", d.items.iter().any(|i| i.value.as_deref() == Some("Mode") && i.reason.contains("changed")), "");
    r.check("the neighbour's items are not in the result", !d.items.iter().any(|i| i.target.contains(GARNET.dir) && i.confidence == Confidence::High), "");
    background_checks(&mut r, &d);
    let keep = keep_with_modified(&d);
    let Some(rid) = save(&mut r, &c, &d, &keep, "Cedar Quill (tracked)") else { return r.finish() };
    // The user changes one of the installer's values afterwards: it must not be restored over.
    set_hklm("SOFTWARE\\WipelyTestlab\\Shared", "UserChoice", "mine");
    uninstall(&mut r, &c, &rid, "Cedar Quill");
    no_traces(&mut r, &CEDAR);
    shared_restored(&mut r, "Cedar Quill");
    background_survives(&mut r);
    neighbour_intact(&mut r);
    let all = programs::list_win32();
    r.check("the program is gone from the list", find(&all, CEDAR.name).is_none(), "");
    r.finish()
}

pub fn sc_track_nsis() -> Report {
    let mut r = Report::new("track_nsis");
    let c = Client::local();
    r.check("test setup: Dune Harbor is not installed yet", existing(&DUNE).is_empty(), format!("{:?}", existing(&DUNE)));
    let exe = format!("{}\\DuneHarbor-setup.exe", OUT);
    let Some(d) = tracked_install(&mut r, &c, "Dune Harbor", &exe, &["/S"], false) else { return r.finish() };
    r.check("the service is recorded", d.items.iter().any(|i| i.kind == Kind::Service && i.target == "DuneHarborSvc"), "");
    r.check("the scheduled task is recorded", d.items.iter().any(|i| i.kind == Kind::Task && i.target.contains("DuneHarbor")), "");
    r.check("the firewall rule is recorded", d.items.iter().any(|i| i.kind == Kind::RegValue && i.target.contains("FirewallRules")), "");
    let keep = keep_with_modified(&d);
    let Some(rid) = save(&mut r, &c, &d, &keep, "Dune Harbor (tracked)") else { return r.finish() };
    uninstall(&mut r, &c, &rid, "Dune Harbor");
    no_traces(&mut r, &DUNE);
    shared_restored(&mut r, "Dune Harbor");
    neighbour_intact(&mut r);
    r.finish()
}

pub fn sc_track_portable() -> Report {
    let mut r = Report::new("track_portable");
    let c = Client::local();
    let src = format!("{}\\WipelyTestApp.exe", OUT);
    let dir = "C:\\Portable\\FlintMeadow";
    let id = start(&mut r, &c, "Flint Meadow", "copy");
    let Some(id) = id else { return r.finish() };
    // A portable app has no installer: the user copies it and runs it once (manual tracking, no process tree).
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::copy(&src, format!("{}\\FlintMeadow.exe", dir));
    let _ = std::process::Command::new(format!("{}\\FlintMeadow.exe", dir)).args(["--first-run", VENDOR, "FlintMeadow"]).status();
    std::thread::sleep(std::time::Duration::from_secs(2));
    let Some(d) = finish(&mut r, &c, &id, "Flint Meadow") else { return r.finish() };
    r.check("the copied folder is found", d.items.iter().any(|i| i.kind == Kind::Dir && i.target.starts_with("C:\\Portable")), "");
    r.check("its settings in AppData are found", d.items.iter().any(|i| i.target.contains("FlintMeadow") && i.target.to_lowercase().contains("appdata")), "");
    let Some(rid) = save(&mut r, &c, &d, &preselected(&d), "Flint Meadow (tracked)") else { return r.finish() };
    uninstall(&mut r, &c, &rid, "Flint Meadow");
    r.check("the portable folder is gone", !Path::new(dir).exists(), "");
    let local = env("APPDATA");
    r.check("its AppData settings are gone", !Path::new(&local).join(VENDOR).join("FlintMeadow").exists(), "");
    r.check("its registry key is gone", !key_exists(Hive::Hkcu, &format!("SOFTWARE\\{}\\FlintMeadow", VENDOR)), "");
    neighbour_intact(&mut r);
    r.finish()
}

/// The journal is switched off: the fallback (a snapshot of the key folders) is used, says so, and still works.
pub fn sc_track_nojournal() -> Report {
    let mut r = Report::new("track_nojournal");
    let c = Client::local();
    r.check("test setup: Cedar Quill is not installed yet", existing(&CEDAR).is_empty(), format!("{:?}", existing(&CEDAR)));
    let off = std::process::Command::new("fsutil").args(["usn", "deletejournal", "/d", "C:"]).output();
    r.check("the change journal of C: was switched off", off.map(|o| o.status.success()).unwrap_or(false), "");
    let exe = format!("{}\\CedarQuill-setup.exe", OUT);
    let Some(d) = tracked_install(&mut r, &c, "Cedar Quill", &exe, &["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"], true) else { return r.finish() };
    r.check("the method is the snapshot fallback", d.method == "snapshot", d.method.clone());
    r.check("the result says the journal was off", d.notes.iter().any(|n| n.contains("switched off")), format!("{:?}", d.notes));
    r.check("the install folder is still found", d.items.iter().any(|i| i.kind == Kind::Dir && i.target.contains("WipelyTestlab\\CedarQuill")), "");
    background_checks(&mut r, &d);
    let keep = keep_with_modified(&d);
    let Some(rid) = save(&mut r, &c, &d, &keep, "Cedar Quill (snapshot)") else { return r.finish() };
    uninstall(&mut r, &c, &rid, "Cedar Quill");
    no_traces(&mut r, &CEDAR);
    shared_restored(&mut r, "Cedar Quill");
    background_survives(&mut r);
    neighbour_intact(&mut r);
    // Put the journal back for whatever runs next.
    let _ = std::process::Command::new("fsutil").args(["usn", "createjournal", "m=33554432", "a=8388608", "C:"]).output();
    r.finish()
}

/// Cancel changes nothing; records with the wrong owner, permissions or content are refused; protected items stay.
pub fn sc_track_tamper() -> Report {
    let mut r = Report::new("track_tamper");
    let c = Client::local();
    let store = crate::tracking::Store::system();
    // Cancel.
    let Some(id) = start(&mut r, &c, "Cancelled", "x.exe") else { return r.finish() };
    let probe = "C:\\Portable\\CancelProbe.txt";
    let _ = std::fs::create_dir_all("C:\\Portable");
    let _ = std::fs::write(probe, "x");
    r.check("cancel is accepted", matches!(c.call(Request::TrackCancel { id }), Ok(Response::Ok)), "");
    r.check("cancel changed nothing on the PC", Path::new(probe).exists(), "");
    let Ok(Response::TrackedList { records, .. }) = c.call(Request::TrackList) else { return r.finish() };
    r.check("cancel stored no record", records.is_empty(), "");
    let _ = std::fs::remove_file(probe);
    // A record that names protected items.
    let rec = |id: &str, name: &str, items: Vec<crate::tracking::TItem>| crate::tracking::TrackedRecord { version: 1, id: id.into(), name: name.into(), installer: "x.exe".into(), started: 1, finished: 2, method: "usn".into(), notes: vec![], link_keys: vec![], items };
    let it = |id: u32, kind: Kind, target: &str| crate::tracking::TItem { id, kind, change: crate::tracking::Change::Created, target: target.into(), value: None, size: 0, mtime: 0, conf: Confidence::High, confirmed: false, why: "x".into(), old: None, new: None };
    let evil = rec("tevil-1", "Evil", vec![it(1, Kind::Dir, "C:\\Windows\\System32"), it(2, Kind::File, "C:\\Windows\\System32\\kernel32.dll"), it(3, Kind::RegKey, "HKLM\\SYSTEM\\CurrentControlSet\\Control"), it(4, Kind::Service, "RpcSs")]);
    r.check("a record is written by the helper's own store", store.save(&evil).is_ok(), "");
    let q = c.call(Request::Quarantine { program: "Evil".into(), restore_point: String::new(), items: vec![], dry_run: false, tracked: Some(TrackedSel { record_id: "tevil-1".into(), item_ids: vec![1, 2, 3, 4], others: vec![] }) });
    r.check("the protection list stops every protected item of a record", Path::new("C:\\Windows\\System32\\kernel32.dll").exists() && key_exists(Hive::Hklm, "SYSTEM\\CurrentControlSet\\Control") && service_exists("RpcSs"), format!("{:?}", q.map(|x| matches!(x, Response::Quarantine { .. }))));
    // Wrong permissions: somebody else may write the record.
    let path = store.dir.join("tevil-1.json");
    let grant = std::process::Command::new("icacls").arg(&path).args(["/grant", "*S-1-1-0:(W)"]).output();
    r.check("test setup: write access granted to Everyone", grant.map(|o| o.status.success()).unwrap_or(false), "");
    r.check("a record that Everyone can write is refused", store.load("tevil-1").is_err() && matches!(c.call(Request::TrackedScan { record_id: "tevil-1".into(), others: vec![] }), Ok(Response::Err { .. })), "");
    let (list, bad) = store.list();
    r.check("it is reported as refused, not listed", list.iter().all(|x| x.id != "tevil-1") && !bad.is_empty(), format!("{:?}", bad));
    // Wrong owner.
    let _ = std::process::Command::new("icacls").arg(&path).args(["/reset"]).output();
    let own = std::process::Command::new("icacls").arg(&path).args(["/setowner", "Guest"]).output();
    r.check("test setup: owner changed to a normal account", own.map(|o| o.status.success()).unwrap_or(false), "");
    r.check("a record owned by a normal account is refused", store.load("tevil-1").is_err(), "");
    let _ = std::process::Command::new("icacls").arg(&path).args(["/setowner", "Administrators"]).output();
    // A tampered file: edited content, then unknown fields and a path with ..
    let _ = std::process::Command::new("icacls").arg(&path).args(["/reset"]).output();
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::write(&path, text.replace("C:\\\\Windows\\\\System32\\\\kernel32.dll", "C:\\\\Portable\\\\..\\\\Windows\\\\System32\\\\kernel32.dll"));
    r.check("a record with a .. path is refused", store.load("tevil-1").is_err(), "");
    let _ = std::fs::write(&path, text.replace("\"version\":1", "\"version\":1,\"run\":\"calc.exe\""));
    r.check("a record with an unknown field is refused", store.load("tevil-1").is_err(), "");
    // The helper creates the folder with the strict permissions.
    r.check("the records folder passes the permission check", store.check_dir().is_ok(), format!("{:?}", store.check_dir()));
    let _ = store.delete("tevil-1");
    r.check("kernel32.dll is still there", Path::new("C:\\Windows\\System32\\kernel32.dll").exists(), "");
    r.finish()
}

/// An interrupted session (the helper's memory is lost): a new helper finishes it from the saved journal positions.
pub fn sc_track_resume() -> Report {
    let mut r = Report::new("track_resume");
    let c1 = Client::local();
    let Some(id) = start(&mut r, &c1, "Interrupted", "setup.exe") else { return r.finish() };
    let dir = "C:\\Portable\\ResumeProbe";
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::write(format!("{}\\a.bin", dir), vec![7u8; 100]);
    std::thread::sleep(std::time::Duration::from_secs(2));
    // "The PC closed": the first helper and its session are gone, the session file stays.
    drop(c1);
    let c2 = Client::local();
    match c2.call(Request::TrackResume { id: id.clone() }) {
        Ok(Response::TrackDraft { items, notes, .. }) => {
            r.check("the unfinished session is found and finished", items.iter().any(|i| i.target.starts_with("C:\\Portable") || i.target.contains("ResumeProbe")), format!("{} items", items.len()));
            r.check("the result says only files could be recovered", notes.iter().any(|n| n.contains("interrupted")), "");
        }
        other => r.check("the unfinished session is found", false, format!("{:?}", other)),
    }
    r.check("a session id that does not exist is refused", matches!(c2.call(Request::TrackResume { id: "t0-none".into() }), Ok(Response::Err { .. })), "");
    let _ = c2.call(Request::TrackCancel { id });
    let _ = std::fs::remove_dir_all("C:\\Portable");
    r.finish()
}
