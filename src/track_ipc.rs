//! The helper side of install tracking: start, finish, save and discard a session, and read the records.
//! The window only ever sends a session id, a record id and item ids; every path and registry value is read
//! by the helper from its own memory or from a record it has checked.

use crate::ipc::{HelperState, Response};
use crate::scan::{Item, Other};
use crate::tracker::{Draft, TrackOpts, Tracker};
use crate::tracking::*;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TrackedSel {
    pub record_id: String,
    pub item_ids: Vec<u32>,
    pub others: Vec<Other>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct SessionFile {
    version: u32,
    id: String,
    name: String,
    installer: String,
    started: u64,
    starts: Vec<(String, u64, i64)>,
}

fn store(st: &HelperState) -> Store {
    st.test_store.clone().unwrap_or_else(Store::system)
}

fn opts(st: &HelperState) -> TrackOpts {
    st.test_opts.clone().unwrap_or_else(TrackOpts::system)
}

impl Store {
    pub(crate) fn write_checked(&self, fname: &str, bytes: &[u8]) -> Result<(), String> {
        self.ensure()?;
        let p = self.dir.join(fname);
        std::fs::write(&p, bytes).map_err(|e| format!("cannot write {}: {}", fname, e))?;
        self.check_acl(&p).inspect_err(|_| {
            let _ = std::fs::remove_file(&p);
        })
    }

    pub(crate) fn read_checked(&self, fname: &str) -> Result<String, String> {
        self.check_dir()?;
        let p = self.dir.join(fname);
        let md = std::fs::symlink_metadata(&p).map_err(|_| "the session file does not exist".to_string())?;
        if !md.is_file() || crate::quarantine::is_reparse(&p) || md.len() > (1 << 20) {
            return Err("the session file is not usable".into());
        }
        self.check_acl(&p)?;
        std::fs::read_to_string(&p).map_err(|e| e.to_string())
    }

    pub(crate) fn remove_file(&self, fname: &str) {
        let p = self.dir.join(fname);
        if std::fs::symlink_metadata(&p).is_ok() && !crate::quarantine::is_reparse(&p) {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn err(m: impl Into<String>) -> Response {
    Response::Err { message: m.into() }
}

fn draft_response(d: &Draft) -> Response {
    Response::TrackDraft { id: d.id.clone(), name: d.name.clone(), method: d.method.clone(), notes: d.notes.clone(), items: d.ui_items(), stats: d.stats.clone() }
}

pub fn start(st: &mut HelperState, name: String, installer: String) -> Response {
    if st.tracker.is_some() {
        return err("a tracking session is already running");
    }
    if st.test_opts.is_none() && !crate::ipc::is_elevated() {
        return err("tracking needs administrator rights (the change journal can only be read by an administrator)");
    }
    let store = store(st);
    if let Err(e) = store.ensure() {
        return err(format!("the records folder cannot be used: {}", e));
    }
    prune_old_sessions(&store);
    let id = format!("t{}-{}", crate::util::now_secs(), crate::util::random_hex(4));
    let tr = match Tracker::start(&id, &name, &installer, opts(st)) {
        Ok(t) => t,
        Err(e) => return err(e),
    };
    let sf = SessionFile { version: 1, id: id.clone(), name, installer, started: tr.started, starts: tr.usn_starts().into_iter().map(|(c, j, s)| (c.to_string(), j, s)).collect() };
    if let Err(e) = store.write_checked(&format!("{}.session", id), &serde_json::to_vec(&sf).unwrap_or_default()) {
        return err(format!("cannot save the session file: {}", e));
    }
    crate::log::info(&format!("tracking started: method {}, baseline {} ms, {} registry keys, {} values", tr.method(), tr.stats.baseline_ms, tr.stats.reg_keys, tr.stats.reg_values));
    let r = Response::TrackStarted { id, method: tr.method().into(), notes: tr.notes.clone(), stats: tr.stats.clone() };
    st.tracker = Some(tr);
    r
}

/// Session files of interrupted sessions that nobody finished within a week are removed.
fn prune_old_sessions(store: &Store) {
    let Ok(rd) = std::fs::read_dir(&store.dir) else { return };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        let old = e.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|d| d.as_secs() > 7 * 86400);
        if n.ends_with(".session") && old {
            store.remove_file(&n);
        }
    }
}

pub fn status(st: &HelperState, id: &str) -> Response {
    match &st.tracker {
        Some(t) if t.id == id => {
            let (files, wrapped) = t.live();
            Response::TrackStatus { files, wrapped }
        }
        _ => err("no such tracking session"),
    }
}

pub fn finish(st: &mut HelperState, id: &str) -> Response {
    let Some(t) = st.tracker.take_if(|t| t.id == id) else { return err("no such tracking session") };
    let d = t.finish();
    crate::log::info(&format!("tracking finished: {} items, {} file changes seen, {} noise, {} ms", d.items.len(), d.stats.fs_seen, d.stats.fs_noise, d.stats.finish_ms));
    let r = draft_response(&d);
    st.drafts.insert(d.id.clone(), d);
    r
}

pub fn save(st: &mut HelperState, id: &str, keep: &[u32], name: &str) -> Response {
    let Some(d) = st.drafts.remove(id) else { return err("no such result to save") };
    let store = store(st);
    let rec = d.into_record(keep, name.trim());
    let rid = rec.id.clone();
    if let Err(e) = store.save(&rec) {
        return err(e);
    }
    store.remove_file(&format!("{}.session", rid));
    crate::log::info(&format!("tracked record saved: {} items", rec.items.len()));
    Response::TrackSaved { record_id: rid }
}

/// Cancel: nothing was changed on the PC; the session and its result are dropped.
pub fn cancel(st: &mut HelperState, id: &str) -> Response {
    if st.tracker.as_ref().is_some_and(|t| t.id == id) {
        if let Some(t) = st.tracker.take() {
            drop(t.finish());
        }
    }
    st.drafts.remove(id);
    store(st).remove_file(&format!("{}.session", id));
    Response::Ok
}

pub fn resume(st: &mut HelperState, id: &str) -> Response {
    let store = store(st);
    let text = match store.read_checked(&format!("{}.session", id)) {
        Ok(t) => t,
        Err(e) => return err(e),
    };
    let Ok(sf) = serde_json::from_str::<SessionFile>(&text) else { return err("the session file is damaged") };
    if sf.id != id || sf.version != 1 || sf.starts.len() > 26 {
        return err("the session file does not match");
    }
    let mut starts = Vec::new();
    for (l, j, s) in &sf.starts {
        let mut it = l.chars();
        match (it.next(), it.next()) {
            (Some(c), None) if c.is_ascii_uppercase() => starts.push((c, *j, *s)),
            _ => return err("the session file is damaged"),
        }
    }
    if !safe_id(&sf.id) || sf.name.len() > 200 || sf.installer.len() > 200 {
        return err("the session file is damaged");
    }
    let t = match Tracker::resume(&sf.id, &sf.name, &sf.installer, sf.started, &starts, opts(st)) {
        Ok(t) => t,
        Err(e) => return err(e),
    };
    let d = t.finish();
    let r = draft_response(&d);
    st.drafts.insert(d.id.clone(), d);
    r
}

pub fn list(st: &HelperState) -> Response {
    let store = store(st);
    // A missing folder is an empty list; a folder that exists but cannot be read is an error the window shows.
    if let Err(e) = std::fs::read_dir(&store.dir) {
        if e.kind() != std::io::ErrorKind::NotFound {
            return err(format!("the records folder cannot be read: {}", e));
        }
    }
    let (records, problems) = store.list();
    Response::TrackedList { records, problems }
}

pub fn scan(st: &HelperState, record_id: &str, others: &[Other]) -> Response {
    match store(st).load(record_id) {
        Ok(r) => {
            let items: Vec<Item> = evaluate(&r, others).into_iter().map(|e| e.item).collect();
            let mut notes = r.notes.clone();
            notes.insert(0, format!("Recorded by tracking ({}).", if r.method == "usn" { "change journal" } else { "snapshot of the key folders" }));
            Response::Scan { result: crate::scan::ScanResult { items, notes } }
        }
        Err(e) => err(e),
    }
}

pub fn forget(st: &HelperState, record_id: &str) -> Response {
    match store(st).delete(record_id) {
        Ok(()) => Response::Ok,
        Err(e) => err(e),
    }
}

/// Applies the chosen items of a record inside a quarantine session. Forgets the record when nothing is left to do.
pub fn apply_selection(st: &HelperState, s: &mut crate::quarantine::Session, sel: &TrackedSel, dry_run: bool) -> Result<Vec<crate::engine::ItemResult>, String> {
    let store = store(st);
    let rec = store.load(&sel.record_id)?;
    let res = apply(s, &rec, &sel.item_ids, &sel.others, dry_run);
    if !dry_run && evaluate(&rec, &sel.others).iter().all(|e| matches!(e.action, Action::Keep(_))) {
        let _ = store.delete(&sel.record_id);
        store.remove_file(&format!("{}.session", sel.record_id));
    }
    Ok(res)
}
