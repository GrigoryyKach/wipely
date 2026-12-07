//! Quarantine: nothing is deleted outright. Files and folders move into
//! `%ProgramData%\Wipely\Quarantine\<session>\files\<n>`, registry keys are exported to `.reg`, and services and tasks
//! are saved with their full configuration. `manifest.json` records everything needed to undo the session.

use crate::protect;
use crate::regfile;
use crate::safefs;
use crate::registry::*;
use crate::scan::Kind;
use crate::util::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Quarantined,
    /// Copied to quarantine; the original is deleted at the next restart.
    PendingReboot,
    /// Some files could not be moved and stayed in place.
    Partial,
    Restored,
    Failed,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FileEntry {
    pub rel: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct QItem {
    pub id: u32,
    pub kind: Kind,
    pub original: String,
    pub value: Option<String>,
    /// Relative to the session folder: the moved tree, the `.reg` file or the saved task XML.
    pub payload: Option<String>,
    pub size: u64,
    pub sha256: String,
    pub attributes: u32,
    pub sddl: Option<String>,
    pub files: Vec<FileEntry>,
    pub status: Status,
    pub note: String,
    pub locked_by: Vec<String>,
    /// Extra saved data (the service configuration as JSON).
    pub extra: Option<String>,
    /// Where the original really was when it was quarantined (links resolved, normalised, lower case). A restore goes
    /// only to this location. Sessions made before version 1.0.0 do not have it; for them the recorded path itself
    /// must be the real location.
    #[serde(default)]
    pub resolved: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Manifest {
    pub version: u32,
    pub id: String,
    pub created: u64,
    pub program: String,
    pub restore_point: String,
    pub reboot_needed: bool,
    pub items: Vec<QItem>,
}

pub struct Session {
    pub dir: PathBuf,
    pub manifest: Manifest,
    /// Why this session must not be used (it was not made by the elevated helper, or it could not be secured). Such a
    /// session is shown as untrusted and is neither restored nor deleted.
    pub untrusted: Option<String>,
}

#[derive(Debug, PartialEq)]
pub enum RestoreError {
    /// The original path exists again; the caller may retry with `overwrite`.
    Exists(String),
    Other(String),
}

impl From<String> for RestoreError {
    fn from(s: String) -> Self {
        RestoreError::Other(s)
    }
}

pub fn hash_file(p: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{:02x}", b)).collect())
}

fn tree_hash(files: &[FileEntry]) -> String {
    let mut sorted: Vec<&FileEntry> = files.iter().collect();
    sorted.sort_by(|a, b| a.rel.cmp(&b.rel));
    let mut h = Sha256::new();
    for f in sorted {
        h.update(format!("{}\0{}\0{}\n", f.rel, f.size, f.sha256).as_bytes());
    }
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

fn attrs(p: &Path) -> u32 {
    use std::os::windows::fs::MetadataExt;
    std::fs::symlink_metadata(p).map(|m| m.file_attributes()).unwrap_or(0)
}

pub fn is_reparse(p: &Path) -> bool {
    attrs(p) & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Lists and hashes every file below `root` (links are neither followed nor counted; their number is returned).
pub fn inventory(root: &Path) -> std::io::Result<(Vec<FileEntry>, u64, usize)> {
    let mut files = Vec::new();
    let mut total = 0u64;
    let mut links = 0usize;
    if root.is_file() {
        let md = std::fs::metadata(root)?;
        files.push(FileEntry { rel: root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), size: md.len(), sha256: hash_file(root)? });
        return Ok((files, md.len(), 0));
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d)? {
            let e = e?;
            let p = e.path();
            if is_reparse(&p) {
                links += 1;
                continue;
            }
            let ft = e.file_type()?;
            if ft.is_dir() {
                stack.push(p);
            } else {
                let md = e.metadata()?;
                let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().to_string();
                files.push(FileEntry { rel, size: md.len(), sha256: hash_file(&p)? });
                total += md.len();
            }
        }
    }
    Ok((files, total, links))
}

pub fn new_session_id() -> String {
    let ts = format_utc(now_secs()).replace(['-', ':'], "").replace(' ', "-");
    format!("{}-{}", ts, random_hex(2))
}

impl Session {
    pub fn create(program: &str) -> std::io::Result<Session> {
        let id = new_session_id();
        crate::secure::ensure_roots().map_err(std::io::Error::other)?;
        let dir = crate::paths::quarantine_dir().join(&id);
        std::fs::create_dir_all(&dir)?;
        let s = Session { dir, manifest: Manifest { version: 1, id, created: now_secs(), program: program.to_string(), restore_point: String::new(), reboot_needed: false, items: Vec::new() }, untrusted: None };
        s.save()?;
        Ok(s)
    }

    /// A session that exists only in memory, for dry runs: nothing is written to disk.
    pub fn dry(program: &str) -> Session {
        Session { dir: PathBuf::from("dry-run"), manifest: Manifest { version: 1, id: "dry-run".into(), created: now_secs(), program: program.to_string(), restore_point: String::new(), reboot_needed: false, items: Vec::new() }, untrusted: None }
    }

    /// A session that may be used: refused when it is not trusted (see `secure`).
    pub fn open(dir: &Path) -> Result<Session, String> {
        Self::open_with(dir, crate::secure::enforce(), &crate::secure::owner_trusted)
    }

    pub fn open_with(dir: &Path, enforced: bool, ok: &dyn Fn(&str) -> bool) -> Result<Session, String> {
        let s = Self::peek_with(dir, enforced, ok)?;
        match s.untrusted {
            Some(why) => Err(untrusted_message(&why)),
            None => Ok(s),
        }
    }

    /// Reads a session and says whether it is trusted, without refusing: the folder and `manifest.json` are opened
    /// without following links and must be owned by Administrators or SYSTEM, and the folder must carry the session's
    /// own id. Nothing is changed.
    pub fn peek(dir: &Path) -> Result<Session, String> {
        Self::peek_with(dir, crate::secure::enforce(), &crate::secure::owner_trusted)
    }

    pub fn peek_with(dir: &Path, enforced: bool, ok: &dyn Fn(&str) -> bool) -> Result<Session, String> {
        let (text, mut untrusted) = if enforced { crate::secure::read_manifest_with(dir, ok)? } else { crate::secure::read_manifest(dir)? };
        let manifest: Manifest = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let name = dir.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        if untrusted.is_none() && enforced {
            if manifest.id != name {
                untrusted = Some("its folder name does not match its manifest".into());
            } else if let Some(why) = crate::secure::bad_session(&name) {
                untrusted = Some(format!("it could not be secured: {}", why));
            }
        }
        Ok(Session { dir: dir.to_path_buf(), manifest, untrusted })
    }

    pub fn save(&self) -> std::io::Result<()> {
        if self.manifest.id == "dry-run" {
            return Ok(());
        }
        let t = serde_json::to_string_pretty(&self.manifest).map_err(std::io::Error::other)?;
        std::fs::write(self.dir.join("manifest.json"), t)
    }

    fn next_id(&self) -> u32 {
        self.manifest.items.iter().map(|i| i.id).max().unwrap_or(0) + 1
    }

    fn push(&mut self, mut item: QItem) -> usize {
        item.id = self.next_id();
        self.manifest.items.push(item);
        let _ = self.save();
        self.manifest.items.len() - 1
    }

    fn blank(kind: Kind, original: &str) -> QItem {
        QItem { id: 0, kind, original: original.to_string(), value: None, payload: None, size: 0, sha256: String::new(), attributes: 0, sddl: None, files: vec![], status: Status::Quarantined, note: String::new(), locked_by: vec![], extra: None, resolved: None }
    }

    /// Moves a file or folder into the session. Returns the index of the manifest item.
    pub fn quarantine_fs(&mut self, kind: Kind, original: &str) -> Result<usize, String> {
        protect::check_path(original).map_err(|e| format!("protected: {}", e))?;
        let src = PathBuf::from(original);
        if !src.exists() {
            return Err("it no longer exists".into());
        }
        if is_reparse(&src) {
            return Err("it is a link; links are never followed or removed".into());
        }
        // The path asked for must be the real location. A link planted between the scan and now would otherwise
        // send the move or the copy to another program's folder, and nothing below could tell.
        let want = protect::norm_lower(original).ok_or("bad path")?;
        let src_exp = safefs::expected_for(&src).ok_or("cannot resolve where it is")?;
        if src_exp != want {
            return Err(format!("a link is in the path (it leads to {}); nothing was moved", src_exp));
        }
        safefs::check_protected(&src_exp).map_err(|e| e.text())?;
        let (files, size, links) = inventory(&src).map_err(|e| format!("cannot read it: {}", e))?;
        let mut item = Self::blank(kind, original);
        item.resolved = Some(src_exp.clone());
        item.size = size;
        item.sha256 = tree_hash(&files);
        item.files = files;
        item.attributes = attrs(&src);
        item.sddl = get_sddl(&src);
        let id = self.next_id();
        let base = src.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "item".into());
        let rel = format!("files\\{}\\{}", id, base);
        let payload = self.dir.join(&rel);
        let dest_dir = payload.parent().unwrap().to_path_buf();
        std::fs::create_dir_all(&dest_dir).map_err(|e| e.to_string())?;
        item.payload = Some(rel);
        // Where the session folder really is, resolved before any object is opened. From the open on, only the
        // handles are trusted.
        let dest_exp = safefs::resolve(&dest_dir).ok_or("cannot resolve the quarantine folder")?;
        let name = payload.file_name().unwrap().to_os_string();
        match safefs::move_into(&src, &src_exp, &dest_dir, &dest_exp, &name, false) {
            Ok(()) => {
                crate::log::info(&format!("quarantined {} -> {}", original, payload.display()));
            }
            Err(safefs::FsErr::Refused(m)) => return Err(m),
            Err(e) => {
                if links > 0 {
                    return Err(format!("it contains links and could not be moved in one piece ({})", e.text()));
                }
                crate::log::info(&format!("move of {} failed ({}), copying instead", original, e.text()));
                self.copy_and_remove(&src, &src_exp, &payload, &mut item)?;
            }
        }
        let idx = self.push(item);
        Ok(idx)
    }

    /// Copy, verify against the inventory, then delete the original; locked files are scheduled for the next restart.
    /// Every read and every delete on the source side goes through a handle checked against `src_exp`.
    fn copy_and_remove(&mut self, src: &Path, src_exp: &str, payload: &Path, item: &mut QItem) -> Result<(), String> {
        let is_file = src.is_file();
        let mut copied: Vec<(PathBuf, String)> = Vec::new();
        let mut failed: Vec<String> = Vec::new();
        if is_file {
            safefs::copy_checked(src, src_exp, payload).map_err(|e| format!("copy failed: {}", e.text()))?;
            if hash_file(payload).map_err(|e| e.to_string())? != item.files[0].sha256 {
                let _ = std::fs::remove_file(payload);
                return Err("the copy did not match the original".into());
            }
            copied.push((src.to_path_buf(), src_exp.to_string()));
        } else {
            std::fs::create_dir_all(payload).map_err(|e| e.to_string())?;
            for f in item.files.clone() {
                let from = src.join(&f.rel);
                let from_exp = safefs::join_expected(src_exp, &f.rel);
                let to = payload.join(&f.rel);
                if let Some(p) = to.parent() {
                    let _ = std::fs::create_dir_all(p);
                }
                match safefs::copy_checked(&from, &from_exp, &to) {
                    Ok(()) => {
                        if hash_file(&to).ok().as_deref() == Some(f.sha256.as_str()) {
                            copied.push((from, from_exp));
                        } else {
                            failed.push(f.rel.clone());
                            let _ = std::fs::remove_file(&to);
                        }
                    }
                    Err(e) => failed.push(format!("{} ({})", f.rel, e.text())),
                }
            }
            // empty directories survive a restore too
            copy_empty_dirs(src, payload);
        }
        let mut pending = false;
        let mut in_use: Vec<String> = Vec::new();
        for (f, exp) in &copied {
            match safefs::delete_checked(f, exp, false) {
                Ok(()) => {}
                Err(safefs::FsErr::Refused(m)) => failed.push(format!("{} ({})", f.display(), m)),
                Err(_) => {
                    let holders = locking_processes(f);
                    for h in &holders {
                        if !item.locked_by.contains(h) {
                            item.locked_by.push(h.clone());
                        }
                    }
                    // Windows would follow this path at the next restart, as SYSTEM. That is acceptable only when
                    // nobody but administrators can replace the file or a folder above it.
                    if safefs::reboot_delete_is_safe(f) && schedule_delete_on_reboot(f) {
                        pending = true;
                    } else {
                        in_use.push(f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default());
                    }
                }
            }
        }
        if !is_file {
            // remove directories deepest-first; at reboot only after their files
            let mut dirs = Vec::new();
            collect_dirs(src, &mut dirs);
            dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
            for d in dirs {
                let rel = d.strip_prefix(src).map(|r| r.to_string_lossy().to_string()).unwrap_or_default();
                let exp = safefs::join_expected(src_exp, &rel);
                if safefs::delete_checked(&d, &exp, true).is_err() && pending && safefs::reboot_delete_is_safe(&d) {
                    schedule_delete_on_reboot(&d);
                }
            }
        }
        if !failed.is_empty() || !in_use.is_empty() {
            item.status = Status::Partial;
            let mut notes = Vec::new();
            if !failed.is_empty() {
                notes.push(format!("{} file(s) could not be copied and stayed in place: {}", failed.len(), failed.iter().take(3).cloned().collect::<Vec<_>>().join(", ")));
            }
            if !in_use.is_empty() {
                notes.push(format!("{} file(s) are in use and stayed in place: {}. Close the program and try again", in_use.len(), in_use.iter().take(3).cloned().collect::<Vec<_>>().join(", ")));
            }
            item.note = notes.join("; ");
            if pending {
                self.manifest.reboot_needed = true;
            }
        } else if pending {
            item.status = Status::PendingReboot;
            item.note = "some files are in use; they will be removed at the next restart".into();
            self.manifest.reboot_needed = true;
        }
        Ok(())
    }

    /// Exports a registry key (with subkeys) to a `.reg` file in the session. The key is not deleted here.
    pub fn save_reg_key(&mut self, full: &str) -> Result<usize, String> {
        protect::check_key(full)?;
        let (hive, sub) = split_key(full).ok_or("bad key")?;
        let dump = regfile::dump_key(hive, &sub).ok_or("the key does not exist")?;
        let id = self.next_id();
        let rel = format!("reg\\{}.reg", id);
        self.write_payload(&rel, &regfile::to_file_bytes(&regfile::to_text(&dump)))?;
        let mut it = Self::blank(Kind::RegKey, full);
        it.payload = Some(rel);
        Ok(self.push(it))
    }

    /// Exports a single value (any type) so that it can be put back.
    pub fn save_reg_value(&mut self, kind: Kind, key: &str, name: &str) -> Result<usize, String> {
        protect::check_value(key, name)?;
        let (hive, sub) = split_key(key).ok_or("bad key")?;
        let k = Key::open(hive, &sub).ok_or("the key does not exist")?;
        let v = k.get(name).ok_or("the value does not exist")?;
        let dump = regfile::KeyDump { path: key.to_string(), values: vec![(name.to_string(), v)], subkeys: vec![] };
        let id = self.next_id();
        let rel = format!("reg\\{}.reg", id);
        self.write_payload(&rel, &regfile::to_file_bytes(&regfile::to_text(&dump)))?;
        let mut it = Self::blank(kind, key);
        it.value = Some(name.to_string());
        it.payload = Some(rel);
        Ok(self.push(it))
    }

    /// Stores a saved definition (a task's XML, a service's `.reg`) and returns its item index.
    pub fn save_blob(&mut self, kind: Kind, original: &str, rel_dir: &str, ext: &str, bytes: &[u8], extra: Option<String>) -> Result<usize, String> {
        let id = self.next_id();
        let rel = format!("{}\\{}.{}", rel_dir, id, ext);
        self.write_payload(&rel, bytes)?;
        let mut it = Self::blank(kind, original);
        it.payload = Some(rel);
        it.extra = extra;
        Ok(self.push(it))
    }

    fn write_payload(&self, rel: &str, bytes: &[u8]) -> Result<(), String> {
        let p = self.dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).map_err(|e| e.to_string())?;
        std::fs::write(&p, bytes).map_err(|e| e.to_string())
    }

    pub fn set_status(&mut self, idx: usize, status: Status, note: &str) {
        self.manifest.items[idx].status = status;
        if !note.is_empty() {
            self.manifest.items[idx].note = note.to_string();
        }
        let _ = self.save();
    }

    pub fn payload_path(&self, item: &QItem) -> Option<PathBuf> {
        item.payload.as_ref().map(|r| self.dir.join(r))
    }

    /// Restores one item that the quarantine itself can handle (files, folders, registry). Services and tasks are
    /// handled by the engine, which calls this for their registry part.
    pub fn restore_fs_or_reg(&mut self, idx: usize, overwrite: bool) -> Result<(), RestoreError> {
        let item = self.manifest.items[idx].clone();
        match item.kind {
            Kind::Dir | Kind::File | Kind::Shortcut => {
                protect::check_path(&item.original).map_err(|e| RestoreError::Other(format!("protected: {}", e)))?;
                let payload = self.payload_path(&item).ok_or_else(|| RestoreError::Other("nothing was saved for it".into()))?;
                if !payload.exists() {
                    return Err(RestoreError::Other("the saved copy is missing".into()));
                }
                let target = PathBuf::from(&item.original);
                let other = |e: String| RestoreError::Other(e);
                let tname = target.file_name().ok_or_else(|| other("bad target".into()))?.to_os_string();
                // The only place this item may go back to: where it really was when it was quarantined. For a session
                // from before 1.0.0 that is the recorded path itself, so the path must not lead anywhere else now.
                let lexical = protect::norm_lower(&item.original).ok_or_else(|| other("bad target".into()))?;
                let texp = item.resolved.clone().unwrap_or_else(|| lexical.clone());
                if texp != lexical {
                    return Err(other("the original location is recorded under a link; it is not restored automatically".into()));
                }
                let parent = target.parent().ok_or_else(|| other("bad target".into()))?.to_path_buf();
                let parent_exp = texp.rsplit_once('\\').map(|(p, _)| p.to_string()).ok_or_else(|| other("bad target".into()))?;
                safefs::check_protected(&texp).map_err(|e| other(e.text()))?;
                if is_reparse(&target) {
                    return Err(other("a link is in the way at the original location".into()));
                }
                // Level by level, every folder must be exactly where it was; a link planted in its place refuses the
                // restore before anything is created or written. The saved copy stays where it is.
                let moved = |e: safefs::FsErr| match e {
                    safefs::FsErr::Refused(m) => other(format!("the original folder is not where it was ({}); the saved copy was kept", m)),
                    e => other(e.text()),
                };
                safefs::ensure_dirs_checked(&parent, &parent_exp).map_err(moved)?;
                let mut replace = false;
                if target.exists() {
                    if !overwrite {
                        return Err(RestoreError::Exists(item.original.clone()));
                    }
                    if target.is_dir() {
                        // Merge: existing files are replaced by the saved ones.
                        merge_tree(&payload, &target, &texp)?;
                        let _ = std::fs::remove_dir_all(&payload);
                        return self.finish_restore(idx, &item, &target, &texp);
                    }
                    replace = true;
                }
                let pexp = safefs::expected_for(&payload).ok_or_else(|| other("cannot resolve the saved copy".into()))?;
                let sess_exp = safefs::resolve(&self.dir).ok_or_else(|| other("cannot resolve the quarantine folder".into()))?;
                if !protect::is_inside(&pexp, &sess_exp) {
                    return Err(other("the saved copy is outside the session folder".into()));
                }
                match safefs::move_into(&payload, &pexp, &parent, &parent_exp, &tname, replace) {
                    Ok(()) => {}
                    Err(safefs::FsErr::Refused(m)) => return Err(other(format!("the original folder is not where it was ({}); the saved copy was kept", m))),
                    Err(e) => {
                        crate::log::info(&format!("restore by move failed ({}), copying instead", e.text()));
                        merge_tree(&payload, &target, &texp)?;
                        let _ = if payload.is_dir() { std::fs::remove_dir_all(&payload) } else { std::fs::remove_file(&payload) };
                    }
                }
                self.finish_restore(idx, &item, &target, &texp)
            }
            Kind::RegKey | Kind::RegValue | Kind::SharedDll => {
                let payload = self.payload_path(&item).ok_or_else(|| RestoreError::Other("nothing was saved for it".into()))?;
                let bytes = std::fs::read(&payload).map_err(|e| RestoreError::Other(e.to_string()))?;
                regfile::import_text_checked(&regfile::text_from_bytes(&bytes), item.kind != Kind::RegKey).map_err(RestoreError::Other)?;
                self.set_status(idx, Status::Restored, "");
                Ok(())
            }
            _ => Err(RestoreError::Other("handled by the engine".into())),
        }
    }

    /// `texp` is the location verified for this restore; it is the only one used here, never a fresh resolution.
    fn finish_restore(&mut self, idx: usize, item: &QItem, target: &Path, texp: &str) -> Result<(), RestoreError> {
        safefs::hook("after_restore_move");
        // Verify the restored files against the manifest, reading through verified handles.
        let is_dir = std::fs::symlink_metadata(target).map(|m| m.is_dir()).unwrap_or(false);
        for f in &item.files {
            let (p, exp) = if is_dir { (target.join(&f.rel), safefs::join_expected(texp, &f.rel)) } else { (target.to_path_buf(), texp.to_string()) };
            match safefs::hash_checked(&p, &exp) {
                Ok(h) if h == f.sha256 => {}
                _ => return Err(RestoreError::Other(format!("{} did not verify after the restore", f.rel))),
            }
        }
        if let Some(s) = &item.sddl {
            let _ = safefs::set_dacl_checked(target, texp, s);
        }
        self.set_status(idx, Status::Restored, "");
        Ok(())
    }

    pub fn total_size(&self) -> u64 {
        self.manifest.items.iter().map(|i| i.size).sum()
    }
}

fn copy_empty_dirs(src: &Path, dst: &Path) {
    let mut dirs = Vec::new();
    collect_dirs(src, &mut dirs);
    for d in dirs {
        if let Ok(rel) = d.strip_prefix(src) {
            let _ = std::fs::create_dir_all(dst.join(rel));
        }
    }
}

fn collect_dirs(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(root) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if e.file_type().map(|t| t.is_dir()).unwrap_or(false) && !is_reparse(&p) {
            collect_dirs(&p, out);
            out.push(p);
        }
    }
    out.push(root.to_path_buf());
}

/// Copies the saved tree over `to`. Every folder is checked by handle against `expected` before anything goes into it,
/// and every file is created, checked and only then written (see `safefs::write_checked`).
fn merge_tree(from: &Path, to: &Path, expected: &str) -> Result<(), RestoreError> {
    let map = |e: std::io::Error| RestoreError::Other(e.to_string());
    let chk = |e: safefs::FsErr| RestoreError::Other(e.text());
    if from.is_file() {
        if let Some(p) = to.parent() {
            std::fs::create_dir_all(p).map_err(map)?;
        }
        return safefs::write_checked(from, to, expected).map_err(chk);
    }
    if to.exists() && is_reparse(to) {
        return Err(RestoreError::Other("a link is in the way".into()));
    }
    std::fs::create_dir_all(to).map_err(map)?;
    safefs::check_dir(to, expected).map_err(chk)?;
    for e in std::fs::read_dir(from).map_err(map)? {
        let e = e.map_err(map)?;
        let name = e.file_name();
        merge_tree(&e.path(), &to.join(&name), &safefs::join_expected(expected, &name.to_string_lossy()))?;
    }
    Ok(())
}

/// The text a refusal about an untrusted session carries.
pub fn untrusted_message(why: &str) -> String {
    format!("this saved session is not trusted ({}); it was not restored and not deleted", why)
}

// ───────────────────────── sessions on disk ─────────────────────────

pub fn list_sessions() -> Vec<Session> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(crate::paths::quarantine_dir()) {
        for e in rd.flatten() {
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                if let Ok(s) = Session::peek(&e.path()) {
                    out.push(s);
                }
            }
        }
    }
    out.sort_by(|a, b| b.manifest.created.cmp(&a.manifest.created));
    out
}

/// Deletes a whole session permanently.
pub fn delete_session(id: &str) -> Result<(), String> {
    if id.is_empty() || id.contains(['\\', '/', '.']) {
        return Err("bad session id".into());
    }
    delete_dir(&crate::paths::quarantine_dir().join(id), crate::secure::enforce(), &crate::secure::owner_trusted)
}

/// Deletes a session folder, unless the session is not trusted or cannot even be read as a session folder.
fn delete_dir(dir: &Path, enforced: bool, ok: &dyn Fn(&str) -> bool) -> Result<(), String> {
    if !dir.join("manifest.json").exists() {
        return Err("no such session".into());
    }
    match Session::peek_with(dir, enforced, ok) {
        Ok(s) => {
            if let Some(why) = s.untrusted {
                return Err(untrusted_message(&why));
            }
        }
        // An unreadable manifest of a folder that is the helper's own is still deleted, as before; one that cannot be
        // trusted is not.
        Err(_) => match if enforced { crate::secure::read_manifest_with(dir, ok) } else { crate::secure::read_manifest(dir) } {
            Ok((_, None)) => {}
            Ok((_, Some(why))) | Err(why) => return Err(untrusted_message(&why)),
        },
    }
    std::fs::remove_dir_all(dir).map_err(|e| e.to_string())
}

pub fn quarantine_size() -> u64 {
    crate::programs::dir_size(&crate::paths::quarantine_dir(), 2_000_000)
}

/// Removes sessions older than `days` (0 means keep forever). Returns how many were removed.
pub fn purge_old(days: u32) -> usize {
    if days == 0 {
        return 0;
    }
    let limit = now_secs().saturating_sub(days as u64 * 86400);
    let mut n = 0;
    for s in list_sessions() {
        if s.manifest.created < limit && !s.manifest.items.iter().any(|i| i.status == Status::PendingReboot) && delete_session(&s.manifest.id).is_ok() {
            n += 1;
        }
    }
    n
}

// ───────────────────────── Win32 helpers ─────────────────────────

pub fn schedule_delete_on_reboot(p: &Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
    unsafe { MoveFileExW(wide_path(p).as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) != 0 }
}

/// Names of the processes that hold `path` open, through the Restart Manager.
pub fn locking_processes(path: &Path) -> Vec<String> {
    use windows_sys::Win32::System::RestartManager::*;
    let mut out = Vec::new();
    unsafe {
        let mut session = 0u32;
        let mut key = [0u16; 33];
        if RmStartSession(&mut session, 0, key.as_mut_ptr()) != 0 {
            return out;
        }
        let w = wide_path(path);
        let files = [w.as_ptr()];
        if RmRegisterResources(session, 1, files.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null()) == 0 {
            let mut needed = 0u32;
            let mut have = 0u32;
            let mut reasons = 0u32;
            let r = RmGetList(session, &mut needed, &mut have, std::ptr::null_mut(), &mut reasons);
            if (r == 234 || r == 0) && needed > 0 {
                let mut infos: Vec<RM_PROCESS_INFO> = vec![std::mem::zeroed(); needed as usize];
                have = needed;
                if RmGetList(session, &mut needed, &mut have, infos.as_mut_ptr(), &mut reasons) == 0 {
                    for i in infos.iter().take(have as usize) {
                        out.push(from_wide(&i.strAppName));
                    }
                }
            }
        }
        RmEndSession(session);
    }
    out
}

pub(crate) fn get_sddl(p: &Path) -> Option<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::*;
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION};
    unsafe {
        let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
        let r = GetNamedSecurityInfoW(wide_path(p).as_ptr(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut sd);
        if r != 0 || sd.is_null() {
            return None;
        }
        let mut s: *mut u16 = std::ptr::null_mut();
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION, &mut s, std::ptr::null_mut());
        let res = if ok != 0 && !s.is_null() {
            let mut len = 0;
            while *s.add(len) != 0 {
                len += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(s, len)))
        } else {
            None
        };
        if !s.is_null() {
            LocalFree(s as _);
        }
        LocalFree(sd as _);
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    fn temp_root(tag: &str) -> PathBuf {
        crate::paths::test_init();
        let d = std::env::temp_dir().join(format!("wipely-q-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // the real (long-name) form: quarantine refuses a path that is not its own real location
        let c = std::fs::canonicalize(&d).unwrap();
        PathBuf::from(c.to_string_lossy().trim_start_matches("\\\\?\\"))
    }

    #[test]
    fn manifest_round_trip() {
        let m = Manifest {
            version: 1,
            id: "20260101-000000-abcd".into(),
            created: 1234,
            program: "Prog".into(),
            restore_point: "created".into(),
            reboot_needed: true,
            items: vec![QItem {
                id: 1,
                kind: Kind::Dir,
                original: "C:\\x".into(),
                value: Some("v".into()),
                payload: Some("files\\1\\x".into()),
                size: 99,
                sha256: "ab".into(),
                attributes: 16,
                sddl: Some("O:BAD:".into()),
                files: vec![FileEntry { rel: "a.txt".into(), size: 3, sha256: "cd".into() }],
                status: Status::PendingReboot,
                note: "n".into(),
                locked_by: vec!["proc.exe".into()],
                extra: Some("{}".into()),
                resolved: None,
            }],
        };
        let t = serde_json::to_string_pretty(&m).unwrap();
        let back: Manifest = serde_json::from_str(&t).unwrap();
        assert_eq!(back.items[0].files, m.items[0].files);
        assert_eq!(back.items[0].status, Status::PendingReboot);
        assert_eq!(back.id, m.id);
        assert!(back.reboot_needed);
    }

    #[test]
    fn inventory_and_tree_hash_are_stable() {
        let d = temp_root("inv");
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("a.txt"), b"hello").unwrap();
        std::fs::write(d.join("sub").join("b.bin"), [1u8, 2, 3]).unwrap();
        let (f1, size, links) = inventory(&d).unwrap();
        let (f2, _, _) = inventory(&d).unwrap();
        assert_eq!(size, 8);
        assert_eq!(links, 0);
        assert_eq!(tree_hash(&f1), tree_hash(&f2));
        assert_eq!(f1.len(), 2);
        assert_eq!(hash_file(&d.join("a.txt")).unwrap(), "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn quarantine_and_restore_round_trip() {
        let root = temp_root("rt");
        // The data dir must not be inside a protected tree for this test, so point it at the temp root.
        crate::paths::test_init();
        let src = root.join("Vendor Folder");
        std::fs::create_dir_all(src.join("inner")).unwrap();
        std::fs::write(src.join("one.dat"), vec![7u8; 5000]).unwrap();
        std::fs::write(src.join("inner").join("two.txt"), b"two").unwrap();
        let before = inventory(&src).unwrap().0;
        let mut s = Session::create("Test").unwrap();
        let idx = s.quarantine_fs(Kind::Dir, &src.to_string_lossy()).unwrap();
        assert!(!src.exists(), "the original is gone");
        assert_eq!(s.manifest.items[idx].status, Status::Quarantined);
        // Restoring to a path that exists again asks first.
        std::fs::create_dir_all(&src).unwrap();
        assert!(matches!(s.restore_fs_or_reg(idx, false), Err(RestoreError::Exists(_))));
        std::fs::remove_dir_all(&src).unwrap();
        s.restore_fs_or_reg(idx, false).unwrap();
        let after = inventory(&src).unwrap().0;
        let mut a = before.clone();
        let mut b = after.clone();
        a.sort_by(|x, y| x.rel.cmp(&y.rel));
        b.sort_by(|x, y| x.rel.cmp(&y.rel));
        assert_eq!(a, b, "same files, same hashes");
        assert_eq!(s.manifest.items[idx].status, Status::Restored);
        // The session reloads from disk.
        let again = Session::open(&s.dir).unwrap();
        assert_eq!(again.manifest.items.len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn protected_paths_are_refused() {
        let root = temp_root("prot");
        crate::paths::test_init();
        let mut s = Session::create("Test").unwrap();
        assert!(s.quarantine_fs(Kind::Dir, "C:\\Windows\\System32").is_err());
        assert!(s.quarantine_fs(Kind::File, "C:\\Windows\\notepad.exe").is_err());
        assert!(s.save_reg_key("HKLM\\SOFTWARE\\Microsoft").is_err());
        assert!(s.manifest.items.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn session_ids_look_right() {
        let id = new_session_id();
        assert_eq!(id.len(), "20260101-000000-abcd".len());
        assert!(delete_session("..\\x").is_err());
        assert!(delete_session("").is_err());
    }

    // ---- handle-based move and restore (junction swaps, in use, old sessions) ----

    fn mkjunction(link: &Path, target: &Path) {
        let out = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(target).output().unwrap();
        assert!(out.status.success(), "mklink failed: {}", String::from_utf8_lossy(&out.stdout));
    }

    /// Swaps `parent` for a junction to `evil` (the real folder is renamed aside), once, at the first hook call.
    fn swap_once(parent: PathBuf, evil: PathBuf, stage: &'static str) -> Box<dyn Fn(&str)> {
        let done = std::cell::Cell::new(false);
        Box::new(move |s| {
            if s == stage && !done.get() {
                done.set(true);
                let aside = parent.with_file_name(format!("{}_aside", parent.file_name().unwrap().to_string_lossy()));
                std::fs::rename(&parent, &aside).unwrap();
                mkjunction(&parent, &evil);
            }
        })
    }

    fn victim_dir(root: &Path, name: &str) -> PathBuf {
        let v = root.join(name);
        std::fs::create_dir_all(v.join("prog")).unwrap();
        std::fs::write(v.join("prog").join("precious.dat"), b"do not touch").unwrap();
        v
    }

    #[test]
    fn move_refuses_a_parent_swapped_for_a_junction() {
        let root = temp_root("swapmove");
        let parent = root.join("apps");
        std::fs::create_dir_all(parent.join("prog")).unwrap();
        std::fs::write(parent.join("prog").join("a.txt"), b"mine").unwrap();
        let evil = victim_dir(&root, "evil");
        let mut s = Session::create("Test").unwrap();
        safefs::set_hook(Some(swap_once(parent.clone(), evil.clone(), "before_open")));
        let r = s.quarantine_fs(Kind::Dir, &parent.join("prog").to_string_lossy());
        safefs::set_hook(None);
        assert!(r.is_err(), "the swap must be refused: {:?}", r);
        assert!(evil.join("prog").join("precious.dat").exists(), "the folder behind the junction is untouched");
        assert!(root.join("apps_aside").join("prog").join("a.txt").exists());
        assert!(s.manifest.items.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn move_refuses_a_junction_already_in_the_path_to_a_protected_place() {
        let root = temp_root("jprot");
        let link = root.join("link");
        mkjunction(&link, Path::new("C:\\Windows"));
        let mut s = Session::create("Test").unwrap();
        assert!(s.quarantine_fs(Kind::Dir, &link.join("System32").to_string_lossy()).is_err());
        assert!(Path::new("C:\\Windows\\System32").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cross_volume_copy_path_refuses_a_swapped_parent_and_deletes_nothing_behind_it() {
        let root = temp_root("swapcopy");
        let parent = root.join("apps");
        std::fs::create_dir_all(parent.join("prog")).unwrap();
        std::fs::write(parent.join("prog").join("a.txt"), b"mine").unwrap();
        let evil = victim_dir(&root, "evil");
        std::fs::write(evil.join("prog").join("a.txt"), b"mine").unwrap(); // same name and content: only the handle check can tell
        let src = parent.join("prog");
        let (files, size, _) = inventory(&src).unwrap();
        let mut s = Session::create("Test").unwrap();
        let mut item = Session::blank(Kind::Dir, &src.to_string_lossy());
        item.size = size;
        item.files = files;
        let exp = safefs::expected_for(&src).unwrap();
        let payload = s.dir.join("files\\1\\prog");
        std::fs::create_dir_all(payload.parent().unwrap()).unwrap();
        safefs::set_hook(Some(swap_once(parent.clone(), evil.clone(), "before_open")));
        s.copy_and_remove(&src, &exp, &payload, &mut item).unwrap();
        safefs::set_hook(None);
        assert_eq!(item.status, Status::Partial, "{}", item.note);
        assert!(evil.join("prog").join("a.txt").exists(), "nothing behind the junction was read into the quarantine or deleted");
        assert!(evil.join("prog").join("precious.dat").exists());
        assert!(root.join("apps_aside").join("prog").join("a.txt").exists(), "the real original stayed in place");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cross_volume_copy_path_works_when_nothing_changes() {
        let root = temp_root("copyok");
        let src = root.join("Vendor");
        std::fs::create_dir_all(src.join("empty")).unwrap();
        std::fs::create_dir_all(src.join("d")).unwrap();
        std::fs::write(src.join("d").join("x.bin"), vec![3u8; 70_000]).unwrap();
        std::fs::write(src.join("y.txt"), b"y").unwrap();
        let before = inventory(&src).unwrap().0;
        let mut s = Session::create("Test").unwrap();
        let mut item = Session::blank(Kind::Dir, &src.to_string_lossy());
        item.files = before.clone();
        let exp = safefs::expected_for(&src).unwrap();
        let payload = s.dir.join("files\\1\\Vendor");
        std::fs::create_dir_all(payload.parent().unwrap()).unwrap();
        s.copy_and_remove(&src, &exp, &payload, &mut item).unwrap();
        assert_eq!(item.status, Status::Quarantined, "{}", item.note);
        assert!(!src.exists(), "the original is gone, empty folders included");
        let mut a = before;
        let mut b = inventory(&payload).unwrap().0;
        a.sort_by(|x, y| x.rel.cmp(&y.rel));
        b.sort_by(|x, y| x.rel.cmp(&y.rel));
        assert_eq!(a, b);
        assert!(payload.join("empty").is_dir());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_file_that_is_open_without_sharing_is_not_moved_or_deleted() {
        let root = temp_root("inuse");
        let f = root.join("busy.dll");
        std::fs::write(&f, b"x").unwrap();
        let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(&f).unwrap();
        let dest = root.join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        let fe = safefs::expected_for(&f).unwrap();
        let de = safefs::resolve(&dest).unwrap();
        let r = safefs::move_into(&f, &fe, &dest, &de, std::ffi::OsStr::new("busy.dll"), false);
        assert!(matches!(r, Err(safefs::FsErr::Io(_))), "{:?}", r);
        assert!(f.exists() && !dest.join("busy.dll").exists());
        assert!(matches!(safefs::delete_checked(&f, &fe, false), Err(safefs::FsErr::Io(_))));
        assert!(f.exists());
        drop(held);
        safefs::move_into(&f, &fe, &dest, &de, std::ffi::OsStr::new("busy.dll"), false).unwrap();
        assert!(dest.join("busy.dll").exists() && !f.exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn quarantined_one(root: &Path) -> (Session, usize, PathBuf) {
        let target_parent = root.join("Apps");
        let src = target_parent.join("Vendor");
        std::fs::create_dir_all(src.join("inner")).unwrap();
        std::fs::write(src.join("one.dat"), vec![7u8; 3000]).unwrap();
        std::fs::write(src.join("inner").join("two.txt"), b"two").unwrap();
        let mut s = Session::create("Test").unwrap();
        let idx = s.quarantine_fs(Kind::Dir, &src.to_string_lossy()).unwrap();
        (s, idx, src)
    }

    #[test]
    fn restore_refuses_a_target_parent_swapped_for_a_junction() {
        let root = temp_root("swaprestore");
        let (mut s, idx, src) = quarantined_one(&root);
        let parent = src.parent().unwrap().to_path_buf();
        let evil = victim_dir(&root, "evil");
        safefs::set_hook(Some(swap_once(parent.clone(), evil.clone(), "before_open")));
        let r = s.restore_fs_or_reg(idx, false);
        safefs::set_hook(None);
        assert!(matches!(r, Err(RestoreError::Other(_))), "{:?}", r);
        assert!(root.join("Apps_aside").exists(), "the swap really happened");
        assert!(!evil.join("Vendor").exists(), "nothing was put behind the junction");
        assert!(evil.join("prog").join("precious.dat").exists());
        assert_eq!(s.manifest.items[idx].status, Status::Quarantined);
        assert!(s.payload_path(&s.manifest.items[idx]).unwrap().exists(), "the saved copy is still there");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn restore_merge_refuses_a_swapped_folder_and_leaves_no_stray_file() {
        let root = temp_root("swapmerge");
        let (mut s, idx, src) = quarantined_one(&root);
        // The original location exists again, with the same sub folder; restoring with overwrite merges.
        std::fs::create_dir_all(src.join("inner")).unwrap();
        let evil = root.join("evil");
        std::fs::create_dir_all(&evil).unwrap();
        safefs::set_hook(Some(swap_once(src.join("inner"), evil.clone(), "before_open")));
        let r = s.restore_fs_or_reg(idx, true);
        safefs::set_hook(None);
        assert!(r.is_err(), "{:?}", r);
        assert!(src.join("inner_aside").exists(), "the swap really happened");
        assert_eq!(std::fs::read_dir(&evil).unwrap().count(), 0, "no file was created behind the junction");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn restore_with_a_link_in_the_way_is_refused() {
        let root = temp_root("linkway");
        let (mut s, idx, src) = quarantined_one(&root);
        let evil = victim_dir(&root, "evil");
        mkjunction(&src, &evil);
        let r = s.restore_fs_or_reg(idx, true);
        assert!(r.is_err());
        assert!(evil.join("prog").join("precious.dat").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sessions_made_by_older_versions_still_restore() {
        // A session folder as 0.1.x to 0.3.x wrote it: the payload moved with a plain rename, the manifest in the
        // same version-1 layout, a DACL recorded for the folder. The fixture is built here, never read from the
        // user's quarantine.
        let root = temp_root("oldsession");
        crate::paths::test_init();
        let original = root.join("OldApp");
        let sess_dir = crate::paths::quarantine_dir().join("20260101-000000-f1x7");
        let _ = std::fs::remove_dir_all(&sess_dir);
        std::fs::create_dir_all(sess_dir.join("files\\1\\OldApp\\sub")).unwrap();
        std::fs::write(sess_dir.join("files\\1\\OldApp\\app.exe"), b"MZ-old").unwrap();
        std::fs::write(sess_dir.join("files\\1\\OldApp\\sub\\data.bin"), b"data").unwrap();
        let h = |b: &[u8]| {
            let mut x = Sha256::new();
            x.update(b);
            x.finalize().iter().map(|b| format!("{:02x}", b)).collect::<String>()
        };
        let orig = original.to_string_lossy().replace('\\', "\\\\");
        let json = format!(
            r#"{{
  "version": 1, "id": "20260101-000000-f1x7", "created": 1767225600, "program": "OldApp", "restore_point": "created", "reboot_needed": false,
  "items": [ {{ "id": 1, "kind": "Dir", "original": "{orig}", "value": null, "payload": "files\\1\\OldApp", "size": 10, "sha256": "",
    "attributes": 16, "sddl": "D:(A;OICI;FA;;;WD)",
    "files": [ {{ "rel": "app.exe", "size": 6, "sha256": "{a}" }}, {{ "rel": "sub\\data.bin", "size": 4, "sha256": "{b}" }} ],
    "status": "Quarantined", "note": "", "locked_by": [], "extra": null }} ] }}"#,
            orig = orig,
            a = h(b"MZ-old"),
            b = h(b"data")
        );
        std::fs::write(sess_dir.join("manifest.json"), json).unwrap();
        let mut s = Session::open(&sess_dir).unwrap();
        s.restore_fs_or_reg(0, false).unwrap();
        assert_eq!(std::fs::read(original.join("app.exe")).unwrap(), b"MZ-old");
        assert_eq!(std::fs::read(original.join("sub").join("data.bin")).unwrap(), b"data");
        assert_eq!(s.manifest.items[0].status, Status::Restored);
        let _ = std::fs::remove_dir_all(&sess_dir);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn restore_refuses_a_junction_planted_after_the_quarantine() {
        for old_format in [false, true] {
            let root = temp_root(if old_format { "plantold" } else { "plantnew" });
            let (mut s, idx, src) = quarantined_one(&root);
            if old_format {
                s.manifest.items[idx].resolved = None; // a session written by 0.1.x to 0.3.x
            } else {
                assert!(s.manifest.items[idx].resolved.is_some());
            }
            let parent = src.parent().unwrap().to_path_buf();
            let other = victim_dir(&root, "OtherApp");
            std::fs::remove_dir_all(&parent).unwrap();
            mkjunction(&parent, &other);
            let r = s.restore_fs_or_reg(idx, false);
            assert!(matches!(r, Err(RestoreError::Other(_))), "{:?}", r);
            assert!(!other.join("Vendor").exists(), "nothing was put into the other folder");
            assert!(other.join("prog").join("precious.dat").exists());
            assert_eq!(s.manifest.items[idx].status, Status::Quarantined);
            assert!(s.payload_path(&s.manifest.items[idx]).unwrap().exists(), "the saved copy is kept");
            // The same restore works once the link is gone.
            std::fs::remove_dir(&parent).unwrap();
            s.restore_fs_or_reg(idx, false).unwrap();
            assert!(src.join("one.dat").exists());
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn restore_refuses_a_link_in_a_missing_ancestor_chain() {
        let root = temp_root("plantdeep");
        let (mut s, idx, src) = quarantined_one(&root);
        // The folder the item came from is gone and its grandparent is now a junction.
        let grand = src.parent().unwrap().to_path_buf();
        let other = victim_dir(&root, "OtherApp");
        std::fs::remove_dir_all(&grand).unwrap();
        mkjunction(&grand, &other);
        let r = s.restore_fs_or_reg(idx, false);
        assert!(r.is_err());
        assert!(!other.join("Vendor").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn quarantine_refuses_a_junction_planted_before_the_move() {
        let root = temp_root("plantin");
        let other = victim_dir(&root, "OtherApp");
        std::fs::create_dir_all(other.join("Vendor")).unwrap();
        std::fs::write(other.join("Vendor").join("keep.txt"), b"keep").unwrap();
        let link = root.join("apps");
        mkjunction(&link, &other);
        let mut s = Session::create("Test").unwrap();
        // The scan saw root\apps\Vendor; now apps is a link to another program's folder.
        let r = s.quarantine_fs(Kind::Dir, &link.join("Vendor").to_string_lossy());
        assert!(r.as_ref().err().is_some_and(|e| e.contains("link")), "{:?}", r);
        assert!(other.join("Vendor").join("keep.txt").exists());
        assert!(s.manifest.items.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_dacl_step_uses_the_location_verified_for_the_restore() {
        let root = temp_root("daclswap");
        let (mut s, idx, src) = quarantined_one(&root);
        s.manifest.items[idx].sddl = Some("D:(A;OICI;FA;;;WD)".into());
        let parent = src.parent().unwrap().to_path_buf();
        // Behind the junction: a folder with the same name and the same files (so only the location can tell).
        let evil = root.join("evil");
        std::fs::create_dir_all(evil.join("Vendor").join("inner")).unwrap();
        std::fs::write(evil.join("Vendor").join("one.dat"), vec![7u8; 3000]).unwrap();
        std::fs::write(evil.join("Vendor").join("inner").join("two.txt"), b"two").unwrap();
        let before = get_sddl(&evil.join("Vendor"));
        safefs::set_hook(Some(swap_once(parent.clone(), evil.clone(), "after_restore_move")));
        let r = s.restore_fs_or_reg(idx, false);
        safefs::set_hook(None);
        assert!(r.is_err(), "{:?}", r);
        assert!(root.join("Apps_aside").exists(), "the swap really happened");
        assert_eq!(get_sddl(&evil.join("Vendor")), before, "the other object's permissions were not changed");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn reboot_delete_is_only_for_admin_only_places() {
        let root = temp_root("reboot");
        let f = root.join("locked.dll");
        std::fs::write(&f, b"x").unwrap();
        assert!(!safefs::reboot_delete_is_safe(&f), "a file in a folder the user owns must not be scheduled");
        assert!(!safefs::reboot_delete_is_safe(&root));
        let missing = root.join("nope.dll");
        assert!(!safefs::reboot_delete_is_safe(&missing));
        let np = Path::new("C:\\Windows\\System32\\notepad.exe");
        if np.exists() {
            assert!(safefs::reboot_delete_is_safe(np), "a file under System32 is admin-only");
        }
        // a junction in the chain is never safe, wherever it leads
        let link = root.join("lnk");
        mkjunction(&link, Path::new("C:\\Windows\\System32"));
        assert!(!safefs::reboot_delete_is_safe(&link.join("notepad.exe")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_hard_linked_destination_is_not_overwritten() {
        let root = temp_root("hardlink");
        let a = root.join("a.txt");
        let b = root.join("b.txt");
        std::fs::write(&a, b"original").unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        let src = root.join("saved.txt");
        std::fs::write(&src, b"saved copy").unwrap();
        let exp = safefs::expected_for(&a).unwrap();
        let r = safefs::write_checked(&src, &a, &exp);
        assert!(matches!(r, Err(safefs::FsErr::Refused(_))), "{:?}", r);
        assert_eq!(std::fs::read(&b).unwrap(), b"original");
        // alone, it is replaced
        std::fs::remove_file(&b).unwrap();
        safefs::write_checked(&src, &a, &exp).unwrap();
        assert_eq!(std::fs::read(&a).unwrap(), b"saved copy");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A session folder with a manifest, made by the account running the test.
    fn session_dir(tag: &str, id: &str, manifest_id: &str) -> PathBuf {
        let d = temp_root(tag).join(id);
        std::fs::create_dir_all(&d).unwrap();
        let m = Manifest { version: 1, id: manifest_id.into(), created: 5, program: "P".into(), restore_point: String::new(), reboot_needed: false, items: vec![] };
        std::fs::write(d.join("manifest.json"), serde_json::to_string(&m).unwrap()).unwrap();
        d
    }

    fn me(dir: &Path) -> String {
        crate::secure::owner_of(&std::fs::File::open(dir.join("manifest.json")).unwrap()).unwrap()
    }

    #[test]
    fn a_session_the_helper_did_not_make_is_untrusted_and_cannot_be_opened_or_deleted() {
        let d = session_dir("untrusted", "20260101-000000-aaaa", "20260101-000000-aaaa");
        let mine = me(&d);
        // The owner counts: the session is trusted, opens, and can be deleted.
        let trusting = |s: &str| s == mine;
        let s = Session::peek_with(&d, true, &trusting).unwrap();
        assert!(s.untrusted.is_none());
        assert!(Session::open_with(&d, true, &trusting).is_ok());
        // The owner does not count (a planted session): listed as untrusted, refused for restore, kept by delete.
        let distrusting = |_: &str| false;
        let s = Session::peek_with(&d, true, &distrusting).unwrap();
        assert!(s.untrusted.as_deref().is_some_and(|w| w.contains("not made by the Wipely helper")), "{:?}", s.untrusted);
        assert_eq!(s.manifest.id, "20260101-000000-aaaa", "it can still be shown");
        let e = Session::open_with(&d, true, &distrusting).err().unwrap();
        assert!(e.contains("not trusted") && e.contains("not restored and not deleted"), "{}", e);
        let e = delete_dir(&d, true, &distrusting).unwrap_err();
        assert!(e.contains("not trusted"), "{}", e);
        assert!(d.join("manifest.json").exists(), "an untrusted session is never deleted");
        // A trusted one is deleted.
        assert!(delete_dir(&d, true, &trusting).is_ok());
        assert!(!d.exists());
    }

    #[test]
    fn a_session_whose_folder_name_is_not_its_own_id_is_untrusted() {
        let d = session_dir("renamed", "20260101-000000-bbbb", "20260101-000000-cccc");
        let mine = me(&d);
        let s = Session::peek_with(&d, true, &|x: &str| x == mine).unwrap();
        assert!(s.untrusted.as_deref().is_some_and(|w| w.contains("does not match")), "{:?}", s.untrusted);
    }

    #[test]
    fn a_session_folder_that_is_a_junction_is_not_listed_as_a_session_and_not_deleted() {
        let real = session_dir("junction", "20260101-000000-dddd", "20260101-000000-dddd");
        let link = real.parent().unwrap().join("20260101-000000-eeee");
        let ok = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(&link).arg(&real).output().map(|o| o.status.success()).unwrap_or(false);
        assert!(ok);
        assert!(Session::peek_with(&link, true, &|_: &str| true).is_err());
        assert!(delete_dir(&link, true, &|_: &str| true).is_err());
        assert!(real.join("manifest.json").exists(), "what the link led to is untouched");
        let _ = std::fs::remove_dir(&link);
    }
}
