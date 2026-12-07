//! Quarantine: nothing is deleted outright. Files and folders move into
//! `%ProgramData%\Wipely\Quarantine\<session>\files\<n>`, registry keys are exported to `.reg`, and services and tasks
//! are saved with their full configuration. `manifest.json` records everything needed to undo the session.

use crate::protect;
use crate::regfile;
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
        let dir = crate::paths::quarantine_dir().join(&id);
        std::fs::create_dir_all(&dir)?;
        let s = Session { dir, manifest: Manifest { version: 1, id, created: now_secs(), program: program.to_string(), restore_point: String::new(), reboot_needed: false, items: Vec::new() } };
        s.save()?;
        Ok(s)
    }

    /// A session that exists only in memory, for dry runs: nothing is written to disk.
    pub fn dry(program: &str) -> Session {
        Session { dir: PathBuf::from("dry-run"), manifest: Manifest { version: 1, id: "dry-run".into(), created: now_secs(), program: program.to_string(), restore_point: String::new(), reboot_needed: false, items: Vec::new() } }
    }

    pub fn open(dir: &Path) -> Result<Session, String> {
        let t = std::fs::read_to_string(dir.join("manifest.json")).map_err(|e| e.to_string())?;
        let manifest: Manifest = serde_json::from_str(&t).map_err(|e| e.to_string())?;
        Ok(Session { dir: dir.to_path_buf(), manifest })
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
        QItem { id: 0, kind, original: original.to_string(), value: None, payload: None, size: 0, sha256: String::new(), attributes: 0, sddl: None, files: vec![], status: Status::Quarantined, note: String::new(), locked_by: vec![], extra: None }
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
        let (files, size, links) = inventory(&src).map_err(|e| format!("cannot read it: {}", e))?;
        let mut item = Self::blank(kind, original);
        item.size = size;
        item.sha256 = tree_hash(&files);
        item.files = files;
        item.attributes = attrs(&src);
        item.sddl = get_sddl(&src);
        let id = self.next_id();
        let base = src.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "item".into());
        let rel = format!("files\\{}\\{}", id, base);
        let payload = self.dir.join(&rel);
        std::fs::create_dir_all(payload.parent().unwrap()).map_err(|e| e.to_string())?;
        item.payload = Some(rel);
        match std::fs::rename(&src, &payload) {
            Ok(()) => {
                crate::log::info(&format!("quarantined {} -> {}", original, payload.display()));
            }
            Err(e) => {
                let cross = e.raw_os_error() == Some(17);
                if links > 0 {
                    return Err(format!("it contains links and could not be moved in one piece ({})", e));
                }
                crate::log::info(&format!("rename of {} failed ({}), copying instead", original, e));
                let _ = cross;
                self.copy_and_remove(&src, &payload, &mut item)?;
            }
        }
        let idx = self.push(item);
        Ok(idx)
    }

    /// Copy, verify against the inventory, then delete the original; locked files are scheduled for the next restart.
    fn copy_and_remove(&mut self, src: &Path, payload: &Path, item: &mut QItem) -> Result<(), String> {
        let is_file = src.is_file();
        let mut copied: Vec<PathBuf> = Vec::new();
        let mut failed: Vec<String> = Vec::new();
        if is_file {
            std::fs::copy(src, payload).map_err(|e| format!("copy failed: {}", e))?;
            if hash_file(payload).map_err(|e| e.to_string())? != item.files[0].sha256 {
                let _ = std::fs::remove_file(payload);
                return Err("the copy did not match the original".into());
            }
            copied.push(src.to_path_buf());
        } else {
            std::fs::create_dir_all(payload).map_err(|e| e.to_string())?;
            for f in item.files.clone() {
                let from = src.join(&f.rel);
                let to = payload.join(&f.rel);
                if let Some(p) = to.parent() {
                    let _ = std::fs::create_dir_all(p);
                }
                match std::fs::copy(&from, &to) {
                    Ok(_) => {
                        if hash_file(&to).ok().as_deref() == Some(f.sha256.as_str()) {
                            copied.push(from);
                        } else {
                            failed.push(f.rel.clone());
                            let _ = std::fs::remove_file(&to);
                        }
                    }
                    Err(e) => failed.push(format!("{} ({})", f.rel, e)),
                }
            }
            // empty directories survive a restore too
            copy_empty_dirs(src, payload);
        }
        let mut pending = false;
        for f in &copied {
            if std::fs::remove_file(f).is_err() {
                let holders = locking_processes(f);
                for h in holders {
                    if !item.locked_by.contains(&h) {
                        item.locked_by.push(h);
                    }
                }
                if schedule_delete_on_reboot(f) {
                    pending = true;
                }
            }
        }
        if !is_file {
            // remove directories deepest-first; at reboot only after their files
            let mut dirs = Vec::new();
            collect_dirs(src, &mut dirs);
            dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
            for d in dirs {
                if std::fs::remove_dir(&d).is_err() && pending {
                    schedule_delete_on_reboot(&d);
                }
            }
        }
        if !failed.is_empty() {
            item.status = Status::Partial;
            item.note = format!("{} file(s) could not be copied and stayed in place: {}", failed.len(), failed.iter().take(3).cloned().collect::<Vec<_>>().join(", "));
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
                if target.exists() {
                    if !overwrite {
                        return Err(RestoreError::Exists(item.original.clone()));
                    }
                    if target.is_dir() {
                        // Merge: existing files are replaced by the saved ones.
                        merge_tree(&payload, &target)?;
                        let _ = std::fs::remove_dir_all(&payload);
                        return self.finish_restore(idx, &item, &target);
                    } else {
                        std::fs::remove_file(&target).map_err(|e| RestoreError::Other(e.to_string()))?;
                    }
                }
                if let Some(p) = target.parent() {
                    std::fs::create_dir_all(p).map_err(|e| RestoreError::Other(e.to_string()))?;
                }
                if std::fs::rename(&payload, &target).is_err() {
                    merge_tree(&payload, &target)?;
                    let _ = if payload.is_dir() { std::fs::remove_dir_all(&payload) } else { std::fs::remove_file(&payload) };
                }
                self.finish_restore(idx, &item, &target)
            }
            Kind::RegKey | Kind::RegValue | Kind::SharedDll => {
                let payload = self.payload_path(&item).ok_or_else(|| RestoreError::Other("nothing was saved for it".into()))?;
                let bytes = std::fs::read(&payload).map_err(|e| RestoreError::Other(e.to_string()))?;
                regfile::import_text(&regfile::text_from_bytes(&bytes)).map_err(RestoreError::Other)?;
                self.set_status(idx, Status::Restored, "");
                Ok(())
            }
            _ => Err(RestoreError::Other("handled by the engine".into())),
        }
    }

    fn finish_restore(&mut self, idx: usize, item: &QItem, target: &Path) -> Result<(), RestoreError> {
        // Verify the restored files against the manifest.
        for f in &item.files {
            let p = if target.is_dir() { target.join(&f.rel) } else { target.to_path_buf() };
            match hash_file(&p) {
                Ok(h) if h == f.sha256 => {}
                _ => return Err(RestoreError::Other(format!("{} did not verify after the restore", f.rel))),
            }
        }
        if let Some(s) = &item.sddl {
            set_dacl(target, s);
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

fn merge_tree(from: &Path, to: &Path) -> Result<(), RestoreError> {
    let map = |e: std::io::Error| RestoreError::Other(e.to_string());
    if from.is_file() {
        if let Some(p) = to.parent() {
            std::fs::create_dir_all(p).map_err(map)?;
        }
        std::fs::copy(from, to).map_err(map)?;
        return Ok(());
    }
    std::fs::create_dir_all(to).map_err(map)?;
    for e in std::fs::read_dir(from).map_err(map)? {
        let e = e.map_err(map)?;
        merge_tree(&e.path(), &to.join(e.file_name()))?;
    }
    Ok(())
}

// ───────────────────────── sessions on disk ─────────────────────────

pub fn list_sessions() -> Vec<Session> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(crate::paths::quarantine_dir()) {
        for e in rd.flatten() {
            if e.path().is_dir() {
                if let Ok(s) = Session::open(&e.path()) {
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
    let dir = crate::paths::quarantine_dir().join(id);
    if !dir.join("manifest.json").exists() {
        return Err("no such session".into());
    }
    std::fs::remove_dir_all(&dir).map_err(|e| e.to_string())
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

fn set_dacl(p: &Path, sddl: &str) {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, SetFileSecurityW};
    unsafe {
        let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl).as_ptr(), 1, &mut sd, std::ptr::null_mut()) != 0 && !sd.is_null() {
            SetFileSecurityW(wide_path(p).as_ptr(), DACL_SECURITY_INFORMATION, sd);
            LocalFree(sd as _);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        crate::paths::test_init();
        let d = std::env::temp_dir().join(format!("wipely-q-{}-{}", tag, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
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
}
