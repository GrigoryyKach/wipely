//! Tracked installs: the record of what one installer changed, how it is stored, and how it is used to uninstall.
//!
//! A record is trusted input for an elevated process, so it is protected twice. The folder
//! `%ProgramData%\Wipely\Tracked` is created by the helper and may be written only by Administrators and SYSTEM
//! (others get read-only access, so the window can list records without elevation). Every load checks the folder
//! and the file: not a link, owner Administrators or SYSTEM, no ACE that grants write access to anyone else.
//! Then the content is parsed strictly (unknown fields refused, every path, key and size validated).
//! The window never sends paths or registry values to the helper: it names a record and item ids.
//! Every item still goes through the protection list, exactly like a scanned item.

use crate::engine::{ItemResult, ItemSpec};
use crate::protect;
use crate::quarantine::{Session, get_sddl, is_reparse};
use crate::registry::*;
use crate::scan::{Confidence, Item, Kind, Other};
use crate::util::*;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const RECORD_VERSION: u32 = 1;
const MAX_ITEMS: usize = 500_000;
const MAX_RECORD_BYTES: u64 = 256 << 20;
const MAX_REG_BYTES: usize = 65_536;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change {
    Created,
    /// Existed before and was changed by the installer.
    Modified,
    /// Existed before and was removed or replaced by the installer (listed only).
    Deleted,
}

/// A registry value as the installer wrote it: type and data (hex).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct RegData {
    pub ty: u32,
    pub hex: String,
}

pub fn hex_encode(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

impl RegData {
    pub fn of(v: &Value) -> RegData {
        RegData { ty: v.ty, hex: hex_encode(&v.data) }
    }
    pub fn value(&self) -> Option<Value> {
        hex_decode(&self.hex).map(|data| Value { ty: self.ty, data })
    }
    pub fn matches(&self, v: &Value) -> bool {
        v.ty == self.ty && hex_encode(&v.data) == self.hex
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct TItem {
    pub id: u32,
    pub kind: Kind,
    pub change: Change,
    /// Path, registry key, service name or task path.
    pub target: String,
    /// Registry value name.
    pub value: Option<String>,
    pub size: u64,
    /// Last write time of a recorded file (Unix seconds, 0 when unknown).
    pub mtime: u64,
    /// How sure the tracker was that the installer made this change.
    pub conf: Confidence,
    /// A Low item the user ticked by hand when reviewing the result.
    pub confirmed: bool,
    /// Why the tracker thinks so (short text, no values).
    pub why: String,
    /// The value before the installer changed it (modified values only).
    pub old: Option<RegData>,
    /// The value the installer wrote (created and modified values).
    pub new: Option<RegData>,
    /// What a created folder or registry key held when the session ended (names only), so a later uninstall can tell
    /// the install's own parts from what another program added there afterwards.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members: Option<Members>,
}

/// Names inside a created folder or key. Paths are relative to the container, registry values are `(key, name)`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct Members {
    pub list: Vec<String>,
    #[serde(default)]
    pub vals: Vec<(String, String)>,
    /// More entries than the limit: the list is incomplete and cannot prove that something is foreign.
    #[serde(default)]
    pub truncated: bool,
}

pub const MAX_MEMBERS: usize = 100_000;

impl Members {
    fn count(&self) -> usize {
        self.list.len() + self.vals.len()
    }
}

fn low_rel(s: &str) -> String {
    s.to_lowercase()
}

/// Everything below a folder, relative paths. Links are listed but never entered.
pub fn dir_members(root: &Path) -> Members {
    let mut m = Members::default();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((d, rel)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let r = if rel.is_empty() { name.clone() } else { format!("{}\\{}", rel, name) };
            if m.count() >= MAX_MEMBERS {
                m.truncated = true;
                return m;
            }
            let Ok(ft) = e.file_type() else { continue };
            let link = ft.is_symlink() || is_reparse(&e.path());
            m.list.push(r.clone());
            if ft.is_dir() && !link {
                stack.push((e.path(), r));
            }
        }
    }
    m
}

/// Every subkey and value below a registry key, relative to it (the key's own values have the key `""`).
pub fn key_members(key: &str) -> Members {
    let mut m = Members::default();
    let Some((h, sub)) = split_key(key) else { return m };
    let mut stack = vec![String::new()];
    while let Some(rel) = stack.pop() {
        let full = if rel.is_empty() { sub.clone() } else { format!("{}\\{}", sub, rel) };
        let Some(k) = Key::open(h, &full) else { continue };
        for n in k.value_names() {
            if m.count() >= MAX_MEMBERS {
                m.truncated = true;
                return m;
            }
            m.vals.push((rel.clone(), n));
        }
        for c in k.subkeys() {
            if m.count() >= MAX_MEMBERS {
                m.truncated = true;
                return m;
            }
            let r = if rel.is_empty() { c } else { format!("{}\\{}", rel, c) };
            m.list.push(r.clone());
            stack.push(r);
        }
    }
    m
}

fn validate_members(m: &Members) -> Result<(), String> {
    if m.count() > MAX_MEMBERS {
        return Err("too many members".into());
    }
    let ok = |s: &str| clean_text(s, 1024) && !s.split(['\\', '/']).any(|c| c == "..");
    if m.list.iter().any(|s| s.is_empty() || !ok(s)) || m.vals.iter().any(|(k, n)| !ok(k) || !clean_text(n, 16_400)) {
        return Err("bad member name".into());
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct TrackedRecord {
    pub version: u32,
    pub id: String,
    pub name: String,
    /// File name of the installer, no folder.
    pub installer: String,
    pub started: u64,
    pub finished: u64,
    /// `usn` (change journal) or `snapshot` (the fallback).
    pub method: String,
    pub notes: Vec<String>,
    /// Uninstall entries the installer created: they link the record to the program list.
    pub link_keys: Vec<String>,
    pub items: Vec<TItem>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct TrackedSummary {
    pub id: String,
    pub name: String,
    pub installer: String,
    pub finished: u64,
    pub method: String,
    pub files: u32,
    pub registry: u32,
    pub other: u32,
    pub link_keys: Vec<String>,
    pub install_dir: Option<String>,
    pub size: u64,
}

pub fn safe_id(s: &str) -> bool {
    !s.is_empty() && s.len() < 80 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn clean_text(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(|c| c.is_control())
}

fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(|c| c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|'))
}

fn valid_regdata(d: &RegData) -> bool {
    d.ty <= 11 && d.hex.len() <= MAX_REG_BYTES * 2 && hex_decode(&d.hex).is_some()
}

/// Strict validation of a parsed record. Anything odd is refused, never repaired.
pub fn validate_record(r: &TrackedRecord, expected_id: &str) -> Result<(), String> {
    if r.version != RECORD_VERSION {
        return Err("unknown record version".into());
    }
    if !safe_id(&r.id) || r.id != expected_id {
        return Err("the record id does not match its file".into());
    }
    if r.name.trim().is_empty() || !clean_text(&r.name, 200) {
        return Err("bad program name".into());
    }
    if !clean_text(&r.installer, 200) || r.installer.contains(['\\', '/']) {
        return Err("bad installer name".into());
    }
    if r.method != "usn" && r.method != "snapshot" {
        return Err("bad method".into());
    }
    if r.notes.len() > 50 || r.notes.iter().any(|n| !clean_text(n, 500)) {
        return Err("bad notes".into());
    }
    if r.link_keys.len() > 20 || r.link_keys.iter().any(|k| !crate::engine::valid_uninstall_key(k) || !clean_text(k, 600)) {
        return Err("bad link key".into());
    }
    if r.items.len() > MAX_ITEMS {
        return Err("too many items".into());
    }
    let mut seen = std::collections::HashSet::new();
    for it in &r.items {
        if !seen.insert(it.id) {
            return Err("duplicate item id".into());
        }
        validate_item(it).map_err(|e| format!("item {}: {}", it.id, e))?;
    }
    Ok(())
}

fn validate_item(it: &TItem) -> Result<(), String> {
    if it.target.is_empty() || !clean_text(&it.target, 32_000) || !clean_text(&it.why, 300) {
        return Err("bad text".into());
    }
    if it.value.as_ref().is_some_and(|v| !clean_text(v, 16_400)) {
        return Err("bad value name".into());
    }
    for d in [&it.old, &it.new].into_iter().flatten() {
        if !valid_regdata(d) {
            return Err("bad registry data".into());
        }
    }
    if let Some(m) = &it.members {
        if !matches!(it.kind, Kind::Dir | Kind::RegKey) || it.change != Change::Created {
            return Err("members on an item that is not a created folder or key".into());
        }
        validate_members(m)?;
        if it.kind == Kind::Dir && !m.vals.is_empty() {
            return Err("registry values in a folder".into());
        }
    }
    match it.kind {
        Kind::Dir | Kind::File | Kind::Shortcut => {
            if it.value.is_some() || it.old.is_some() || it.new.is_some() {
                return Err("a file item has a registry value".into());
            }
            if it.target.split(['\\', '/']).any(|s| s == "..") {
                return Err("a path with ..".into());
            }
            protect::lexical(&it.target).map_err(|_| "not an absolute path".to_string())?;
            if it.kind == Kind::Dir && it.change != Change::Created {
                return Err("a folder can only be created".into());
            }
        }
        Kind::RegKey => {
            let (_, sub) = split_key(&it.target).ok_or("not a registry key")?;
            if sub.is_empty() || it.value.is_some() || it.old.is_some() || it.new.is_some() || it.change != Change::Created && it.change != Change::Deleted {
                return Err("bad key item".into());
            }
        }
        Kind::RegValue | Kind::SharedDll => {
            let (_, sub) = split_key(&it.target).ok_or("not a registry key")?;
            if sub.is_empty() || it.value.is_none() {
                return Err("a value item has no name".into());
            }
            match it.change {
                Change::Created if it.new.is_none() || it.old.is_some() => return Err("a created value needs its data".into()),
                Change::Modified if it.old.is_none() || it.new.is_none() => return Err("a modified value needs the old and the new data".into()),
                Change::Deleted if it.old.is_none() => return Err("a deleted value needs the old data".into()),
                _ => {}
            }
        }
        Kind::Service | Kind::Driver => {
            if !valid_name(&it.target) || it.value.is_some() || it.change != Change::Created {
                return Err("bad service item".into());
            }
        }
        Kind::Task => {
            if !it.target.starts_with('\\') || it.target.contains("..") || it.value.is_some() || it.change != Change::Created {
                return Err("bad task item".into());
            }
        }
    }
    if matches!(it.change, Change::Modified | Change::Deleted) && !matches!(it.kind, Kind::File | Kind::RegValue | Kind::SharedDll | Kind::RegKey) {
        return Err("this kind cannot be modified".into());
    }
    Ok(())
}

// ───────────────────────── protection of the record folder ─────────────────────────

/// Checks the text form of a security descriptor (`O:..D:..`): the owner is Administrators or SYSTEM and nobody
/// else can write. Pure, so it is tested without touching Windows. Read access for Users is allowed.
pub fn acl_sddl_ok(sddl: &str, dir: bool) -> Result<(), String> {
    let owner = sddl.strip_prefix("O:").and_then(|r| r.split(['G', 'D']).next()).unwrap_or("");
    if !matches!(owner, "BA" | "SY" | "S-1-5-32-544" | "S-1-5-18") {
        return Err(format!("the owner is not Administrators or SYSTEM"));
    }
    let Some(dpos) = sddl.find("D:") else { return Err("no access list".into()) };
    let dacl = &sddl[dpos + 2..];
    if dacl.contains("(OA;") || dacl.contains("(OD;") || dacl.contains("(D;") || dacl.contains("(XA;") {
        return Err("an unexpected access entry".into());
    }
    // `S:` (audit) may follow the DACL.
    let dacl = dacl.split("S:").next().unwrap_or("");
    let first = dacl.find('(').unwrap_or(dacl.len());
    let flags = &dacl[..first];
    // The folder must not inherit from ProgramData (where users may create things). A file inherits from the folder,
    // and what matters there is that the entries themselves are only the allowed ones (checked below).
    if dir && !flags.contains('P') {
        return Err("the access list is not protected".into());
    }
    let mut n = 0;
    for ace in dacl[first..].split('(').skip(1) {
        let ace = ace.trim_end_matches(')');
        let p: Vec<&str> = ace.split(';').collect();
        if p.len() != 6 || p[0] != "A" {
            return Err("an unexpected access entry".into());
        }
        let trustee = p[5];
        let rights = p[2];
        match trustee {
            "BA" | "SY" | "S-1-5-32-544" | "S-1-5-18" => {}
            "BU" | "AU" | "S-1-5-32-545" | "S-1-5-11" => {
                if !read_only_rights(rights) {
                    return Err("write access for users".into());
                }
            }
            _ => return Err(format!("access for {}", trustee)),
        }
        n += 1;
    }
    if n == 0 {
        return Err("empty access list".into());
    }
    Ok(())
}

fn read_only_rights(r: &str) -> bool {
    if let Some(h) = r.strip_prefix("0x") {
        return u32::from_str_radix(h, 16).map(|m| m & !0x0012_00A9 == 0).unwrap_or(false);
    }
    !r.is_empty() && r.len() % 2 == 0 && r.as_bytes().chunks(2).all(|c| matches!(c, b"GR" | b"GX" | b"FR" | b"FX" | b"RC"))
}

/// Folder SDDL used when the helper creates the folder: Administrators and SYSTEM full control, Users read only.
const FOLDER_SDDL: &str = "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;GRGX;;;BU)";

pub(crate) fn create_secure_dir(p: &Path) -> Result<(), String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
    unsafe {
        let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(FOLDER_SDDL).as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err("cannot build the folder permissions".into());
        }
        let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let ok = CreateDirectoryW(wide_path(p).as_ptr(), &sa);
        let err = std::io::Error::last_os_error();
        LocalFree(sd as _);
        if ok == 0 && err.raw_os_error() != Some(183) {
            return Err(format!("cannot create the folder: {}", err));
        }
    }
    Ok(())
}

/// Where records live and whether the permission checks are enforced (always, except in unit tests).
#[derive(Clone, Debug)]
pub struct Store {
    pub dir: PathBuf,
    pub enforce: bool,
}

impl Store {
    pub fn system() -> Store {
        Store { dir: crate::paths::data_dir().join("Tracked"), enforce: true }
    }

    pub fn test(dir: PathBuf) -> Store {
        Store { dir, enforce: false }
    }

    pub(crate) fn check_acl(&self, p: &Path) -> Result<(), String> {
        if !self.enforce {
            return Ok(());
        }
        let s = get_sddl(p).ok_or("cannot read the permissions")?;
        acl_sddl_ok(&s, p.is_dir()).map_err(|e| format!("{} has the wrong owner or permissions ({})", p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), e))
    }

    /// Creates the folder with its permissions when it is missing (helper only), then checks it.
    pub fn ensure(&self) -> Result<(), String> {
        if self.enforce {
            if let Some(parent) = self.dir.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if !self.dir.exists() {
                create_secure_dir(&self.dir)?;
            }
        } else {
            std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        }
        self.check_dir()
    }

    pub fn check_dir(&self) -> Result<(), String> {
        let md = std::fs::symlink_metadata(&self.dir).map_err(|e| format!("the records folder is missing: {}", e))?;
        if !md.is_dir() || is_reparse(&self.dir) {
            return Err("the records folder is a link".into());
        }
        self.check_acl(&self.dir)
    }

    fn file(&self, id: &str) -> Result<PathBuf, String> {
        if !safe_id(id) {
            return Err("bad record id".into());
        }
        Ok(self.dir.join(format!("{}.json", id)))
    }

    pub fn save(&self, r: &TrackedRecord) -> Result<(), String> {
        self.ensure()?;
        validate_record(r, &r.id)?;
        let f = self.file(&r.id)?;
        let tmp = self.dir.join(format!("{}.tmp", r.id));
        let json = serde_json::to_vec(r).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, json).map_err(|e| format!("cannot write the record: {}", e))?;
        if let Err(e) = self.check_acl(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        std::fs::rename(&tmp, &f).map_err(|e| format!("cannot store the record: {}", e))
    }

    pub fn load(&self, id: &str) -> Result<TrackedRecord, String> {
        self.check_dir()?;
        let f = self.file(id)?;
        let md = std::fs::symlink_metadata(&f).map_err(|_| "the record does not exist".to_string())?;
        if !md.is_file() || is_reparse(&f) {
            return Err("the record is a link".into());
        }
        if md.len() > MAX_RECORD_BYTES {
            return Err("the record is too large".into());
        }
        self.check_acl(&f)?;
        let text = std::fs::read_to_string(&f).map_err(|e| format!("cannot read the record: {}", e))?;
        let r: TrackedRecord = serde_json::from_str(&text).map_err(|e| format!("the record is damaged: {}", e))?;
        validate_record(&r, id)?;
        Ok(r)
    }

    pub fn delete(&self, id: &str) -> Result<(), String> {
        self.check_dir()?;
        let f = self.file(id)?;
        if std::fs::symlink_metadata(&f).is_err() {
            return Ok(());
        }
        if is_reparse(&f) {
            return Err("the record is a link".into());
        }
        std::fs::remove_file(&f).map_err(|e| e.to_string())
    }

    /// Every record that passes the checks, and a line for each one that does not.
    pub fn list(&self) -> (Vec<TrackedSummary>, Vec<String>) {
        let mut ok = Vec::new();
        let mut bad = Vec::new();
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return (ok, bad) };
        if let Err(e) = self.check_dir() {
            return (ok, vec![e]);
        }
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            let Some(id) = n.strip_suffix(".json") else { continue };
            match self.load(id) {
                Ok(r) => ok.push(summary(&r)),
                Err(e) => {
                    crate::log::warn(&format!("a tracked record was refused: {}", e));
                    bad.push(format!("{}: {}", id, e));
                }
            }
        }
        ok.sort_by(|a, b| b.finished.cmp(&a.finished));
        (ok, bad)
    }
}

pub fn summary(r: &TrackedRecord) -> TrackedSummary {
    let (mut files, mut registry, mut other, mut size) = (0, 0, 0, 0u64);
    for i in r.items.iter().filter(|i| i.change == Change::Created) {
        match i.kind.group() {
            crate::scan::Group::Files | crate::scan::Group::Shortcuts => {
                files += 1;
                size += i.size;
            }
            crate::scan::Group::Registry => registry += 1,
            crate::scan::Group::Services => other += 1,
        }
    }
    let install_dir = r.items.iter().filter(|i| i.kind == Kind::Dir && i.change == Change::Created).max_by_key(|i| i.size).map(|i| i.target.clone());
    TrackedSummary { id: r.id.clone(), name: r.name.clone(), installer: r.installer.clone(), finished: r.finished, method: r.method.clone(), files, registry, other, link_keys: r.link_keys.clone(), install_dir, size }
}

/// The name of the entry in `Program::all_values` that links a program to its tracked record.
pub const MARKER: &str = "Wipely tracking";

pub fn tracked_marker(p: &crate::programs::Program) -> Option<String> {
    p.all_values.iter().find(|(k, _)| k == MARKER).map(|(_, v)| v.clone())
}

/// Adds tracked installs to the program list: an entry whose uninstall key a record created is linked to the record,
/// a record without a live entry becomes a program of its own (source "tracked").
pub fn merge_tracked(programs: &mut Vec<crate::programs::Program>, records: &[TrackedSummary]) {
    for r in records {
        let linked = programs.iter().position(|p| p.key_path.as_deref().is_some_and(|k| r.link_keys.iter().any(|l| l.eq_ignore_ascii_case(k))));
        match linked {
            Some(i) => programs[i].all_values.push((MARKER.into(), r.id.clone())),
            None => {
                let mut p = crate::programs::Program::blank();
                p.id = format!("tracked:{}", r.id);
                p.name = r.name.clone();
                p.source = crate::programs::Source::Tracked;
                p.install_location = r.install_dir.clone();
                p.size_kb = Some(r.size / 1024);
                p.install_date = format_utc(r.finished).chars().take(10).collect();
                p.all_values.push((MARKER.into(), r.id.clone()));
                programs.push(p);
            }
        }
    }
}

// ───────────────────────── using a record ─────────────────────────

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Remove(ItemSpec),
    /// Put an old value back (the current value is still the one the installer wrote).
    Restore { key: String, name: String, old: RegData, new: RegData },
    /// A created folder or key now also holds things the install did not create: only the recorded parts go, the
    /// container stays.
    Parts(Vec<ItemSpec>),
    /// Listed, not touched.
    Keep(String),
}

#[derive(Clone, Debug)]
pub struct Eval {
    pub item: Item,
    pub action: Action,
}

fn file_mtime(p: &Path) -> u64 {
    std::fs::metadata(p).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

fn current_value(key: &str, name: &str) -> Option<Value> {
    let (h, sub) = split_key(key)?;
    Key::open(h, &sub)?.get(name)
}

fn shared_with<'a>(path: &str, others: &'a [Other]) -> Option<&'a Other> {
    others.iter().find(|o| o.install_location.as_deref().is_some_and(|l| l.len() > 3 && protect::is_inside(path, l)))
}

/// Does the created folder now hold user-data files that appeared after the install?
fn later_user_data(dir: &Path, after: u64) -> bool {
    let mut stack = vec![dir.to_path_buf()];
    let mut seen = 0;
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            seen += 1;
            if seen > 20_000 {
                return false;
            }
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(p);
            } else if protect::is_user_data(&p.to_string_lossy()) && file_mtime(&p) > after {
                return true;
            }
        }
    }
    false
}

/// What is in a created container now that the record does not list, and the recorded parts that can go without
/// touching it. `None` when the record cannot tell (no list, or the list was cut short).
struct Split {
    /// Entries (relative, lowercase) that are not in the record.
    foreign: usize,
    parts: Vec<ItemSpec>,
}

fn ancestors_into(set: &mut std::collections::HashSet<String>, rel: &str) {
    let mut cur = rel;
    while let Some((p, _)) = cur.rsplit_once('\\') {
        set.insert(p.to_string());
        cur = p;
    }
    set.insert(String::new());
}

fn split_dir(root: &str, m: &Members) -> Option<Split> {
    if m.truncated {
        return None;
    }
    let rec: std::collections::HashSet<String> = m.list.iter().map(|x| low_rel(x)).collect();
    let now = dir_members(Path::new(root));
    if now.truncated {
        return None;
    }
    let mut dirty = std::collections::HashSet::new();
    let mut foreign = 0;
    for e in &now.list {
        let l = low_rel(e);
        if !rec.contains(&l) {
            foreign += 1;
            ancestors_into(&mut dirty, &l);
        }
    }
    let mut parts = Vec::new();
    if foreign > 0 {
        // Walk the recorded entries that are still there; a recorded folder that now holds foreign entries is entered.
        let mut stack = vec![String::new()];
        while let Some(rel) = stack.pop() {
            let dir = if rel.is_empty() { PathBuf::from(root) } else { Path::new(root).join(&rel) };
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                let r = if rel.is_empty() { name } else { format!("{}\\{}", rel, name) };
                let l = low_rel(&r);
                if !rec.contains(&l) {
                    continue;
                }
                let Ok(ft) = e.file_type() else { continue };
                let is_dir = ft.is_dir() && !ft.is_symlink() && !is_reparse(&e.path());
                if is_dir && dirty.contains(&l) {
                    stack.push(r);
                } else {
                    parts.push(ItemSpec { kind: if is_dir { Kind::Dir } else { Kind::File }, target: e.path().to_string_lossy().to_string(), value: None });
                }
            }
        }
    }
    Some(Split { foreign, parts })
}

fn split_key_tree(key: &str, m: &Members) -> Option<Split> {
    if m.truncated {
        return None;
    }
    let rec_k: std::collections::HashSet<String> = m.list.iter().map(|x| low_rel(x)).collect();
    let rec_v: std::collections::HashSet<(String, String)> = m.vals.iter().map(|(k, n)| (low_rel(k), low_rel(n))).collect();
    let now = key_members(key);
    if now.truncated {
        return None;
    }
    let mut dirty = std::collections::HashSet::new();
    let mut foreign = 0;
    for k in &now.list {
        let l = low_rel(k);
        if !rec_k.contains(&l) {
            foreign += 1;
            ancestors_into(&mut dirty, &l);
        }
    }
    for (k, n) in &now.vals {
        let (lk, ln) = (low_rel(k), low_rel(n));
        if !rec_v.contains(&(lk.clone(), ln)) {
            foreign += 1;
            dirty.insert(lk.clone());
            ancestors_into(&mut dirty, &lk);
        }
    }
    let mut parts = Vec::new();
    if foreign > 0 {
        let sub_of = |rel: &str| if rel.is_empty() { key.to_string() } else { format!("{}\\{}", key, rel) };
        let mut stack = vec![String::new()];
        while let Some(rel) = stack.pop() {
            // The container itself is never a part: its recorded values go one by one.
            for (k, n) in &now.vals {
                if low_rel(k) == low_rel(&rel) && rec_v.contains(&(low_rel(k), low_rel(n))) && !n.is_empty() {
                    parts.push(ItemSpec { kind: Kind::RegValue, target: sub_of(&rel), value: Some(n.clone()) });
                }
            }
            let prefix = if rel.is_empty() { String::new() } else { format!("{}\\", rel) };
            for c in &now.list {
                let Some(rest) = low_rel(c).strip_prefix(&low_rel(&prefix)).map(|x| x.to_string()) else { continue };
                if rest.contains('\\') || rest.is_empty() {
                    continue;
                }
                let l = low_rel(c);
                if !rec_k.contains(&l) {
                    continue;
                }
                if dirty.contains(&l) {
                    stack.push(c.clone());
                } else {
                    parts.push(ItemSpec { kind: Kind::RegKey, target: sub_of(c), value: None });
                }
            }
        }
    }
    Some(Split { foreign, parts })
}

fn tasks_root() -> PathBuf {
    PathBuf::from(std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into())).join("System32\\Tasks")
}

/// What the record says about each item, judged against the machine as it is now.
pub fn evaluate(r: &TrackedRecord, others: &[Other]) -> Vec<Eval> {
    let mut out = Vec::new();
    for t in &r.items {
        if let Some(e) = eval_one(r, t, others) {
            out.push(e);
        }
    }
    out
}

fn eval_one(r: &TrackedRecord, t: &TItem, others: &[Other]) -> Option<Eval> {
    let conf = if t.conf == Confidence::Low && !t.confirmed { Confidence::Low } else { Confidence::High };
    let base = |reason: String, size: u64| Item { id: t.id, kind: t.kind, target: t.target.clone(), value: t.value.clone(), size, confidence: conf, reason, shared_kept: false, user_data: false, shared_with: String::new(), shared_similar: false, listed_only: false };
    let keep = |mut it: Item, why: &str| {
        it.listed_only = true;
        it.reason = format!("{}; {}", it.reason, why);
        Eval { action: Action::Keep(why.into()), item: it }
    };
    let rec = |what: &str| format!("recorded by tracking: {}{}", what, if t.conf == Confidence::Low && !t.confirmed { " (could not be tied to the installer)" } else { "" });
    // The protection list applies to tracked items too.
    let blocked = match t.kind {
        Kind::Dir | Kind::File | Kind::Shortcut => protect::check_path(&t.target),
        Kind::RegKey => protect::check_key(&t.target),
        Kind::RegValue | Kind::SharedDll => protect::check_value(&t.target, t.value.as_deref().unwrap_or("")),
        Kind::Service => protect::check_service(&t.target).and_then(|_| protect::check_key(&format!("HKLM\\SYSTEM\\CurrentControlSet\\Services\\{}", t.target))),
        Kind::Task => if t.target.to_lowercase().starts_with("\\microsoft\\") { Err("a Windows task".to_string()) } else { Ok(()) },
        Kind::Driver => Ok(()),
    };
    match t.kind {
        Kind::Dir | Kind::File | Kind::Shortcut => {
            let p = Path::new(&t.target);
            let Ok(md) = std::fs::symlink_metadata(p) else { return None };
            let size = if md.is_dir() { crate::programs::dir_size(p, 15_000) } else { md.len() };
            let mut it = base(rec(match t.change {
                Change::Created => "created by the installer",
                Change::Modified => "existed before and was changed by the installer",
                Change::Deleted => "removed by the installer",
            }), size);
            if let Err(e) = blocked {
                return Some(keep(it, &format!("protected: {}", e)));
            }
            if is_reparse(p) {
                return Some(keep(it, "it is a link; links are never followed or removed"));
            }
            if t.change != Change::Created {
                return Some(keep(it, "it existed before the install, so it is kept"));
            }
            if md.is_dir() != (t.kind == Kind::Dir) {
                return Some(keep(it, "it is not what the install created"));
            }
            if let Some(o) = shared_with(&t.target, others) {
                it.shared_kept = true;
                it.shared_with = o.name.clone();
                it.reason = format!("{} (shared with \"{}\", kept)", it.reason, o.name);
            }
            if t.kind == Kind::File && protect::is_user_data(&t.target) && (md.len() != t.size || file_mtime(p) != t.mtime) {
                it.user_data = true;
                it.reason = format!("{}; changed since the install, so it is not selected", it.reason);
            }
            if t.kind == Kind::Dir {
                match t.members.as_ref().and_then(|m| split_dir(&t.target, m)) {
                    Some(sp) if sp.foreign > 0 => {
                        it.reason = format!("{}; it also holds things this install did not create, so only the recorded parts are removed and the folder stays", it.reason);
                        if sp.parts.is_empty() {
                            return Some(keep(it, "it holds only things this install did not create, so it is kept"));
                        }
                        return Some(Eval { action: Action::Parts(sp.parts), item: it });
                    }
                    Some(_) => {}
                    None => {
                        it.user_data = true;
                        it.reason = format!("{}; the record cannot show what else the folder holds, so it is not selected", it.reason);
                    }
                }
                if later_user_data(p, r.finished) {
                    it.user_data = true;
                    it.reason = format!("{}; it holds files that appeared after the install, so it is not selected", it.reason);
                }
            }
            Some(Eval { action: Action::Remove(ItemSpec { kind: t.kind, target: t.target.clone(), value: None }), item: it })
        }
        Kind::RegKey => {
            let (h, sub) = split_key(&t.target)?;
            if !key_exists(h, &sub) {
                return None;
            }
            let mut it = base(rec(if t.change == Change::Created { "registry key created by the installer" } else { "registry key removed by the installer" }), 0);
            if let Err(e) = blocked {
                return Some(keep(it, &format!("protected: {}", e)));
            }
            if t.change != Change::Created {
                return Some(keep(it, "it existed before the install, so it is kept"));
            }
            match t.members.as_ref().and_then(|m| split_key_tree(&t.target, m)) {
                Some(sp) if sp.foreign > 0 => {
                    it.reason = format!("{}; it also holds things this install did not create, so only the recorded parts are removed and the key stays", it.reason);
                    if sp.parts.is_empty() {
                        return Some(keep(it, "it holds only things this install did not create, so it is kept"));
                    }
                    return Some(Eval { action: Action::Parts(sp.parts), item: it });
                }
                Some(_) => {}
                None => {
                    it.user_data = true;
                    it.reason = format!("{}; the record cannot show what else the key holds, so it is not selected", it.reason);
                }
            }
            Some(Eval { action: Action::Remove(ItemSpec { kind: Kind::RegKey, target: t.target.clone(), value: None }), item: it })
        }
        Kind::RegValue | Kind::SharedDll => {
            let name = t.value.clone().unwrap_or_default();
            let cur = current_value(&t.target, &name);
            let it = base(rec(match t.change {
                Change::Created => "registry value created by the installer",
                Change::Modified => "registry value changed by the installer",
                Change::Deleted => "registry value removed by the installer",
            }), 0);
            if t.change == Change::Deleted {
                return cur.map(|_| keep(it, "the installer removed it; it is not brought back"));
            }
            if let Err(e) = blocked {
                return cur.map(|_| keep(it, &format!("protected: {}", e)));
            }
            let cur = cur?;
            let new = t.new.as_ref()?;
            match t.change {
                Change::Created => {
                    if !new.matches(&cur) {
                        return Some(keep(it, "changed since the install, so it is kept"));
                    }
                    Some(Eval { action: Action::Remove(ItemSpec { kind: t.kind, target: t.target.clone(), value: t.value.clone() }), item: it })
                }
                _ => {
                    let old = t.old.as_ref()?;
                    if old.matches(&cur) {
                        return None;
                    }
                    if !new.matches(&cur) {
                        return Some(keep(it, "changed since the install, so it is kept"));
                    }
                    let mut it = it;
                    it.reason = format!("{}; it is set back to the value from before", it.reason);
                    Some(Eval { action: Action::Restore { key: t.target.clone(), name, old: old.clone(), new: new.clone() }, item: it })
                }
            }
        }
        Kind::Service => {
            let key = format!("HKLM\\SYSTEM\\CurrentControlSet\\Services\\{}", t.target);
            let (h, sub) = split_key(&key)?;
            if !key_exists(h, &sub) {
                return None;
            }
            let it = base(rec("service created by the installer"), 0);
            if let Err(e) = blocked {
                return Some(keep(it, &format!("protected: {}", e)));
            }
            Some(Eval { action: Action::Remove(ItemSpec { kind: Kind::Service, target: t.target.clone(), value: None }), item: it })
        }
        Kind::Task => {
            let f = tasks_root().join(t.target.trim_start_matches('\\'));
            if !f.exists() {
                return None;
            }
            let it = base(rec("scheduled task created by the installer"), 0);
            if let Err(e) = blocked {
                return Some(keep(it, &e));
            }
            Some(Eval { action: Action::Remove(ItemSpec { kind: Kind::Task, target: t.target.clone(), value: None }), item: it })
        }
        Kind::Driver => Some(keep(base(rec("driver installed by the installer"), 0), "drivers are listed only, never removed")),
    }
}

/// Opens the target without following a link and checks that the handle really points at the expected path.
/// Used right before a tracked file or folder is handed to the quarantine.
pub fn verify_target_by_handle(path: &str) -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    let f = std::fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).share_mode(7).custom_flags(OPEN_REPARSE_POINT | BACKUP_SEMANTICS).open(path).map_err(|e| format!("cannot open it: {}", e))?;
    let md = f.metadata().map_err(|e| e.to_string())?;
    if md.file_attributes() & 0x400 != 0 {
        return Err("it is a link; links are never followed or removed".into());
    }
    let real = crate::cleaner::final_path(&f).ok_or("cannot resolve it")?;
    let want = protect::norm_lower(path).ok_or("bad path")?;
    if real != want {
        return Err("it points somewhere else than recorded (a link in the path)".into());
    }
    Ok(())
}

use std::os::windows::fs::MetadataExt;

/// Items of the record for the chosen ids, applied to the machine as it is now. Nothing is trusted from the record
/// without checking the current state: an old value is restored only while the current value is still the one the
/// installer wrote, and everything goes through the protection list in the engine.
pub fn apply(session: &mut Session, r: &TrackedRecord, ids: &[u32], others: &[Other], dry_run: bool) -> Vec<ItemResult> {
    let evals = evaluate(r, others);
    let mut out = Vec::new();
    let mut specs: Vec<ItemSpec> = Vec::new();
    let mut restores = Vec::new();
    for id in ids {
        let Some(e) = evals.iter().find(|e| e.item.id == *id) else {
            out.push(ItemResult { target: format!("item {}", id), ok: true, status: "already gone".into(), note: "it no longer exists".into(), size: 0 });
            continue;
        };
        let target = e.item.target.clone();
        match &e.action {
            Action::Keep(why) => out.push(ItemResult { target, ok: true, status: "kept".into(), note: why.clone(), size: 0 }),
            _ if e.item.shared_kept => out.push(ItemResult { target, ok: true, status: "kept".into(), note: format!("shared with \"{}\"", e.item.shared_with), size: 0 }),
            Action::Remove(spec) => {
                if matches!(spec.kind, Kind::Dir | Kind::File | Kind::Shortcut) {
                    if let Err(e) = verify_target_by_handle(&spec.target) {
                        out.push(ItemResult { target, ok: false, status: "failed".into(), note: e, size: 0 });
                        continue;
                    }
                }
                specs.push(spec.clone());
            }
            Action::Parts(parts) => {
                for spec in parts {
                    if matches!(spec.kind, Kind::Dir | Kind::File | Kind::Shortcut) {
                        if let Err(e) = verify_target_by_handle(&spec.target) {
                            out.push(ItemResult { target: spec.target.clone(), ok: false, status: "failed".into(), note: e, size: 0 });
                            continue;
                        }
                    }
                    specs.push(spec.clone());
                }
            }
            Action::Restore { key, name, old, new } => restores.push((key.clone(), name.clone(), old.clone(), new.clone())),
        }
    }
    out.extend(crate::engine::remove_items(session, &specs, dry_run));
    for (key, name, old, new) in restores {
        out.push(restore_value(session, &key, &name, &old, &new, dry_run));
    }
    out
}

fn restore_value(s: &mut Session, key: &str, name: &str, old: &RegData, new: &RegData, dry: bool) -> ItemResult {
    let target = format!("{} [{}]", key, name);
    let fail = |e: String| ItemResult { target: target.clone(), ok: false, status: "failed".into(), note: e, size: 0 };
    if let Err(e) = protect::check_value(key, name) {
        return fail(format!("protected: {}", e));
    }
    let Some((h, sub)) = split_key(key) else { return fail("bad key".into()) };
    let Some(k) = Key::open_write(h, &sub) else { return fail("cannot open the key for writing".into()) };
    let Some(cur) = k.get(name) else { return ItemResult { target, ok: true, status: "already gone".into(), note: "the value no longer exists".into(), size: 0 } };
    if !new.matches(&cur) {
        return ItemResult { target, ok: true, status: "kept".into(), note: "changed since the install".into(), size: 0 };
    }
    let Some(v) = old.value() else { return fail("the old value is damaged".into()) };
    if dry {
        return ItemResult { target, ok: true, status: "would be set back".into(), note: String::new(), size: 0 };
    }
    if let Err(e) = s.save_reg_value(Kind::RegValue, key, name) {
        return fail(format!("cannot save the current value: {}", e));
    }
    if !k.set(name, &v) {
        return fail("the value could not be written".into());
    }
    ItemResult { target, ok: true, status: "set back".into(), note: "the value from before the install was restored (the changed one is in the undo copy)".into(), size: 0 }
}

#[cfg(test)]
mod tests;
