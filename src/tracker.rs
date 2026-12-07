//! The recorder behind install tracking: a baseline before the installer runs, a diff after.
//!
//! Files come from the NTFS change journal (read while the installer runs, so a busy install cannot wrap it);
//! when a volume has no journal the key folders are snapshotted instead and the result says so.
//! Registry, tasks and the rest are snapshotted before and after and compared.
//! Honesty rule: the journal and the registry carry no process id, so a change is "High" only when it is tied to
//! what the installer registered (its uninstall entry, services, Run entries, ...). Everything else is Low and
//! never pre-selected. Nothing runs in the background: a session exists only between Start and Finish/Cancel.

use crate::protect;
use crate::registry::*;
use crate::scan::{Confidence, Item, Kind};
use crate::tracking::*;
use crate::usn;
use crate::util::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

// ───────────────────────── noise ─────────────────────────

/// Folders that tell "ours" and "the user's" apart; all lowercase, no trailing slash.
#[derive(Clone, Debug, Default)]
pub struct NoiseCtx {
    pub own_dirs: Vec<String>,
    pub temp_dirs: Vec<String>,
    pub program_roots: Vec<String>,
    pub user_data_roots: Vec<String>,
    pub start_roots: Vec<String>,
    /// Unit tests only: nothing counts as noise (the test folders live in Temp).
    pub no_noise: bool,
}

fn low(p: &str) -> String {
    p.replace('/', "\\").to_lowercase().trim_end_matches('\\').to_string()
}

impl NoiseCtx {
    pub fn current() -> NoiseCtx {
        let e = |k: &str| std::env::var(k).map(|v| low(&v)).unwrap_or_default();
        let profile = e("USERPROFILE");
        let pd = e("ProgramData");
        let mut own = vec![low(&crate::paths::data_dir().to_string_lossy()), low(&crate::paths::config_dir().to_string_lossy())];
        if let Some(d) = std::env::current_exe().ok().and_then(|x| x.parent().map(|p| low(&p.to_string_lossy()))) {
            own.push(d);
        }
        let mut temp = vec![e("TEMP"), e("TMP"), format!("{}\\appdata\\local\\temp", profile)];
        temp.retain(|t| !t.is_empty());
        NoiseCtx {
            own_dirs: own,
            temp_dirs: temp,
            program_roots: [e("ProgramFiles"), e("ProgramFiles(x86)"), pd.clone(), format!("{}\\appdata\\local", profile), format!("{}\\appdata\\roaming", profile), format!("{}\\appdata\\local\\programs", profile)].into_iter().filter(|s| !s.is_empty() && !s.starts_with("\\appdata")).collect(),
            user_data_roots: ["documents", "desktop", "downloads", "pictures", "music", "videos", "onedrive"].iter().map(|d| format!("{}\\{}", profile, d)).collect(),
            start_roots: vec![format!("{}\\microsoft\\windows\\start menu", pd), format!("{}\\appdata\\roaming\\microsoft\\windows\\start menu", profile), format!("{}\\desktop", profile), format!("{}\\desktop", e("PUBLIC"))],
            no_noise: false,
        }
    }
}

fn inside(p: &str, dir: &str) -> bool {
    !dir.is_empty() && (p == dir || p.starts_with(&format!("{}\\", dir)))
}

/// Is the path background activity (Windows itself, Defender, search, browsers, our own files, other programs' temp files)?
pub fn fs_noise(path: &str, ctx: &NoiseCtx) -> bool {
    if ctx.no_noise {
        return false;
    }
    let p = low(path);
    let b = p.as_bytes();
    if b.len() < 3 || b[1] != b':' {
        return true;
    }
    let rest = &p[2..]; // starts with a backslash
    const PREFIX: &[&str] = &["\\windows\\", "\\$recycle.bin", "\\system volume information", "\\$extend", "\\recovery\\", "\\programdata\\microsoft\\windows defender", "\\programdata\\microsoft\\windows\\wer", "\\programdata\\microsoft\\search", "\\programdata\\microsoft\\diagnosis", "\\programdata\\microsoft\\windows\\apprepository", "\\programdata\\microsoft\\network", "\\programdata\\microsoft\\windows\\sru", "\\programdata\\microsoft\\windows security health", "\\programdata\\microsoft\\windows\\containers", "\\programdata\\microsoft\\windows\\systemdata", "\\program files\\windowsapps", "\\programdata\\microsoft\\windows\\power efficiency diagnostics"];
    if PREFIX.iter().any(|x| rest.starts_with(x)) {
        return true;
    }
    if matches!(rest, "\\pagefile.sys" | "\\hiberfil.sys" | "\\swapfile.sys") || rest.starts_with("\\$") && rest[1..].find('\\').is_none() {
        return true;
    }
    const PART: &[&str] = &["\\softwaredistribution\\", "\\appdata\\local\\temp\\", "\\appdata\\local\\microsoft\\windows\\", "\\appdata\\local\\packages\\", "\\appdata\\local\\google\\chrome\\user data", "\\appdata\\local\\microsoft\\edge\\user data", "\\appdata\\roaming\\mozilla\\firefox", "\\appdata\\local\\mozilla\\firefox", "\\appdata\\roaming\\microsoft\\windows\\recent", "\\appdata\\local\\crashdumps", "\\appdata\\local\\d3dscache", "\\appdata\\local\\microsoft\\windowsapps", "\\appdata\\local\\microsoft\\onedrive", "\\appdata\\roaming\\microsoft\\windows\\cookies", "\\appdata\\local\\temp"];
    if PART.iter().any(|x| rest.contains(x)) {
        return true;
    }
    if rest.ends_with("\\ntuser.dat") || rest.contains("\\ntuser.dat.") || rest.contains("\\ntuser.ini") || rest.ends_with("\\usrclass.dat") || rest.contains("\\usrclass.dat.") {
        return true;
    }
    ctx.own_dirs.iter().chain(ctx.temp_dirs.iter()).any(|d| inside(&p, d))
}

/// Registry subtrees that change all the time without any installer (lowercase, relative to the hive).
const REG_NOISE: &[&str] = &[
    "software\\microsoft\\windows defender",
    "software\\microsoft\\windows\\currentversion\\windowsupdate",
    "software\\microsoft\\windows\\currentversion\\component based servicing",
    "software\\microsoft\\windows\\currentversion\\appx",
    "software\\microsoft\\windows\\currentversion\\explorer",
    "software\\microsoft\\windows\\currentversion\\reliability",
    "software\\microsoft\\windows\\currentversion\\telemetry",
    "software\\microsoft\\windows\\currentversion\\diagnostics",
    "software\\microsoft\\windows\\currentversion\\appmodel",
    "software\\microsoft\\windows\\currentversion\\search",
    "software\\microsoft\\windows\\currentversion\\cloudstore",
    "software\\microsoft\\windows\\currentversion\\internet settings",
    "software\\microsoft\\windows\\currentversion\\notifications",
    "software\\microsoft\\windows\\currentversion\\privacy",
    "software\\microsoft\\windows\\currentversion\\mrt",
    "software\\microsoft\\windows\\currentversion\\immersiveshell",
    "software\\microsoft\\windows\\currentversion\\bits",
    "software\\microsoft\\windows\\currentversion\\deviceaccess",
    "software\\microsoft\\windows\\currentversion\\group policy",
    "software\\microsoft\\windows\\currentversion\\shell extensions\\cached",
    "software\\microsoft\\windows\\currentversion\\ime",
    "software\\microsoft\\windows\\currentversion\\windowsstore",
    "software\\microsoft\\windows\\shell",
    "software\\microsoft\\windows\\windows error reporting",
    "software\\microsoft\\windows nt\\currentversion\\perflib",
    "software\\microsoft\\windows nt\\currentversion\\schedule",
    "software\\microsoft\\windows nt\\currentversion\\appcompatflags",
    "software\\microsoft\\windows nt\\currentversion\\notifications",
    "software\\microsoft\\windows nt\\currentversion\\windows",
    "software\\microsoft\\windows search",
    "software\\microsoft\\systemcertificates",
    "software\\microsoft\\cryptography",
    "software\\microsoft\\sqmclient",
    "software\\microsoft\\wbem",
    "software\\microsoft\\edge",
    "software\\microsoft\\internet explorer",
    "software\\microsoft\\office",
    "software\\microsoft\\input",
    "software\\microsoft\\ctf",
    "software\\microsoft\\multimedia",
    "software\\microsoft\\windowsupdate",
    "software\\classes\\local settings",
    "software\\wow6432node\\microsoft\\windows defender",
    "software\\wow6432node\\microsoft\\windows\\currentversion\\explorer",
    "system\\currentcontrolset\\services\\bam",
    "system\\currentcontrolset\\services\\eventlog",
    "system\\currentcontrolset\\services\\tcpip",
    "system\\currentcontrolset\\services\\w32time",
    "system\\currentcontrolset\\services\\wuauserv",
    "system\\currentcontrolset\\services\\bits",
    "system\\currentcontrolset\\services\\dnscache",
    "system\\currentcontrolset\\services\\netbt",
    "system\\currentcontrolset\\services\\windefend",
    "system\\currentcontrolset\\services\\wdfilter",
    "system\\currentcontrolset\\services\\sense",
    "system\\currentcontrolset\\services\\storsvc",
    "system\\currentcontrolset\\services\\usosvc",
    "system\\currentcontrolset\\services\\wlidsvc",
    "system\\currentcontrolset\\services\\sharedaccess",
];

/// Parts of a noisy subtree that matter (autostart toggles, firewall rules).
const REG_KEEP: &[&str] = &["software\\microsoft\\windows\\currentversion\\explorer\\startupapproved", "system\\currentcontrolset\\services\\sharedaccess\\parameters\\firewallpolicy\\firewallrules"];

/// Does the key belong to background churn? `full` is `HKLM\...` or `HKCU\...`.
pub fn reg_noise(full: &str) -> bool {
    let k = low(full);
    let rest = k.split_once('\\').map(|x| x.1).unwrap_or("");
    if rest.is_empty() {
        return false;
    }
    let related = |keep: &str| inside(rest, keep) || inside(keep, rest);
    if REG_KEEP.iter().any(|k| related(k)) {
        return false;
    }
    REG_NOISE.iter().any(|n| inside(rest, n))
}

// ───────────────────────── snapshots ─────────────────────────

#[derive(Clone, Debug, PartialEq)]
pub struct SVal {
    pub name: String,
    pub ty: u32,
    pub len: u32,
    pub hash: u64,
    /// Kept only for small values (the old value of a modified one must be restorable).
    pub data: Option<Vec<u8>>,
}

fn fnv(b: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for x in b {
        h ^= *x as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

impl SVal {
    fn of(name: &str, v: &Value) -> SVal {
        SVal { name: name.to_string(), ty: v.ty, len: v.data.len() as u32, hash: fnv(&v.data), data: if v.data.len() <= 16_384 { Some(v.data.clone()) } else { None } }
    }
    fn same(&self, o: &SVal) -> bool {
        self.ty == o.ty && self.len == o.len && self.hash == o.hash
    }
}

#[derive(Default)]
pub struct KeySnap {
    pub name: String,
    pub vals: HashMap<String, SVal>,
}

#[derive(Default)]
pub struct RegSnap {
    pub keys: HashMap<String, KeySnap>,
    pub values: u64,
    pub bytes: u64,
}

pub type Roots = Vec<(Hive, String)>;

pub fn default_reg_roots() -> Roots {
    vec![(Hive::Hklm, "SOFTWARE".into()), (Hive::Hkcu, "Software".into()), (Hive::Hklm, "SYSTEM\\CurrentControlSet\\Services".into())]
}

fn walk_reg(h: Hive, sub: &str, snap: &mut RegSnap, depth: u32) {
    let full = join_key(h, sub);
    if depth > 40 || reg_noise(&full) {
        return;
    }
    let Some(k) = Key::open(h, sub) else { return };
    let mut ks = KeySnap { name: full.clone(), vals: HashMap::new() };
    for (n, v) in k.values() {
        snap.bytes += (v.data.len().min(16_384) + n.len() + 48) as u64;
        ks.vals.insert(n.to_lowercase(), SVal::of(&n, &v));
        snap.values += 1;
    }
    snap.bytes += full.len() as u64 + 64;
    snap.keys.insert(full.to_lowercase(), ks);
    for s in k.subkeys() {
        walk_reg(h, &format!("{}\\{}", sub, s), snap, depth + 1);
    }
}

pub fn snapshot_registry(roots: &Roots) -> RegSnap {
    let mut s = RegSnap::default();
    for (h, sub) in roots {
        walk_reg(*h, sub, &mut s, 0);
    }
    s
}

#[derive(Clone, Debug, PartialEq)]
pub enum RegChange {
    KeyCreated(String),
    KeyDeleted(String),
    ValueCreated { key: String, name: String, new: SVal },
    ValueModified { key: String, name: String, old: SVal, new: SVal },
    ValueDeleted { key: String, name: String, old: SVal },
}

fn parent_key(k: &str) -> Option<&str> {
    k.rsplit_once('\\').map(|x| x.0)
}

/// What changed between two snapshots. A created or deleted key is reported once (its top-most key).
pub fn diff_registry(before: &RegSnap, after: &RegSnap) -> Vec<RegChange> {
    let mut out = Vec::new();
    for (lk, a) in &after.keys {
        match before.keys.get(lk) {
            None => {
                if !parent_key(lk).is_some_and(|p| after.keys.contains_key(p) && !before.keys.contains_key(p)) {
                    out.push(RegChange::KeyCreated(a.name.clone()));
                }
            }
            Some(b) => {
                for (ln, v) in &a.vals {
                    match b.vals.get(ln) {
                        None => out.push(RegChange::ValueCreated { key: a.name.clone(), name: v.name.clone(), new: v.clone() }),
                        Some(o) if !o.same(v) => out.push(RegChange::ValueModified { key: a.name.clone(), name: v.name.clone(), old: o.clone(), new: v.clone() }),
                        _ => {}
                    }
                }
                for (ln, v) in &b.vals {
                    if !a.vals.contains_key(ln) {
                        out.push(RegChange::ValueDeleted { key: a.name.clone(), name: v.name.clone(), old: v.clone() });
                    }
                }
            }
        }
    }
    for (lk, b) in &before.keys {
        if !after.keys.contains_key(lk) && !parent_key(lk).is_some_and(|p| before.keys.contains_key(p) && !after.keys.contains_key(p)) {
            out.push(RegChange::KeyDeleted(b.name.clone()));
        }
    }
    out.sort_by(|a, b| format!("{:?}", a).cmp(&format!("{:?}", b)));
    out
}

#[derive(Clone, Debug)]
pub struct FsEntry {
    pub path: String,
    pub dir: bool,
    pub size: u64,
    pub mtime: u64,
}

pub type FsSnap = HashMap<String, FsEntry>;

fn unix_of(t: std::io::Result<std::time::SystemTime>) -> u64 {
    t.ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

/// The fallback when there is no journal: every file below the key folders (links are not followed).
pub fn snapshot_fs(roots: &[PathBuf], ctx: &NoiseCtx) -> FsSnap {
    let mut snap = FsSnap::new();
    let mut stack: Vec<PathBuf> = roots.to_vec();
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            let ps = p.to_string_lossy().to_string();
            if fs_noise(&ps, ctx) {
                continue;
            }
            let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
            if crate::quarantine::is_reparse(&p) {
                continue;
            }
            let dir = md.is_dir();
            snap.insert(low(&ps), FsEntry { path: ps, dir, size: if dir { 0 } else { md.len() }, mtime: unix_of(md.modified()) });
            if dir {
                stack.push(p);
            }
            if snap.len() > 3_000_000 {
                return snap;
            }
        }
    }
    snap
}

#[derive(Clone, Debug)]
pub struct RawFs {
    pub path: String,
    pub dir: bool,
    pub created: bool,
}

pub fn diff_fs(before: &FsSnap, after: &FsSnap) -> Vec<RawFs> {
    let mut v = Vec::new();
    for (k, a) in after {
        match before.get(k) {
            None => v.push(RawFs { path: a.path.clone(), dir: a.dir, created: true }),
            Some(b) if !a.dir && (a.size != b.size || a.mtime != b.mtime) => v.push(RawFs { path: a.path.clone(), dir: false, created: false }),
            _ => {}
        }
    }
    v
}

fn tasks_list(root: &Path) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                stack.push(p);
            } else if let Ok(rel) = p.strip_prefix(root) {
                out.insert(format!("\\{}", rel.to_string_lossy()));
            }
        }
    }
    out
}

// ───────────────────────── attribution ─────────────────────────

/// Absolute folders that appear in a text (a command line, a path value), as they would be registered by an installer.
pub fn dirs_in_text(text: &str) -> Vec<String> {
    let t = expand_env(text).replace('/', "\\");
    let b = t.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 3 <= b.len() {
        if b[i].is_ascii_alphabetic() && b[i + 1] == b':' && b[i + 2] == b'\\' && (i == 0 || !b[i - 1].is_ascii_alphanumeric()) {
            let rest = &t[i..];
            let end = rest.find(['"', '\'', ',', ';', '|', '<', '>', '*', '?']).unwrap_or(rest.len());
            let mut cand = &rest[..end];
            // Drop switches after a space that follows a file name: `C:\x\a.exe /S`.
            if let Some(p) = cand.to_lowercase().find(".exe ").or_else(|| cand.to_lowercase().find(".msi ")) {
                cand = &cand[..p + 4];
            }
            let cand = cand.trim().trim_end_matches('\\');
            let path = Path::new(cand);
            let dir = if path.extension().is_some_and(|e| e.len() <= 5) { path.parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default() } else { cand.to_string() };
            if dir.len() > 3 {
                out.push(dir);
            }
            i += rest.len().min(end).max(3);
        } else {
            i += 1;
        }
    }
    out
}

fn text_of(v: &SVal) -> Option<String> {
    let d = v.data.as_ref()?;
    if !matches!(v.ty, REG_SZ_T | REG_EXPAND_SZ_T | REG_MULTI_SZ_T) {
        return None;
    }
    let u: Vec<u16> = d.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Some(String::from_utf16_lossy(&u).replace('\0', " ").trim().to_string())
}

pub struct Attr<'a> {
    pub ctx: &'a NoiseCtx,
    pub anchors: Vec<String>,
    pub created_dirs: HashSet<String>,
}

impl Attr<'_> {
    fn anchor_ok(&self, dir: &str) -> bool {
        let d = low(dir);
        let b = d.as_bytes();
        if b.len() < 4 || b[1] != b':' || fs_noise(&d, self.ctx) || protect::check_path(dir).is_err() {
            return false;
        }
        let depth = d[3..].split('\\').filter(|s| !s.is_empty()).count();
        depth >= 2 || self.created_dirs.contains(&d)
    }

    fn mentions(&self, text: &str) -> bool {
        let t = low(&expand_env(text));
        self.anchors.iter().any(|a| {
            let mut from = 0;
            while let Some(pos) = t[from..].find(a.as_str()) {
                let end = from + pos + a.len();
                if end == t.len() || matches!(t.as_bytes()[end], b'\\' | b'"' | b' ' | b',' | b';' | b'|' | b'\'') {
                    return true;
                }
                from = end;
            }
            false
        })
    }

    pub fn file(&self, path: &str, dir: bool) -> (Confidence, String) {
        let p = low(path);
        if self.anchors.iter().any(|a| inside(&p, a)) {
            return (Confidence::High, "inside a folder the installer registered".into());
        }
        if p.ends_with(".lnk") && self.ctx.start_roots.iter().any(|r| inside(&p, r)) {
            return (Confidence::Medium, "a shortcut created during the install".into());
        }
        if dir {
            if let Some(parent) = Path::new(&p).parent().map(|x| x.to_string_lossy().to_string()) {
                if self.ctx.program_roots.iter().any(|r| *r == low(&parent)) {
                    return (Confidence::Medium, "a new folder in a program location".into());
                }
            }
            if !self.ctx.user_data_roots.iter().any(|r| inside(&p, r)) {
                return (Confidence::Medium, "a new folder created during the session".into());
            }
        }
        (Confidence::Low, "could not be tied to the installer".into())
    }

    pub fn reg(&self, key: &str, texts: &[String], created_key: bool) -> (Confidence, String) {
        let k = low(key);
        if texts.iter().any(|t| self.mentions(t)) {
            return (Confidence::High, "refers to a folder the installer registered".into());
        }
        if k.contains("\\currentversion\\uninstall\\") && created_key {
            return (Confidence::High, "the program's own uninstall entry".into());
        }
        if created_key {
            if let Some(rest) = ["hklm\\software\\wow6432node\\", "hklm\\software\\", "hkcu\\software\\"].iter().find_map(|p| k.strip_prefix(p)) {
                if rest.matches('\\').count() <= 1 && !rest.starts_with("classes") && !rest.starts_with("microsoft") {
                    return (Confidence::Medium, "a new key under Software".into());
                }
            }
            if k.starts_with("hklm\\system\\currentcontrolset\\services\\") {
                return (Confidence::Medium, "a new service key".into());
            }
        }
        (Confidence::Low, "could not be tied to the installer".into())
    }
}

// ───────────────────────── building the result ─────────────────────────

#[derive(Clone, Debug, Default)]
pub struct Draft {
    pub id: String,
    pub name: String,
    pub installer: String,
    pub started: u64,
    pub finished: u64,
    pub method: String,
    pub notes: Vec<String>,
    pub link_keys: Vec<String>,
    pub items: Vec<TItem>,
    pub stats: Stats,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct Stats {
    pub baseline_ms: u64,
    pub reg_keys: u64,
    pub reg_values: u64,
    pub reg_bytes: u64,
    pub fs_seen: u64,
    pub fs_noise: u64,
    pub finish_ms: u64,
}

pub struct Inputs<'a> {
    pub fs: Vec<RawFs>,
    pub reg: Vec<RegChange>,
    pub new_tasks: Vec<String>,
    pub ctx: &'a NoiseCtx,
    pub tasks_dir: Option<&'a Path>,
}

const MAX_LISTED_ONLY: usize = 2000;

fn mtime_of(p: &str) -> u64 {
    unix_of(std::fs::metadata(p).and_then(|m| m.modified()))
}

fn reg_text(d: &SVal) -> Vec<String> {
    text_of(d).into_iter().collect()
}

fn is_driver_key(key: &str) -> bool {
    let Some((h, sub)) = split_key(key) else { return false };
    let Some(k) = Key::open(h, &sub) else { return false };
    k.get_dword("Type").is_some_and(|t| t & 0x0B != 0) || k.get_string("ImagePath").is_some_and(|p| p.to_lowercase().ends_with(".sys"))
}

/// Turns raw changes into record items with a confidence each.
pub fn build_items(inp: &Inputs) -> (Vec<TItem>, Vec<String>, Vec<String>, u64) {
    let ctx = inp.ctx;
    let mut notes = Vec::new();
    let mut noise = 0u64;
    // 1. Files: drop background noise.
    let fs: Vec<&RawFs> = inp.fs.iter().filter(|f| if fs_noise(&f.path, ctx) { noise += 1; false } else { true }).collect();
    let created_dirs: HashSet<String> = fs.iter().filter(|f| f.dir && f.created).map(|f| low(&f.path)).collect();
    // 2. Anchors: folders the installer registered (uninstall entry, services, Run values, ...), from the registry diff.
    let mut at = Attr { ctx, anchors: Vec::new(), created_dirs };
    let mut texts: Vec<String> = Vec::new();
    for c in &inp.reg {
        match c {
            RegChange::ValueCreated { new, .. } | RegChange::ValueModified { new, .. } => texts.extend(reg_text(new)),
            _ => {}
        }
    }
    // The values of created keys are not listed one by one; read them from the live registry for anchoring.
    for c in &inp.reg {
        if let RegChange::KeyCreated(k) = c {
            collect_texts(k, &mut texts, 0);
        }
    }
    for t in &texts {
        for d in dirs_in_text(t) {
            if at.anchor_ok(&d) {
                let l = low(&d);
                if !at.anchors.contains(&l) {
                    at.anchors.push(l);
                }
            }
        }
    }
    for t in &inp.new_tasks {
        if let Some(dir) = inp.tasks_dir.and_then(|d| std::fs::read_to_string(d.join(t.trim_start_matches('\\'))).ok()).and_then(|x| x.split("<Command>").nth(1).map(|s| s.split("</Command>").next().unwrap_or("").to_string())) {
            for d in dirs_in_text(&dir) {
                if at.anchor_ok(&d) && !at.anchors.contains(&low(&d)) {
                    at.anchors.push(low(&d));
                }
            }
        }
    }
    // 3. Files and folders.
    let mut items: Vec<TItem> = Vec::new();
    let mut id = 0u32;
    let mut next = |items: &mut Vec<TItem>, mut t: TItem| {
        id += 1;
        t.id = id;
        items.push(t);
    };
    let mut files_total = 0u64;
    let mut modified_listed = 0usize;
    let mut sorted: Vec<&&RawFs> = fs.iter().collect();
    sorted.sort_by(|a, b| a.path.len().cmp(&b.path.len()).then(a.path.cmp(&b.path)));
    let mut covered_dirs: Vec<String> = Vec::new();
    for f in sorted {
        let p = low(&f.path);
        let Ok(md) = std::fs::symlink_metadata(&f.path) else { continue };
        if crate::quarantine::is_reparse(Path::new(&f.path)) {
            continue;
        }
        if md.is_dir() != f.dir {
            continue;
        }
        if covered_dirs.iter().any(|d| inside(&p, d)) {
            if !f.dir {
                files_total += 1;
            }
            continue;
        }
        if f.dir {
            if !f.created {
                continue;
            }
            let (conf, why) = at.file(&f.path, true);
            let size = crate::programs::dir_size(Path::new(&f.path), 50_000);
            covered_dirs.push(p);
            next(&mut items, TItem { id: 0, kind: Kind::Dir, change: Change::Created, target: f.path.clone(), value: None, size, mtime: mtime_of(&f.path), conf, confirmed: false, why, old: None, new: None, members: Some(dir_members(Path::new(&f.path))) });
        } else if f.created {
            files_total += 1;
            let (conf, why) = at.file(&f.path, false);
            let kind = if p.ends_with(".lnk") && ctx.start_roots.iter().any(|r| inside(&p, r)) { Kind::Shortcut } else { Kind::File };
            next(&mut items, TItem { id: 0, kind, change: Change::Created, target: f.path.clone(), value: None, size: md.len(), mtime: mtime_of(&f.path), conf, confirmed: false, why, old: None, new: None, members: None });
        } else if modified_listed < MAX_LISTED_ONLY {
            modified_listed += 1;
            let (conf, why) = at.file(&f.path, false);
            next(&mut items, TItem { id: 0, kind: Kind::File, change: Change::Modified, target: f.path.clone(), value: None, size: md.len(), mtime: mtime_of(&f.path), conf, confirmed: false, why: format!("existed before; {}", why), old: None, new: None, members: None });
        }
    }
    // 4. Registry.
    let mut link_keys = Vec::new();
    let (mut big, mut listed) = (0u32, 0usize);
    for c in &inp.reg {
        match c {
            RegChange::KeyCreated(k) => {
                let mut tx = Vec::new();
                collect_texts(k, &mut tx, 0);
                let lk = low(k);
                let svc = lk.strip_prefix("hklm\\system\\currentcontrolset\\services\\").filter(|n| !n.contains('\\'));
                let (kind, target) = match svc {
                    Some(_) => {
                        let name = k.rsplit('\\').next().unwrap_or("").to_string();
                        (if is_driver_key(k) { Kind::Driver } else { Kind::Service }, name)
                    }
                    None => (Kind::RegKey, k.clone()),
                };
                if crate::engine::valid_uninstall_key(k) {
                    link_keys.push(k.clone());
                }
                let (conf, why) = at.reg(k, &tx, true);
                let why = if kind == Kind::Service { format!("service; {}", why) } else { why };
                let members = if kind == Kind::RegKey { Some(key_members(k)) } else { None };
                next(&mut items, TItem { id: 0, kind, change: Change::Created, target, value: None, size: 0, mtime: 0, conf, confirmed: false, why, old: None, new: None, members });
            }
            RegChange::ValueCreated { key, name, new } => {
                let Some(d) = new.data.as_ref() else { continue };
                let (conf, why) = at.reg(key, &reg_text(new), false);
                let why = if low(key).ends_with("firewallrules") { format!("firewall rule; {}", why) } else { why };
                next(&mut items, TItem { id: 0, kind: Kind::RegValue, change: Change::Created, target: key.clone(), value: Some(name.clone()), size: 0, mtime: 0, conf, confirmed: false, why, old: None, new: Some(RegData { ty: new.ty, hex: hex_encode(d) }), members: None });
            }
            RegChange::ValueModified { key, name, old, new } => {
                let (Some(od), Some(nd)) = (old.data.as_ref(), new.data.as_ref()) else {
                    big += 1;
                    continue;
                };
                let (conf, why) = at.reg(key, &reg_text(new), false);
                next(&mut items, TItem { id: 0, kind: Kind::RegValue, change: Change::Modified, target: key.clone(), value: Some(name.clone()), size: 0, mtime: 0, conf, confirmed: false, why, old: Some(RegData { ty: old.ty, hex: hex_encode(od) }), new: Some(RegData { ty: new.ty, hex: hex_encode(nd) }), members: None });
            }
            RegChange::ValueDeleted { key, name, old } => {
                let Some(od) = old.data.as_ref() else { continue };
                if listed < MAX_LISTED_ONLY {
                    listed += 1;
                    next(&mut items, TItem { id: 0, kind: Kind::RegValue, change: Change::Deleted, target: key.clone(), value: Some(name.clone()), size: 0, mtime: 0, conf: Confidence::Low, confirmed: false, why: "removed by the installer; listed only".into(), old: Some(RegData { ty: old.ty, hex: hex_encode(od) }), new: None, members: None });
                }
            }
            RegChange::KeyDeleted(k) => {
                if listed < MAX_LISTED_ONLY {
                    listed += 1;
                    next(&mut items, TItem { id: 0, kind: Kind::RegKey, change: Change::Deleted, target: k.clone(), value: None, size: 0, mtime: 0, conf: Confidence::Low, confirmed: false, why: "removed by the installer; listed only".into(), old: None, new: None, members: None });
                }
            }
        }
    }
    if big > 0 {
        notes.push(format!("{} large registry values changed; they are not listed because their old value is not kept.", big));
    }
    // 5. Scheduled tasks.
    for t in &inp.new_tasks {
        if t.to_lowercase().starts_with("\\microsoft\\") {
            continue;
        }
        let tx = inp.tasks_dir.and_then(|d| std::fs::read_to_string(d.join(t.trim_start_matches('\\'))).ok()).unwrap_or_default();
        let (conf, why) = if at.mentions(&tx) { (Confidence::High, "runs a program in a folder the installer registered".to_string()) } else { (Confidence::Medium, "a scheduled task created during the install".to_string()) };
        next(&mut items, TItem { id: 0, kind: Kind::Task, change: Change::Created, target: t.clone(), value: None, size: 0, mtime: 0, conf, confirmed: false, why, old: None, new: None, members: None });
    }
    if files_total > 0 {
        notes.push(format!("{} files were created below the recorded folders and are covered by them.", files_total));
    }
    (items, notes, link_keys, noise)
}

fn collect_texts(key: &str, out: &mut Vec<String>, depth: u32) {
    if depth > 6 || out.len() > 5000 {
        return;
    }
    let Some((h, sub)) = split_key(key) else { return };
    let Some(k) = Key::open(h, &sub) else { return };
    for (_, v) in k.values() {
        if matches!(v.ty, REG_SZ_T | REG_EXPAND_SZ_T | REG_MULTI_SZ_T) && v.data.len() < 4096 {
            let u: Vec<u16> = v.data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            out.push(String::from_utf16_lossy(&u).replace('\0', " ").trim().to_string());
        }
    }
    for s in k.subkeys() {
        collect_texts(&format!("{}\\{}", key, s), out, depth + 1);
    }
}

impl Draft {
    /// The items as the window shows them (ids are the record's item ids).
    pub fn ui_items(&self) -> Vec<Item> {
        self.items
            .iter()
            .map(|t| {
                let listed = t.change != Change::Created;
                let what = match t.change {
                    Change::Created => "created",
                    Change::Modified => "changed",
                    Change::Deleted => "removed",
                };
                Item { id: t.id, kind: t.kind, target: t.target.clone(), value: t.value.clone(), size: t.size, confidence: t.conf, reason: format!("{} by the installer; {}", what, t.why), shared_kept: false, user_data: t.kind == Kind::File && protect::is_user_data(&t.target), shared_with: String::new(), shared_similar: false, listed_only: listed && t.kind != Kind::RegValue || t.change == Change::Deleted }
            })
            .collect()
    }

    /// The record to store: only the items the user kept. A Low item that was kept by hand is marked confirmed.
    pub fn into_record(self, keep: &[u32], name: &str) -> TrackedRecord {
        let items = self.items.into_iter().filter(|i| keep.contains(&i.id)).map(|mut i| {
            i.confirmed = i.conf == Confidence::Low;
            i
        }).collect();
        TrackedRecord { version: RECORD_VERSION, id: self.id, name: name.to_string(), installer: self.installer, started: self.started, finished: self.finished, method: self.method, notes: self.notes, link_keys: self.link_keys, items }
    }
}

// ───────────────────────── the session ─────────────────────────

#[derive(Clone)]
pub struct TrackOpts {
    pub reg_roots: Roots,
    pub fs_roots: Vec<PathBuf>,
    pub use_usn: bool,
    pub tasks_dir: Option<PathBuf>,
    pub ctx: NoiseCtx,
}

impl TrackOpts {
    pub fn system() -> TrackOpts {
        let e = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty()).map(PathBuf::from);
        let mut roots: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)", "ProgramData"].iter().filter_map(|k| e(k)).collect();
        if let Some(p) = e("APPDATA") {
            roots.push(p);
        }
        if let Some(p) = e("LOCALAPPDATA") {
            roots.push(p);
        }
        if let Some(p) = e("USERPROFILE") {
            roots.push(p.join("Desktop"));
        }
        if let Some(p) = e("PUBLIC") {
            roots.push(p.join("Desktop"));
        }
        TrackOpts { reg_roots: default_reg_roots(), fs_roots: roots, use_usn: true, tasks_dir: Some(PathBuf::from(std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into())).join("System32\\Tasks")), ctx: NoiseCtx::current() }
    }
}

struct UsnRun {
    stop: Arc<AtomicBool>,
    progress: Arc<Mutex<(u64, bool)>>,
    thread: Option<std::thread::JoinHandle<Vec<RawFs>>>,
    pub starts: Vec<(char, u64, i64)>,
}

impl Drop for UsnRun {
    fn drop(&mut self) {
        // A session that is dropped (cancelled, or its owner went away) stops reading the journal.
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl UsnRun {
    fn spawn(mut vols: Vec<usn::Volume>) -> UsnRun {
        let stop = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(Mutex::new((0u64, false)));
        let starts = vols.iter().map(|v| (v.letter, v.journal_id, v.start)).collect();
        let (s2, p2) = (stop.clone(), progress.clone());
        let thread = std::thread::spawn(move || {
            let mut accs: Vec<usn::Accumulator> = vols.iter().map(|_| usn::Accumulator::default()).collect();
            loop {
                let last = s2.load(Ordering::SeqCst);
                for (v, a) in vols.iter_mut().zip(accs.iter_mut()) {
                    match v.read_new(a) {
                        Ok(_) => {}
                        Err(wrapped) => p2.lock().unwrap().1 |= wrapped,
                    }
                }
                p2.lock().unwrap().0 = accs.iter().map(|a| a.files.len() as u64).sum();
                if last {
                    break;
                }
                for _ in 0..10 {
                    if s2.load(Ordering::SeqCst) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
            let mut out = Vec::new();
            for (v, a) in vols.iter().zip(accs.iter()) {
                for (frn, agg) in &a.files {
                    if agg.deleted() || !(agg.created() || agg.changed()) {
                        continue;
                    }
                    if let Some(p) = v.path_of(*frn) {
                        out.push(RawFs { path: p, dir: agg.is_dir(), created: agg.created() });
                    }
                }
            }
            out
        });
        UsnRun { stop, progress, thread: Some(thread), starts }
    }

    fn finish(mut self) -> (Vec<RawFs>, bool) {
        self.stop.store(true, Ordering::SeqCst);
        let v = self.thread.take().and_then(|t| t.join().ok()).unwrap_or_default();
        let wrapped = self.progress.lock().unwrap().1;
        (v, wrapped)
    }
}

pub struct Tracker {
    pub id: String,
    pub name: String,
    pub installer: String,
    pub started: u64,
    opts: TrackOpts,
    reg_before: RegSnap,
    reg_known: bool,
    tasks_before: HashSet<String>,
    fs_before: Option<FsSnap>,
    usn: Option<UsnRun>,
    pub notes: Vec<String>,
    pub stats: Stats,
}

impl Tracker {
    pub fn start(id: &str, name: &str, installer: &str, opts: TrackOpts) -> Result<Tracker, String> {
        let t0 = std::time::Instant::now();
        let mut notes = Vec::new();
        let mut vols = Vec::new();
        let mut journal_ok = opts.use_usn;
        if opts.use_usn {
            let letters = usn::fixed_ntfs_volumes();
            for c in &letters {
                match usn::Volume::open(*c) {
                    Ok(v) => vols.push(v),
                    Err(usn::OpenError::NotActive) => {
                        journal_ok = false;
                        notes.push(format!("The change journal of drive {}: is switched off, so a snapshot of the key folders is used for files instead. It can miss changes outside those folders.", c));
                        break;
                    }
                    Err(usn::OpenError::Other(e)) => {
                        journal_ok = false;
                        notes.push(format!("The change journal of drive {}: could not be used ({}), so a snapshot of the key folders is used for files instead.", c, e));
                        break;
                    }
                }
            }
            if vols.is_empty() {
                journal_ok = false;
            }
        }
        let fs_before = if journal_ok { None } else { Some(snapshot_fs(&opts.fs_roots, &opts.ctx)) };
        let reg_before = snapshot_registry(&opts.reg_roots);
        let tasks_before = opts.tasks_dir.as_deref().map(tasks_list).unwrap_or_default();
        let usn = if journal_ok { Some(UsnRun::spawn(vols)) } else { None };
        let stats = Stats { baseline_ms: t0.elapsed().as_millis() as u64, reg_keys: reg_before.keys.len() as u64, reg_values: reg_before.values, reg_bytes: reg_before.bytes, ..Default::default() };
        Ok(Tracker { id: id.into(), name: name.into(), installer: installer.into(), started: now_secs(), opts, reg_before, reg_known: true, tasks_before, fs_before, usn, notes, stats })
    }

    pub fn method(&self) -> &'static str {
        if self.usn.is_some() { "usn" } else { "snapshot" }
    }

    /// `(files seen so far, journal wrapped)`.
    pub fn live(&self) -> (u64, bool) {
        self.usn.as_ref().map(|u| *u.progress.lock().unwrap()).unwrap_or((0, false))
    }

    pub fn usn_starts(&self) -> Vec<(char, u64, i64)> {
        self.usn.as_ref().map(|u| u.starts.clone()).unwrap_or_default()
    }

    pub fn finish(self) -> Draft {
        let t0 = std::time::Instant::now();
        let mut notes = self.notes.clone();
        let method = self.method().to_string();
        let (fs, wrapped) = match self.usn {
            Some(u) => u.finish(),
            None => (diff_fs(self.fs_before.as_ref().unwrap_or(&FsSnap::new()), &snapshot_fs(&self.opts.fs_roots, &self.opts.ctx)), false),
        };
        crate::log::info(&format!("tracking: {} file changes resolved after {} ms", fs.len(), t0.elapsed().as_millis()));
        if wrapped {
            notes.push("The change journal wrapped during the session, so the file list may be incomplete.".into());
        }
        let reg = if self.reg_known { diff_registry(&self.reg_before, &snapshot_registry(&self.opts.reg_roots)) } else { Vec::new() };
        crate::log::info(&format!("tracking: registry compared, {} changes, after {} ms", reg.len(), t0.elapsed().as_millis()));
        let after_tasks = self.opts.tasks_dir.as_deref().map(tasks_list).unwrap_or_default();
        let mut new_tasks: Vec<String> = after_tasks.difference(&self.tasks_before).cloned().collect();
        new_tasks.sort();
        let fs_seen = fs.len() as u64;
        let (items, n2, link_keys, noise) = build_items(&Inputs { fs, reg, new_tasks, ctx: &self.opts.ctx, tasks_dir: self.opts.tasks_dir.as_deref() });
        notes.extend(n2);
        notes.push("The file and registry logs do not say which program made a change. Changes that could not be tied to the installer are marked Low and are not selected.".into());
        let mut stats = self.stats.clone();
        stats.fs_seen = fs_seen;
        stats.fs_noise = noise;
        stats.finish_ms = t0.elapsed().as_millis() as u64;
        Draft { id: self.id, name: self.name, installer: self.installer, started: self.started, finished: now_secs(), method, notes, link_keys, items, stats }
    }

    /// Finishes an interrupted session from its saved journal positions. The registry baseline is gone, so only
    /// files can be recovered, and the result says so.
    pub fn resume(id: &str, name: &str, installer: &str, started: u64, starts: &[(char, u64, i64)], opts: TrackOpts) -> Result<Tracker, String> {
        let mut vols = Vec::new();
        let mut notes = vec!["This session was interrupted. Only files could be recovered: the registry, services and tasks changes of the install are not available.".to_string()];
        for (c, jid, start) in starts {
            let mut v = usn::Volume::open(*c).map_err(|_| format!("the change journal of drive {}: is not available", c))?;
            if v.journal_id != *jid {
                notes.push(format!("The change journal of drive {}: was recreated, so its files are not available.", c));
                continue;
            }
            v.next = *start;
            v.start = *start;
            vols.push(v);
        }
        if vols.is_empty() {
            return Err("no change journal could be read for this session".into());
        }
        let usn = Some(UsnRun::spawn(vols));
        Ok(Tracker { id: id.into(), name: name.into(), installer: installer.into(), started, opts, reg_before: RegSnap::default(), reg_known: false, tasks_before: HashSet::new(), fs_before: None, usn, notes, stats: Stats::default() })
    }
}

#[cfg(test)]
mod tests;
