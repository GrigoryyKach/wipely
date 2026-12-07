//! The leftover scan: given the evidence collected from an uninstall entry, find files, registry keys,
//! services, tasks and shortcuts that belong to the program, with a confidence and a plain-words reason.
//! The scan only reads. It never matches on a publisher alone and applies the neighbour test.

use crate::matching::*;
use crate::programs::{self, Program, Source, parse_command};
use crate::protect;
use crate::registry::*;
use crate::util::expand_env;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Mode {
    #[default]
    Safe,
    Moderate,
    Advanced,
}

impl Mode {
    pub const ALL: [Mode; 3] = [Mode::Safe, Mode::Moderate, Mode::Advanced];
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Dir,
    File,
    Shortcut,
    RegKey,
    RegValue,
    /// A SharedDLLs counter: decremented, removed when it reaches zero.
    SharedDll,
    Service,
    Task,
    /// Listed only, never removed.
    Driver,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Group {
    Files,
    Registry,
    Services,
    Shortcuts,
}

impl Kind {
    pub fn group(self) -> Group {
        match self {
            Kind::Dir | Kind::File => Group::Files,
            Kind::Shortcut => Group::Shortcuts,
            Kind::RegKey | Kind::RegValue | Kind::SharedDll => Group::Registry,
            Kind::Service | Kind::Task | Kind::Driver => Group::Services,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Item {
    pub id: u32,
    pub kind: Kind,
    /// Path, registry key (`HKLM\...`), service name or task path.
    pub target: String,
    /// Value name for `RegValue` and `SharedDll`.
    pub value: Option<String>,
    pub size: u64,
    pub confidence: Confidence,
    pub reason: String,
    /// Another installed program uses it: shown, never offered.
    pub shared_kept: bool,
    /// A file with a user-data extension: never pre-selected.
    pub user_data: bool,
    /// The other program that keeps it (`shared_kept`), by name.
    #[serde(default)]
    pub shared_with: String,
    /// Kept only because its name is similar to another program's, not because it is really shared.
    #[serde(default)]
    pub shared_similar: bool,
    /// Shown for information only (a tracked change that must not be undone, such as a file that existed before).
    #[serde(default)]
    pub listed_only: bool,
}

impl Item {
    pub fn group(&self) -> Group {
        self.kind.group()
    }
    pub fn selectable(&self) -> bool {
        !self.shared_kept && !self.listed_only && self.kind != Kind::Driver
    }
    /// A kept item can be ticked by hand, after a confirmation, in Advanced mode only.
    pub fn unlockable(&self, mode: Mode) -> bool {
        self.shared_kept && self.kind != Kind::Driver && mode == Mode::Advanced
    }
    /// Pre-selection in a scan mode. Nothing below High in Safe, nothing Low ever, no user data, no shared items.
    pub fn preselected(&self, mode: Mode) -> bool {
        if !self.selectable() || self.user_data {
            return false;
        }
        match (self.confidence, mode) {
            (Confidence::High, _) => true,
            (Confidence::Medium, Mode::Moderate | Mode::Advanced) => true,
            _ => false,
        }
    }
    /// Is the item visible in the mode? Low confidence only in Advanced.
    pub fn visible(&self, mode: Mode) -> bool {
        self.confidence != Confidence::Low || mode == Mode::Advanced || self.shared_kept
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Other {
    pub name: String,
    pub publisher: String,
    pub install_location: Option<String>,
    pub id: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct UserDirs {
    pub profile: String,
    pub appdata: String,
    pub localappdata: String,
    pub locallow: String,
    pub temp: String,
    pub desktop: String,
    pub public_desktop: String,
    pub start_user: String,
    pub start_common: String,
    pub pins: String,
    pub program_files: String,
    pub program_files_x86: String,
    pub program_data: String,
    pub windir: String,
}

impl UserDirs {
    pub fn current() -> UserDirs {
        let e = |k: &str| std::env::var(k).unwrap_or_default();
        let profile = e("USERPROFILE");
        let appdata = e("APPDATA");
        let local = e("LOCALAPPDATA");
        let pd = e("ProgramData");
        UserDirs {
            locallow: if local.is_empty() { String::new() } else { format!("{}Low", local) },
            temp: e("TEMP"),
            desktop: if profile.is_empty() { String::new() } else { format!("{}\\Desktop", profile) },
            public_desktop: format!("{}\\Desktop", e("PUBLIC")),
            start_user: format!("{}\\Microsoft\\Windows\\Start Menu\\Programs", appdata),
            start_common: format!("{}\\Microsoft\\Windows\\Start Menu\\Programs", pd),
            pins: format!("{}\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned", appdata),
            program_files: e("ProgramFiles"),
            program_files_x86: e("ProgramFiles(x86)"),
            program_data: pd,
            windir: e("WINDIR"),
            profile,
            appdata,
            localappdata: local,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Evidence {
    pub name: String,
    pub publisher: String,
    pub install_location: Option<String>,
    pub exe_names: Vec<String>,
    pub exe_paths: Vec<String>,
    pub product_code: Option<String>,
    pub key_path: Option<String>,
    pub program_id: String,
    pub others: Vec<Other>,
    pub dirs: UserDirs,
    /// A recorded change list (W3). When set it is authoritative and replaces the search.
    pub tracked: Option<Vec<Item>>,
}

/// Gathers the evidence before the uninstaller runs (it removes the exe files we learn names from).
pub fn collect_evidence(p: &Program, all: &[Program]) -> Evidence {
    let mut install = p.install_location.clone().map(|s| s.trim_end_matches('\\').to_string()).filter(|s| !s.is_empty());
    let mut exe_paths = Vec::new();
    for s in [p.display_icon.as_deref().and_then(programs::icon_path), p.uninstall_string.as_deref().and_then(parse_command).map(|c| c.exe)].into_iter().flatten() {
        if s.to_lowercase().ends_with(".exe") && !s.to_lowercase().contains("msiexec") {
            exe_paths.push(s);
        }
    }
    if install.is_none() {
        // Infer the folder from the uninstaller or icon path when it looks like the program's own folder.
        for s in &exe_paths {
            if let Some(dir) = Path::new(s).parent() {
                let d = dir.to_string_lossy().to_string();
                if protect::check_path(&d).is_ok() && name_strength(dir.file_name().and_then(|x| x.to_str()).unwrap_or(""), &p.name) >= Strength::Strong {
                    install = Some(d);
                    break;
                }
            }
        }
    }
    let mut exe_names: Vec<String> = exe_paths.iter().filter_map(|s| Path::new(s).file_name().map(|n| n.to_string_lossy().to_lowercase())).collect();
    if let Some(dir) = &install {
        collect_exes(Path::new(dir), 0, &mut exe_names, &mut exe_paths);
    }
    exe_names.sort();
    exe_names.dedup();
    exe_paths.sort();
    exe_paths.dedup();
    let others = all
        .iter()
        .filter(|o| o.id != p.id)
        .map(|o| Other { name: o.name.clone(), publisher: o.publisher.clone(), install_location: o.install_location.clone(), id: o.id.clone() })
        .collect();
    Evidence {
        name: p.name.clone(),
        publisher: p.publisher.clone(),
        install_location: install,
        exe_names,
        exe_paths,
        product_code: p.product_code.clone(),
        key_path: p.key_path.clone(),
        program_id: p.id.clone(),
        others,
        dirs: UserDirs::current(),
        tracked: None,
    }
}

fn collect_exes(dir: &Path, depth: usize, names: &mut Vec<String>, paths: &mut Vec<String>) {
    if depth > 3 || names.len() > 400 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = e.path();
        if ft.is_dir() {
            collect_exes(&p, depth + 1, names, paths);
        } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("exe")) {
            names.push(e.file_name().to_string_lossy().to_lowercase());
            paths.push(p.to_string_lossy().to_string());
        }
    }
}

struct Ctx<'a> {
    ev: &'a Evidence,
    items: Vec<Item>,
    next: u32,
    install: Option<String>,
    notes: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ScanResult {
    pub items: Vec<Item>,
    pub notes: Vec<String>,
}

fn lc(s: &str) -> String {
    protect::norm_lower(s).unwrap_or_else(|| s.to_lowercase())
}

impl<'a> Ctx<'a> {
    fn inside_install(&self, path: &str) -> bool {
        match &self.install {
            Some(i) => protect::is_inside(path, i),
            None => false,
        }
    }

    /// Does `text` (a command line, a value) mention the install folder?
    fn mentions_install(&self, text: &str) -> bool {
        let Some(i) = &self.install else { return false };
        let t = expand_env(text).to_lowercase().replace('/', "\\");
        let i = i.trim_end_matches('\\');
        // Match on a boundary so `C:\A\b` does not match `C:\A\bc`.
        let mut from = 0;
        while let Some(pos) = t[from..].find(i) {
            let end = from + pos + i.len();
            if end == t.len() || matches!(t.as_bytes()[end], b'\\' | b'"' | b' ' | b',' | b';' | b'|' | b'\'') {
                return true;
            }
            from = end;
        }
        false
    }

    fn others_for(&self, name_or_path: &str, as_publisher_folder: bool) -> Option<&'a Other> {
        let ev = self.ev;
        let np = protect::norm_lower(name_or_path);
        for o in &ev.others {
            if let (Some(loc), Some(p)) = (&o.install_location, &np) {
                let l = lc(loc);
                if !l.is_empty() && (l == *p || l.starts_with(&format!("{}\\", p)) || p.starts_with(&format!("{}\\", l.trim_end_matches('\\')))) {
                    return Some(o);
                }
            }
            if as_publisher_folder && !is_system_publisher(&o.publisher) && same_publisher(&o.publisher, &ev.publisher) {
                return Some(o);
            }
        }
        None
    }

    fn other_matching_name(&self, folder_name: &str, ours: Strength) -> Option<&'a Other> {
        self.ev.others.iter().find(|o| {
            let s = name_strength(folder_name, &o.name);
            s != Strength::None && s >= ours && key(&o.name) != key(&self.ev.name)
        })
    }

    fn add(&mut self, kind: Kind, target: &str, value: Option<&str>, conf: Confidence, reason: String) -> Option<usize> {
        // Protection list first: a blocked target is never offered.
        let allowed = match kind {
            Kind::Dir | Kind::File | Kind::Shortcut => protect::check_path(target),
            Kind::RegKey => protect::check_key(target),
            Kind::RegValue | Kind::SharedDll => protect::check_value(target, value.unwrap_or("")),
            Kind::Service => protect::check_service(target),
            Kind::Task => if target.to_lowercase().starts_with("\\microsoft\\") { Err("a Windows task".into()) } else { Ok(()) },
            Kind::Driver => Ok(()),
        };
        if allowed.is_err() {
            return None;
        }
        let key_of = |i: &Item| (i.kind, lc(&i.target), i.value.clone());
        let new_key = (kind, if matches!(kind, Kind::Dir | Kind::File | Kind::Shortcut) { lc(target) } else { target.to_lowercase() }, value.map(|s| s.to_string()));
        for (idx, it) in self.items.iter_mut().enumerate() {
            let k = key_of(it);
            let same = k.0 == new_key.0 && (k.1 == new_key.1 || k.1 == target.to_lowercase()) && k.2 == new_key.2;
            if same {
                if conf > it.confidence {
                    it.confidence = conf;
                    it.reason = reason;
                }
                return Some(idx);
            }
        }
        let size = match kind {
            Kind::Dir => programs::dir_size(Path::new(target), 15_000),
            Kind::File | Kind::Shortcut => std::fs::metadata(target).map(|m| m.len()).unwrap_or(0),
            _ => 0,
        };
        let user_data = matches!(kind, Kind::File) && protect::is_user_data(target);
        self.next += 1;
        self.items.push(Item { id: self.next, kind, target: target.to_string(), value: value.map(|s| s.to_string()), size, confidence: conf, reason, shared_kept: false, user_data, shared_with: String::new(), shared_similar: false, listed_only: false });
        Some(self.items.len() - 1)
    }

    /// `similar`: kept only because the name resembles another program's; otherwise it really is that program's.
    fn mark_shared(&mut self, idx: usize, other: &Other, similar: bool) {
        let it = &mut self.items[idx];
        it.shared_kept = true;
        it.shared_similar = similar;
        it.shared_with = other.name.clone();
        it.reason = if similar {
            format!("{}; the name is similar to another installed program (\"{}\"), so it isn't removed automatically", it.reason, other.name)
        } else {
            format!("{} (shared with \"{}\", kept)", it.reason, other.name)
        };
    }
}

pub fn scan(ev: &Evidence) -> ScanResult {
    if let Some(t) = &ev.tracked {
        return ScanResult { items: t.clone(), notes: vec!["The recorded change list of a tracked install is used.".into()] };
    }
    let install = ev.install_location.as_deref().and_then(|s| protect::norm_lower(s));
    let mut cx = Ctx { ev, items: Vec::new(), next: 0, install, notes: Vec::new() };
    scan_install_folder(&mut cx);
    scan_file_roots(&mut cx);
    scan_shortcuts(&mut cx);
    scan_registry(&mut cx);
    scan_services(&mut cx);
    scan_tasks(&mut cx);
    finalize(cx)
}

fn finalize(mut cx: Ctx) -> ScanResult {
    // Drop items covered by a removable folder or key item.
    let snapshot: Vec<(Kind, String, bool)> = cx.items.iter().map(|i| (i.kind, i.target.clone(), i.shared_kept)).collect();
    let covered = |it: &Item| -> bool {
        snapshot.iter().any(|(k, t, shared)| {
            if *shared || (*k == it.kind && *t == it.target) {
                return false;
            }
            match (*k, it.kind) {
                (Kind::Dir, Kind::Dir | Kind::File | Kind::Shortcut) => protect::is_inside(&it.target, t),
                (Kind::RegKey, Kind::RegKey | Kind::RegValue | Kind::SharedDll) => {
                    let tl = t.to_lowercase();
                    let il = it.target.to_lowercase();
                    il == tl || il.starts_with(&format!("{}\\", tl))
                }
                _ => false,
            }
        })
    };
    let keep: Vec<bool> = cx.items.iter().map(|i| !covered(i)).collect();
    let mut it = keep.iter();
    cx.items.retain(|_| *it.next().unwrap());
    cx.items.sort_by(|a, b| {
        (a.group() as u8).cmp(&(b.group() as u8)).then(b.confidence.cmp(&a.confidence)).then(a.target.to_lowercase().cmp(&b.target.to_lowercase()))
    });
    for (i, item) in cx.items.iter_mut().enumerate() {
        item.id = i as u32 + 1;
    }
    ScanResult { items: cx.items, notes: cx.notes }
}

// ───────────────────────── files ─────────────────────────

fn scan_install_folder(cx: &mut Ctx) {
    let Some(dir) = cx.ev.install_location.clone() else { return };
    let dir = dir.trim_end_matches('\\').to_string();
    if !Path::new(&dir).is_dir() {
        return;
    }
    if let Err(e) = protect::check_path(&dir) {
        cx.notes.push(format!("The install folder is protected ({}), so it is not offered.", e));
        return;
    }
    let idx = cx.add(Kind::Dir, &dir, None, Confidence::High, "the program's install folder".into());
    if let Some(idx) = idx {
        // Another program installed inside this folder keeps it.
        let np = lc(&dir);
        if let Some(o) = cx.ev.others.iter().find(|o| o.install_location.as_deref().is_some_and(|l| {
            let l = lc(l);
            !l.is_empty() && l != np && l.starts_with(&format!("{}\\", np))
        })) {
            cx.mark_shared(idx, o, false);
        }
    }
    // The vendor folder above the install folder.
    if let Some(parent) = Path::new(&dir).parent() {
        let pname = parent.file_name().and_then(|x| x.to_str()).unwrap_or("");
        if is_publisher_folder(pname, &cx.ev.publisher) {
            vendor_folder_cleanup(cx, parent, &[dir.clone()]);
        }
    }
}

/// After the program's own subfolders are known, offer the vendor folder when nothing else lives in it
/// and no other installed program has the same publisher; otherwise report it as shared and kept.
fn vendor_folder_cleanup(cx: &mut Ctx, vendor: &Path, ours: &[String]) {
    let vs = vendor.to_string_lossy().to_string();
    if protect::check_path(&vs).is_err() {
        return;
    }
    let ours_l: Vec<String> = ours.iter().map(|o| lc(o)).collect();
    let rd = match std::fs::read_dir(vendor) {
        Ok(r) => r,
        Err(_) => return,
    };
    let rest: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| !ours_l.contains(&lc(&p.to_string_lossy()))).collect();
    let other = cx.others_for(&vs, true);
    if let Some(o) = other {
        if let Some(idx) = cx.add(Kind::Dir, &vs, None, Confidence::Low, "the publisher's folder".into()) {
            cx.mark_shared(idx, o, false);
        }
        return;
    }
    if rest.is_empty() {
        cx.add(Kind::Dir, &vs, None, Confidence::Medium, "the publisher's folder, empty once this program is removed".into());
    }
}

fn read_dirs(p: &str) -> Vec<(String, PathBuf)> {
    let mut v = Vec::new();
    if p.is_empty() {
        return v;
    }
    if let Ok(rd) = std::fs::read_dir(p) {
        for e in rd.flatten() {
            if e.file_type().map(|t| t.is_dir() && !t.is_symlink()).unwrap_or(false) {
                v.push((e.file_name().to_string_lossy().to_string(), e.path()));
            }
        }
    }
    v
}

fn scan_file_roots(cx: &mut Ctx) {
    let d = cx.ev.dirs.clone();
    let roots: Vec<(String, &str)> = vec![
        (d.program_files.clone(), "Program Files"),
        (d.program_files_x86.clone(), "Program Files (x86)"),
        (d.program_data.clone(), "ProgramData"),
        (d.appdata.clone(), "AppData\\Roaming"),
        (d.localappdata.clone(), "AppData\\Local"),
        (d.locallow.clone(), "AppData\\LocalLow"),
        (format!("{}\\Programs", d.localappdata), "AppData\\Local\\Programs"),
    ];
    let publisher_ok = !is_system_publisher(&cx.ev.publisher);
    let name = cx.ev.name.clone();
    for (root, label) in roots {
        if root.is_empty() || !Path::new(&root).is_dir() {
            continue;
        }
        for (n, path) in read_dirs(&root) {
            let ps = path.to_string_lossy().to_string();
            if cx.inside_install(&ps) {
                continue;
            }
            // 1. Publisher\Name
            if publisher_ok && is_publisher_folder(&n, &cx.ev.publisher) {
                let mut ours = Vec::new();
                for (cn, cp) in read_dirs(&ps) {
                    let st = name_strength(&cn, &name);
                    if st >= Strength::Strong {
                        let cs = cp.to_string_lossy().to_string();
                        let conf = if st == Strength::Exact { Confidence::High } else { Confidence::Medium };
                        if cx.add(Kind::Dir, &cs, None, conf, format!("{}\\{} matches the publisher and the program name in {}", n, cn, label)).is_some() {
                            ours.push(cs);
                        }
                    }
                }
                if !ours.is_empty() {
                    vendor_folder_cleanup(cx, &path, &ours);
                }
                continue;
            }
            // 2. A folder named like the program
            let st = name_strength(&n, &name);
            if st == Strength::None {
                continue;
            }
            let shared = cx.others_for(&ps, false).map(|o| (o, false)).or_else(|| cx.other_matching_name(&n, st).map(|o| (o, true)));
            let (conf, why) = match st {
                Strength::Exact if publisher_ok => (Confidence::Medium, format!("the folder name matches the program name, in {}", label)),
                Strength::Exact => (Confidence::Low, format!("the folder name matches the name of a Microsoft program, in {}", label)),
                Strength::Strong => (Confidence::Low, format!("the folder name resembles the program name, in {}", label)),
                _ => (Confidence::Low, format!("a loose name match, in {}", label)),
            };
            // Medium needs the publisher not to be shared with other programs; otherwise it is only a guess.
            let conf = if conf == Confidence::Medium && cx.ev.others.iter().any(|o| publisher_ok && same_publisher(&o.publisher, &cx.ev.publisher) && name_strength(&n, &o.name) >= st) { Confidence::Low } else { conf };
            if let Some(idx) = cx.add(Kind::Dir, &ps, None, conf, why) {
                if let Some((o, similar)) = shared {
                    cx.mark_shared(idx, o, similar);
                }
            }
        }
    }
    // %TEMP%\<Name>*
    let tk = key(&name);
    if tk.len() >= 6 && !d.temp.is_empty() {
        if let Ok(rd) = std::fs::read_dir(&d.temp) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if key(&n).starts_with(&tk) {
                    let p = e.path().to_string_lossy().to_string();
                    let kind = if e.file_type().map(|t| t.is_dir()).unwrap_or(false) { Kind::Dir } else { Kind::File };
                    cx.add(kind, &p, None, Confidence::Medium, "a temporary file or folder named like the program".into());
                }
            }
        }
    }
}

// ───────────────────────── shortcuts ─────────────────────────

fn walk_lnk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 3 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = e.path();
        if ft.is_dir() {
            walk_lnk(&p, depth + 1, out);
        } else if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("lnk")) {
            out.push(p);
        }
    }
}

fn scan_shortcuts(cx: &mut Ctx) {
    let d = cx.ev.dirs.clone();
    let zones = [d.start_user.clone(), d.start_common.clone(), d.desktop.clone(), d.public_desktop.clone(), format!("{}\\TaskBar", d.pins), format!("{}\\StartMenu", d.pins)];
    let mut matched: HashSet<String> = HashSet::new();
    for z in zones.iter().filter(|z| !z.is_empty()) {
        let mut files = Vec::new();
        walk_lnk(Path::new(z), 0, &mut files);
        for f in files {
            let fs_ = f.to_string_lossy().to_string();
            let Some(target) = crate::winrt::resolve_lnk(&fs_) else { continue };
            let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("").to_string();
            let target_exists = Path::new(&target).exists();
            if cx.inside_install(&target) && !target.is_empty() {
                if cx.add(Kind::Shortcut, &fs_, None, Confidence::High, format!("the shortcut points to {}", target)).is_some() {
                    matched.insert(lc(&fs_));
                }
            } else if !target_exists {
                let tname = Path::new(&target).file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
                let by_exe = !tname.is_empty() && cx.ev.exe_names.contains(&tname);
                let by_name = name_strength(&stem, &cx.ev.name) >= Strength::Strong;
                if (by_exe || by_name) && cx.other_matching_name(&stem, Strength::Strong).is_none() {
                    if cx.add(Kind::Shortcut, &fs_, None, Confidence::Medium, format!("the shortcut's target no longer exists ({})", target)).is_some() {
                        matched.insert(lc(&fs_));
                    }
                }
            }
        }
        // A start-menu folder that held nothing but this program's shortcuts.
        for (n, p) in read_dirs(z) {
            let ps = p.to_string_lossy().to_string();
            let mut children = Vec::new();
            if let Ok(rd) = std::fs::read_dir(&p) {
                for e in rd.flatten() {
                    children.push(e.path().to_string_lossy().to_string());
                }
            }
            if !children.is_empty() && children.iter().all(|c| matched.contains(&lc(c))) {
                cx.add(Kind::Shortcut, &ps, None, Confidence::Medium, format!("the start-menu folder \"{}\" only holds this program's shortcuts", n));
            }
        }
    }
}

// ───────────────────────── registry ─────────────────────────

fn str_inside(cx: &Ctx, v: &str) -> bool {
    cx.mentions_install(v)
}

fn scan_registry(cx: &mut Ctx) {
    let ev = cx.ev;
    let name = ev.name.clone();
    let publisher_ok = !is_system_publisher(&ev.publisher);
    // The uninstall entry itself, if it is still there.
    if let Some(kp) = &ev.key_path {
        if let Some((h, sub)) = split_key(kp) {
            if key_exists(h, &sub) {
                cx.add(Kind::RegKey, kp, None, Confidence::High, "the uninstall entry is still registered".into());
            }
        }
    }
    // Sub-components: other uninstall entries that live inside the install folder.
    if cx.install.is_some() {
        for (h, base) in [(Hive::Hklm, programs::UNINSTALL), (Hive::Hklm, programs::UNINSTALL_32), (Hive::Hkcu, programs::UNINSTALL)] {
            let Some(k) = Key::open(h, base) else { continue };
            for sub in k.subkeys() {
                let full = join_key(h, &format!("{}\\{}", base, sub));
                if ev.key_path.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(&full)) {
                    continue;
                }
                let Some(e) = Key::open(h, &format!("{}\\{}", base, sub)) else { continue };
                let loc = e.get_string("InstallLocation").unwrap_or_default();
                let un = e.get_string("UninstallString").unwrap_or_default();
                if (!loc.is_empty() && cx.inside_install(&expand_env(&loc))) || (!un.is_empty() && str_inside(cx, &un)) {
                    // But not another registered program of its own.
                    let nm = e.get_string("DisplayName").unwrap_or_default();
                    if cx.ev.others.iter().any(|o| o.name == nm && !nm.is_empty()) && !loc.is_empty() && !cx.inside_install(&expand_env(&loc)) {
                        continue;
                    }
                    cx.add(Kind::RegKey, &full, None, Confidence::High, "an uninstall entry of a component inside the install folder".into());
                }
            }
        }
    }
    // Software\<Publisher>\<Name> and Software\<Name>
    for (h, base) in [(Hive::Hklm, "SOFTWARE"), (Hive::Hklm, "SOFTWARE\\WOW6432Node"), (Hive::Hkcu, "SOFTWARE"), (Hive::Hkcu, "SOFTWARE\\WOW6432Node")] {
        let Some(k) = Key::open(h, base) else { continue };
        for n in k.subkeys() {
            if n.eq_ignore_ascii_case("wow6432node") {
                continue;
            }
            let path = format!("{}\\{}", base, n);
            if publisher_ok && is_publisher_folder(&n, &ev.publisher) {
                let Some(vk) = Key::open(h, &path) else { continue };
                let subs = vk.subkeys();
                let mut ours = 0;
                for cn in &subs {
                    let st = name_strength(cn, &name);
                    if st >= Strength::Strong {
                        let conf = if st == Strength::Exact { Confidence::High } else { Confidence::Medium };
                        if cx.add(Kind::RegKey, &join_key(h, &format!("{}\\{}", path, cn)), None, conf, format!("registry key {}\\{} matches the publisher and the program name", n, cn)).is_some() {
                            ours += 1;
                        }
                    }
                }
                if ours > 0 {
                    let vfull = join_key(h, &path);
                    if let Some(o) = cx.others_for("", true) {
                        if let Some(idx) = cx.add(Kind::RegKey, &vfull, None, Confidence::Low, "the publisher's registry key".into()) {
                            cx.mark_shared(idx, o, false);
                        }
                    } else if subs.len() == ours && vk.counts().1 == 0 {
                        cx.add(Kind::RegKey, &vfull, None, Confidence::Medium, "the publisher's key, empty once this program is removed".into());
                    }
                }
                continue;
            }
            let st = name_strength(&n, &name);
            if st == Strength::None {
                continue;
            }
            let (conf, why) = if st == Strength::Exact && publisher_ok { (Confidence::Medium, "the key name matches the program name") } else { (Confidence::Low, "the key name resembles the program name") };
            let shared = cx.other_matching_name(&n, st);
            if let Some(idx) = cx.add(Kind::RegKey, &join_key(h, &path), None, conf, why.into()) {
                if let Some(o) = shared {
                    cx.mark_shared(idx, o, true);
                }
            }
        }
    }
    // App Paths
    for (h, base) in [(Hive::Hklm, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths"), (Hive::Hklm, "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\App Paths"), (Hive::Hkcu, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths")] {
        let Some(k) = Key::open(h, base) else { continue };
        for n in k.subkeys() {
            let ln = n.to_lowercase();
            if !ev.exe_names.contains(&ln) {
                continue;
            }
            let Some(ek) = Key::open(h, &format!("{}\\{}", base, n)) else { continue };
            let target = ek.get_string("").unwrap_or_default();
            let full = join_key(h, &format!("{}\\{}", base, n));
            if str_inside(cx, &target) {
                cx.add(Kind::RegKey, &full, None, Confidence::High, format!("the App Paths entry points to {}", target));
            } else if !target.is_empty() && !Path::new(&expand_env(target.trim_matches('"'))).exists() {
                cx.add(Kind::RegKey, &full, None, Confidence::Medium, "an App Paths entry for this program's exe whose file is missing".into());
            }
        }
    }
    // Run / RunOnce / StartupApproved
    let mut run_names: Vec<(Hive, String, String)> = Vec::new();
    for (h, base) in [
        (Hive::Hklm, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"),
        (Hive::Hklm, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
        (Hive::Hklm, "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run"),
        (Hive::Hkcu, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"),
        (Hive::Hkcu, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
    ] {
        let Some(k) = Key::open(h, base) else { continue };
        for (n, v) in k.values() {
            let Some(s) = v.as_string() else { continue };
            if str_inside(cx, &s) {
                cx.add(Kind::RegValue, &join_key(h, base), Some(&n), Confidence::High, format!("the autostart value points to {}", s));
                run_names.push((h, base.to_string(), n));
            }
        }
    }
    for (h, base, n) in run_names {
        for sa in ["SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32"] {
            if let Some(k) = Key::open(h, sa) {
                if k.get(&n).is_some() && base.ends_with("Run") {
                    cx.add(Kind::RegValue, &join_key(h, sa), Some(&n), Confidence::High, "the startup on/off switch of the removed autostart value".into());
                }
            }
        }
    }
    // Classes: ProgIDs, extensions, Applications, CLSIDs, context-menu verbs
    scan_classes(cx);
    // SharedDLLs
    {
        let base = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedDLLs";
        if let Some(k) = Key::open(Hive::Hklm, base) {
            for n in k.value_names() {
                if cx.inside_install(&n) {
                    cx.add(Kind::SharedDll, &join_key(Hive::Hklm, base), Some(&n), Confidence::High, "a shared-DLL counter for a file in the install folder".into());
                }
            }
        }
    }
    // MSI registration of our own product code.
    if let Some(code) = &ev.product_code {
        if let Some(packed) = programs::pack_guid(code) {
            let candidates = [format!("SOFTWARE\\Classes\\Installer\\Products\\{}", packed), format!("SOFTWARE\\Classes\\Installer\\Features\\{}", packed)];
            for c in candidates {
                if key_exists(Hive::Hklm, &c) {
                    cx.add(Kind::RegKey, &join_key(Hive::Hklm, &c), None, Confidence::High, "Windows Installer registration of this program's product code".into());
                }
            }
            let ud = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData";
            if let Some(k) = Key::open(Hive::Hklm, ud) {
                for sid in k.subkeys() {
                    let p = format!("{}\\{}\\Products\\{}", ud, sid, packed);
                    if key_exists(Hive::Hklm, &p) {
                        cx.add(Kind::RegKey, &join_key(Hive::Hklm, &p), None, Confidence::High, "Windows Installer data of this program's product code".into());
                    }
                }
            }
        }
    }
    // Firewall rules
    {
        let base = "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
        if let Some(k) = Key::open(Hive::Hklm, base) {
            for (n, v) in k.values() {
                let Some(s) = v.as_string() else { continue };
                for part in s.split('|') {
                    if let Some(app) = part.strip_prefix("App=") {
                        if str_inside(cx, app) {
                            cx.add(Kind::RegValue, &join_key(Hive::Hklm, base), Some(&n), Confidence::High, format!("a firewall rule for {}", app));
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn command_default(h: Hive, path: &str) -> Option<String> {
    Key::open(h, path)?.get_string("")
}

fn scan_classes(cx: &mut Ctx) {
    let ev = cx.ev;
    let mut progids: HashSet<String> = HashSet::new();
    let mut clsids: HashSet<String> = HashSet::new();
    for h in [Hive::Hklm, Hive::Hkcu] {
        let base = "SOFTWARE\\Classes";
        let Some(root) = Key::open(h, base) else { continue };
        let names = root.subkeys();
        for n in &names {
            let ln = n.to_lowercase();
            if n.starts_with('.') || ln == "clsid" || ln == "installer" || ln == "interface" || ln == "typelib" || ln == "wow6432node" || ln == "applications" || ln == "appid" || n.starts_with('*') || ln.starts_with("ms-") || ln.starts_with("microsoft.") || ln.starts_with("windows.") {
                continue;
            }
            let kp = format!("{}\\{}", base, n);
            let Some(k) = Key::open(h, &kp) else { continue };
            let (subs, _) = k.counts();
            if subs == 0 {
                continue;
            }
            let mut hit: Option<String> = None;
            if let Some(shell) = Key::open(h, &format!("{}\\shell", kp)) {
                for verb in shell.subkeys() {
                    if let Some(c) = command_default(h, &format!("{}\\shell\\{}\\command", kp, verb)) {
                        if str_inside(cx, &c) {
                            hit = Some(c);
                            break;
                        }
                    }
                }
            }
            if hit.is_none() {
                if let Some(c) = command_default(h, &format!("{}\\DefaultIcon", kp)) {
                    if str_inside(cx, &c) {
                        hit = Some(c);
                    }
                }
            }
            if let Some(c) = hit {
                // A command deep inside a package tree (node_modules) belongs to another program that lives there.
                let conf = if c.to_lowercase().contains("node_modules") { Confidence::Low } else { Confidence::High };
                if cx.add(Kind::RegKey, &join_key(h, &kp), None, conf, format!("the ProgID's command points to {}", c)).is_some() {
                    progids.insert(ln);
                }
            }
        }
        // File extensions that point at a matched ProgID.
        for n in names.iter().filter(|n| n.starts_with('.')) {
            let kp = format!("{}\\{}", base, n);
            if let Some(d) = command_default(h, &kp) {
                if progids.contains(&d.to_lowercase()) {
                    cx.add(Kind::RegKey, &join_key(h, &kp), None, Confidence::High, format!("the file type {} opens with the removed ProgID {}", n, d));
                }
            }
        }
        // Applications\<exe>
        if let Some(apps) = Key::open(h, &format!("{}\\Applications", base)) {
            for exe in apps.subkeys() {
                if !ev.exe_names.contains(&exe.to_lowercase()) {
                    continue;
                }
                let kp = format!("{}\\Applications\\{}", base, exe);
                if let Some(c) = command_default(h, &format!("{}\\shell\\open\\command", kp)) {
                    if str_inside(cx, &c) {
                        cx.add(Kind::RegKey, &join_key(h, &kp), None, Confidence::High, format!("the Applications entry runs {}", c));
                    }
                }
            }
        }
        // CLSIDs
        if let Some(cl) = Key::open(h, &format!("{}\\CLSID", base)) {
            for g in cl.subkeys() {
                for srv in ["InprocServer32", "LocalServer32"] {
                    if let Some(c) = command_default(h, &format!("{}\\CLSID\\{}\\{}", base, g, srv)) {
                        if str_inside(cx, &c) {
                            if cx.add(Kind::RegKey, &join_key(h, &format!("{}\\CLSID\\{}", base, g)), None, Confidence::High, format!("a COM class served from {}", c)).is_some() {
                                clsids.insert(g.to_lowercase());
                            }
                            break;
                        }
                    }
                }
            }
        }
        // Context-menu verbs on generic classes and their handlers.
        for generic in ["*", "Directory", "Directory\\Background", "Folder", "AllFilesystemObjects", "Drive"] {
            let gp = format!("{}\\{}", base, generic);
            if let Some(shell) = Key::open(h, &format!("{}\\shell", gp)) {
                for verb in shell.subkeys() {
                    if let Some(c) = command_default(h, &format!("{}\\shell\\{}\\command", gp, verb)) {
                        if str_inside(cx, &c) {
                            cx.add(Kind::RegKey, &join_key(h, &format!("{}\\shell\\{}", gp, verb)), None, Confidence::High, format!("a context-menu entry that runs {}", c));
                        }
                    }
                }
            }
            if let Some(hs) = Key::open(h, &format!("{}\\shellex\\ContextMenuHandlers", gp)) {
                for hn in hs.subkeys() {
                    let d = command_default(h, &format!("{}\\shellex\\ContextMenuHandlers\\{}", gp, hn)).unwrap_or_default();
                    if clsids.contains(&d.to_lowercase()) {
                        cx.add(Kind::RegKey, &join_key(h, &format!("{}\\shellex\\ContextMenuHandlers\\{}", gp, hn)), None, Confidence::High, "a shell-extension handler of a removed COM class".into());
                    }
                }
            }
        }
    }
}

// ───────────────────────── services, drivers, tasks ─────────────────────────

fn scan_services(cx: &mut Ctx) {
    if cx.install.is_none() && cx.ev.exe_paths.is_empty() {
        return;
    }
    let base = "SYSTEM\\CurrentControlSet\\Services";
    let Some(k) = Key::open(Hive::Hklm, base) else { return };
    for n in k.subkeys() {
        let Some(sk) = Key::open(Hive::Hklm, &format!("{}\\{}", base, n)) else { continue };
        let Some(img) = sk.get_string("ImagePath") else { continue };
        if !str_inside(cx, &img) {
            continue;
        }
        let ty = sk.get_dword("Type").unwrap_or(0x10);
        if ty & 0x0B != 0 {
            cx.add(Kind::Driver, &n, None, Confidence::High, format!("a driver was found ({}); remove it with the vendor's tool or Device Manager", img));
        } else {
            cx.add(Kind::Service, &n, None, Confidence::High, format!("the service runs {}", img));
        }
    }
}

fn read_text(path: &Path) -> Option<String> {
    let b = std::fs::read(path).ok()?;
    Some(crate::regfile::text_from_bytes(&b))
}

fn tag_values(text: &str, tag: &str) -> Vec<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(s) = text[from..].find(&open) {
        let st = from + s + open.len();
        let Some(e) = text[st..].find(&close) else { break };
        out.push(text[st..st + e].trim().to_string());
        from = st + e + close.len();
    }
    out
}

fn walk_tasks(dir: &Path, rel: &str, depth: usize, out: &mut Vec<(String, PathBuf)>) {
    if depth > 5 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        let n = e.file_name().to_string_lossy().to_string();
        let r = format!("{}\\{}", rel, n);
        if ft.is_dir() {
            if depth == 0 && n.eq_ignore_ascii_case("Microsoft") {
                continue;
            }
            walk_tasks(&e.path(), &r, depth + 1, out);
        } else if ft.is_file() {
            out.push((r, e.path()));
        }
    }
}

pub fn tasks_dir(windir: &str) -> PathBuf {
    let w = if windir.is_empty() { "C:\\Windows".to_string() } else { windir.to_string() };
    PathBuf::from(w).join("System32").join("Tasks")
}

fn scan_tasks(cx: &mut Ctx) {
    let dir = tasks_dir(&cx.ev.dirs.windir);
    if std::fs::read_dir(&dir).is_err() {
        cx.notes.push("Scheduled tasks could not be read (administrator rights are needed).".into());
        return;
    }
    let mut files = Vec::new();
    walk_tasks(&dir, "", 0, &mut files);
    let publisher_ok = !is_system_publisher(&cx.ev.publisher);
    for (rel, path) in files {
        let Some(text) = read_text(&path) else { continue };
        let cmds: Vec<String> = tag_values(&text, "Command").into_iter().chain(tag_values(&text, "Arguments")).collect();
        if cmds.iter().any(|c| str_inside(cx, c)) {
            cx.add(Kind::Task, &rel, None, Confidence::High, "a scheduled task runs a program from the install folder".into());
            continue;
        }
        let task_name = rel.rsplit('\\').next().unwrap_or("");
        let author = tag_values(&text, "Author").into_iter().next().unwrap_or_default();
        if publisher_ok && same_publisher(&author, &cx.ev.publisher) && name_strength(task_name, &cx.ev.name) >= Strength::Strong {
            cx.add(Kind::Task, &rel, None, Confidence::Medium, "the task's author and name match the program".into());
        }
    }
}

/// A short human label for a source.
pub fn source_label(s: Source) -> &'static str {
    match s {
        Source::Win32 => "Win32",
        Source::Msi => "MSI",
        Source::Store => "Store",
        Source::Tracked => "Tracked",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(conf: Confidence, shared: bool, user: bool) -> Item {
        Item { id: 1, kind: Kind::File, target: "C:\\x\\a".into(), value: None, size: 0, confidence: conf, reason: String::new(), shared_kept: shared, user_data: user, shared_with: String::new(), shared_similar: false, listed_only: false }
    }

    #[test]
    fn similar_names_and_real_sharing_are_worded_differently() {
        let ev = Evidence::default();
        let mut cx = Ctx { ev: &ev, items: vec![item(Confidence::Medium, false, false), item(Confidence::Medium, false, false)], next: 2, install: None, notes: vec![] };
        let other = Other { name: "The Bazaar".into(), ..Default::default() };
        cx.mark_shared(0, &other, true);
        cx.mark_shared(1, &other, false);
        assert!(cx.items[0].shared_kept && cx.items[0].shared_similar);
        assert!(cx.items[0].reason.contains("name is similar to another installed program"));
        assert!(cx.items[1].shared_kept && !cx.items[1].shared_similar);
        assert!(cx.items[1].reason.contains("shared with"));
        assert_eq!(cx.items[0].shared_with, "The Bazaar");
    }

    #[test]
    fn preselection_rules() {
        let high = item(Confidence::High, false, false);
        let med = item(Confidence::Medium, false, false);
        let low = item(Confidence::Low, false, false);
        assert!(high.preselected(Mode::Safe));
        assert!(!med.preselected(Mode::Safe));
        assert!(med.preselected(Mode::Moderate));
        assert!(med.preselected(Mode::Advanced));
        for m in Mode::ALL {
            assert!(!low.preselected(m), "low is never pre-selected");
            assert!(!item(Confidence::High, true, false).preselected(m), "shared is never selected");
            assert!(!item(Confidence::High, false, true).preselected(m), "user data is never pre-selected");
        }
        let mut drv = high.clone();
        drv.kind = Kind::Driver;
        assert!(!drv.preselected(Mode::Advanced));
    }

    #[test]
    fn visibility_by_mode() {
        let low = item(Confidence::Low, false, false);
        assert!(!low.visible(Mode::Safe));
        assert!(!low.visible(Mode::Moderate));
        assert!(low.visible(Mode::Advanced));
        assert!(item(Confidence::Low, true, false).visible(Mode::Safe));
    }

    #[test]
    fn xml_tags() {
        let t = "<Actions><Exec><Command>C:\\A\\a.exe</Command><Arguments>-x</Arguments></Exec><Exec><Command> b </Command></Exec></Actions>";
        assert_eq!(tag_values(t, "Command"), vec!["C:\\A\\a.exe", "b"]);
        assert_eq!(tag_values(t, "Arguments"), vec!["-x"]);
        assert!(tag_values(t, "Nope").is_empty());
    }

    fn cx_with_install<'a>(ev: &'a Evidence, install: &str) -> Ctx<'a> {
        Ctx { ev, items: vec![], next: 0, install: protect::norm_lower(install), notes: vec![] }
    }

    #[test]
    fn mention_boundaries() {
        let ev = Evidence::default();
        let cx = cx_with_install(&ev, "C:\\Program Files\\Vendor\\App");
        assert!(cx.mentions_install("\"C:\\Program Files\\Vendor\\App\\app.exe\" --run"));
        assert!(cx.mentions_install("c:\\program files\\vendor\\app"));
        assert!(!cx.mentions_install("C:\\Program Files\\Vendor\\AppTwo\\app.exe"));
        assert!(!cx.mentions_install("C:\\Other\\app.exe"));
    }

    #[test]
    fn protected_targets_never_offered() {
        let ev = Evidence::default();
        let mut cx = cx_with_install(&ev, "C:\\Program Files\\Vendor\\App");
        assert!(cx.add(Kind::Dir, "C:\\Windows\\System32", None, Confidence::High, "x".into()).is_none());
        assert!(cx.add(Kind::RegKey, "HKLM\\SOFTWARE\\Microsoft", None, Confidence::High, "x".into()).is_none());
        assert!(cx.add(Kind::Service, "WinDefend", None, Confidence::High, "x".into()).is_none());
        assert!(cx.add(Kind::Task, "\\Microsoft\\Windows\\Defrag\\ScheduledDefrag", None, Confidence::High, "x".into()).is_none());
        assert!(cx.items.is_empty());
    }

    #[test]
    fn add_dedupes_and_keeps_best_confidence() {
        let ev = Evidence::default();
        let mut cx = cx_with_install(&ev, "C:\\Program Files\\Vendor\\App");
        cx.add(Kind::RegKey, "HKCU\\Software\\Vendor\\App", None, Confidence::Low, "a".into());
        cx.add(Kind::RegKey, "HKCU\\Software\\Vendor\\App", None, Confidence::High, "b".into());
        assert_eq!(cx.items.len(), 1);
        assert_eq!(cx.items[0].confidence, Confidence::High);
    }

    #[test]
    fn finalize_drops_covered_children() {
        let ev = Evidence::default();
        let mut cx = cx_with_install(&ev, "C:\\Program Files\\Vendor\\App");
        cx.add(Kind::RegKey, "HKCU\\Software\\Vendor\\App", None, Confidence::High, "a".into());
        cx.add(Kind::RegKey, "HKCU\\Software\\Vendor\\App\\Sub", None, Confidence::High, "b".into());
        cx.add(Kind::RegValue, "HKCU\\Software\\Vendor\\App", Some("v"), Confidence::High, "c".into());
        let r = finalize(cx);
        assert_eq!(r.items.len(), 1);
    }
}
