//! The junk cleaner: category rules, analysis (read-only) and cleaning.
//!
//! Rules are data (`rules/cleaner.json`, embedded in the exe: nothing outside the exe can add a rule).
//! Cleaning deletes files directly, so every path is resolved and re-checked right before it is removed:
//! the root must be an allowed folder, no part of the path may be a junction or symlink, and the file must still be
//! a plain file that matches the rule (age, name filter, not in use). Browser rules reach cache folders only.

use crate::protect;
use crate::util::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

pub const RULES_JSON: &str = include_str!("../rules/cleaner.json");

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Safe,
    Moderate,
    Advanced,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Group {
    Windows,
    Browser,
    App,
    Dev,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Files,
    Recycle,
    Handlers,
}

#[derive(Deserialize, Clone, Debug, Default)]
pub struct Text {
    pub name: String,
    pub desc: String,
    #[serde(default)]
    pub warn: Option<String>,
}

#[derive(Deserialize, Clone, Debug, Default)]
pub struct RunningExclude {
    pub processes: Vec<String>,
    pub dirs: Vec<String>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Rule {
    pub id: String,
    pub kind: Kind,
    pub group: Group,
    pub level: Level,
    #[serde(default)]
    pub needs_admin: bool,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub min_age_hours: u64,
    #[serde(default = "yes")]
    pub recurse: bool,
    /// Programs that must not be running (their cache is in use).
    #[serde(default)]
    pub running: Vec<String>,
    #[serde(default)]
    pub exclude_dirs: Vec<String>,
    #[serde(default)]
    pub exclude_dirs_when_running: Option<RunningExclude>,
    #[serde(default)]
    pub handlers: Vec<String>,
    pub en: Text,
    pub ru: Text,
    pub uk: Text,
}

fn yes() -> bool {
    true
}

impl Rule {
    pub fn text(&self, lang: &str) -> &Text {
        match lang {
            "ru" => &self.ru,
            "uk" => &self.uk,
            _ => &self.en,
        }
    }
}

#[derive(Deserialize)]
struct RuleFile {
    categories: Vec<Rule>,
}

// ───────────────────────── rule safety ─────────────────────────

/// Words that mark browser or app data that must never be reachable: logins, cookies, history, sessions, form data.
const SENSITIVE: &[&str] = &[
    "cookie", "history", "login", "password", "passwd", "places", "web data", "webdata", "formhistory", "session", "key3", "key4", "local storage", "indexeddb", "bookmark", "favicon", "extension", "autofill", "wallet", "credential", "token", "preferences", "network", "sync data", "top sites", "shortcuts",
];

/// The only folder names a browser rule may end in.
const BROWSER_CACHE_DIRS: [&str; 8] = ["cache", "code cache", "gpucache", "shadercache", "grshadercache", "dawncache", "cache2", "cache_data"];

/// Disk Cleanup handlers Wipely will drive. Everything else in `VolumeCaches` is ignored.
pub const HANDLER_ALLOWLIST: [&str; 4] = ["Update Cleanup", "Previous Installations", "Temporary Setup Files", "Service Pack Cleanup"];

/// Files whose names say "secret", whatever folder they are in.
const SECRET_EXT: [&str; 10] = ["kdbx", "pst", "ost", "wallet", "key", "pem", "pfx", "p12", "ppk", "keychain"];

fn is_sensitive_name(lower: &str) -> bool {
    SENSITIVE.iter().any(|w| lower.contains(w))
}

/// Why a rule must not be loaded (None = fine).
pub fn rule_problem(r: &Rule) -> Option<String> {
    match r.kind {
        Kind::Recycle => return None,
        Kind::Handlers => {
            if r.handlers.is_empty() || r.handlers.iter().any(|h| !HANDLER_ALLOWLIST.contains(&h.as_str())) {
                return Some("handler outside the allow-list".into());
            }
            return None;
        }
        Kind::Files => {}
    }
    if r.paths.is_empty() {
        return Some("no paths".into());
    }
    for p in &r.paths {
        let lower = p.to_lowercase();
        if !lower.starts_with('%') || lower.contains("..") || lower.contains('/') {
            return Some(format!("path must start with an environment variable: {}", p));
        }
        let comps: Vec<&str> = lower.split('\\').collect();
        for (i, c) in comps.iter().enumerate() {
            if i == 0 {
                continue;
            }
            if c.contains('*') && *c != "*" {
                return Some(format!("only a whole-component wildcard is allowed: {}", p));
            }
            let is_cache_leaf = i == comps.len() - 1 && BROWSER_CACHE_DIRS.contains(c);
            if !is_cache_leaf && is_sensitive_name(c) && matches!(r.group, Group::Browser | Group::App) {
                return Some(format!("path component reaches user data: {}", c));
            }
        }
        if r.group == Group::Browser {
            let last = comps.last().copied().unwrap_or("");
            if !BROWSER_CACHE_DIRS.contains(&last) {
                return Some(format!("a browser rule must end in a cache folder: {}", p));
            }
        }
        if r.group == Group::Dev && comps.iter().any(|c| *c == "documents" || *c == "desktop") {
            return Some("developer rule points into user folders".into());
        }
    }
    None
}

/// All validated rules (an invalid rule is dropped and logged, never used).
pub fn rules() -> &'static [Rule] {
    static R: OnceLock<Vec<Rule>> = OnceLock::new();
    R.get_or_init(|| {
        let file: RuleFile = serde_json::from_str(RULES_JSON.trim_start_matches('\u{feff}')).expect("rules/cleaner.json is valid");
        file.categories
            .into_iter()
            .filter(|r| match rule_problem(r) {
                None => true,
                Some(e) => {
                    crate::log::error(&format!("cleaner rule {} dropped: {}", r.id, e));
                    false
                }
            })
            .collect()
    })
}

pub fn rule(id: &str) -> Option<&'static Rule> {
    rules().iter().find(|r| r.id == id)
}

// ───────────────────────── environment ─────────────────────────

/// The folders rules are expanded with. The helper builds its own from the user's folders it was told at `Hello`
/// (validated) and its own Windows and ProgramData folders.
#[derive(Clone, Debug, Default)]
pub struct Env {
    pub map: HashMap<String, String>,
}

impl Env {
    pub fn current() -> Env {
        let mut m = HashMap::new();
        for k in ["TEMP", "LOCALAPPDATA", "APPDATA", "USERPROFILE", "WINDIR", "PROGRAMDATA"] {
            let v = std::env::var(if k == "WINDIR" { "SystemRoot" } else { k }).or_else(|_| std::env::var(k)).unwrap_or_default();
            if !v.is_empty() {
                m.insert(k.to_string(), v);
            }
        }
        Env { map: m }
    }

    /// For the helper: user folders come from the client (and are checked by `check_env`), machine folders from here.
    pub fn from_dirs(d: &crate::scan::UserDirs) -> Env {
        let mut e = Env::current();
        for (k, v) in [("TEMP", &d.temp), ("LOCALAPPDATA", &d.localappdata), ("APPDATA", &d.appdata), ("USERPROFILE", &d.profile)] {
            if !v.is_empty() {
                e.map.insert(k.to_string(), v.clone());
            }
        }
        e
    }

    pub fn with(mut self, k: &str, v: &str) -> Env {
        self.map.insert(k.to_uppercase(), v.to_string());
        self
    }

    pub fn get(&self, k: &str) -> &str {
        self.map.get(&k.to_uppercase()).map(|s| s.as_str()).unwrap_or("")
    }
}

/// The user folders must be real, in the same profile, and not a drive root.
pub fn check_env(env: &Env) -> Result<(), String> {
    for k in ["TEMP", "LOCALAPPDATA", "APPDATA", "USERPROFILE", "WINDIR", "PROGRAMDATA"] {
        let v = env.get(k);
        if protect::norm_lower(v).is_none() {
            return Err(format!("{} is not an absolute path", k));
        }
    }
    let profile = protect::norm_lower(env.get("USERPROFILE")).unwrap();
    if profile.trim_end_matches('\\').len() <= 3 {
        return Err("the profile is a drive root".into());
    }
    for k in ["LOCALAPPDATA", "APPDATA"] {
        if !protect::is_inside(env.get(k), env.get("USERPROFILE")) {
            return Err(format!("{} is outside the profile", k));
        }
    }
    let win = protect::norm_lower(env.get("WINDIR")).unwrap();
    let win_temp = format!("{}\\temp", win.trim_end_matches('\\'));
    if !protect::is_inside(env.get("TEMP"), env.get("USERPROFILE")) && protect::norm_lower(env.get("TEMP")).as_deref() != Some(win_temp.as_str()) {
        return Err("TEMP is outside the profile".into());
    }
    Ok(())
}

fn expand_vars(pat: &str, env: &Env) -> Option<String> {
    let mut out = String::new();
    let mut rest = pat;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let j = after.find('%')?;
        let v = env.get(&after[..j]);
        if v.is_empty() {
            return None;
        }
        out.push_str(v.trim_end_matches('\\'));
        rest = &after[j + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// Existing folders (or files) a pattern stands for. A `*` component matches real folders only, never links.
pub fn expand_pattern(pat: &str, env: &Env) -> Vec<PathBuf> {
    let Some(full) = expand_vars(pat, env) else { return vec![] };
    let mut comps = full.split('\\');
    let Some(first) = comps.next() else { return vec![] };
    let mut cur: Vec<PathBuf> = vec![PathBuf::from(format!("{}\\", first))];
    for c in comps {
        if c.is_empty() {
            continue;
        }
        let mut next = Vec::new();
        for base in &cur {
            if c == "*" {
                if let Ok(rd) = std::fs::read_dir(base) {
                    for e in rd.flatten() {
                        let p = e.path();
                        if p.is_dir() && !is_reparse(&p) {
                            next.push(p);
                        }
                    }
                }
            } else {
                next.push(base.join(c));
            }
        }
        cur = next;
    }
    let mut v: Vec<PathBuf> = cur.into_iter().filter(|p| std::fs::symlink_metadata(p).is_ok()).collect();
    v.sort();
    v.dedup();
    v
}

pub fn expand_rule(r: &Rule, env: &Env) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = r.paths.iter().flat_map(|p| expand_pattern(p, env)).collect();
    v.sort();
    v.dedup();
    v
}

// ───────────────────────── path safety ─────────────────────────

const REPARSE: u32 = 0x400;

pub fn is_reparse(p: &Path) -> bool {
    std::fs::symlink_metadata(p).map(|m| m.file_attributes() & REPARSE != 0).unwrap_or(false)
}

fn canon(p: &str) -> String {
    match std::fs::canonicalize(p) {
        Ok(c) => {
            let s = c.to_string_lossy().to_string();
            let s = s.strip_prefix("\\\\?\\").unwrap_or(&s).to_string();
            protect::norm_lower(&s).unwrap_or_else(|| s.to_lowercase())
        }
        Err(_) => protect::norm_lower(p).unwrap_or_else(|| p.to_lowercase()),
    }
}

/// Windows folders the cleaner may touch, relative to the Windows folder. Nothing else in there is ever a root.
const WINDOWS_ROOTS: [&str; 6] = ["temp", "minidump", "memory.dmp", "logs", "serviceprofiles\\networkservice\\appdata\\local\\microsoft\\windows\\deliveryoptimization\\cache", "softwaredistribution\\download"];

/// User folders that are never part of any category.
const USER_FOLDERS: [&str; 12] = ["documents", "desktop", "downloads", "pictures", "music", "videos", "onedrive", "favorites", "contacts", "saved games", "links", "searches"];

fn norm_in(n: &str, parent: &str) -> bool {
    let p = parent.trim_end_matches('\\');
    n == p || n.starts_with(&format!("{}\\", p))
}

/// Checks an already normalised (lowercase) root against already normalised environment folders.
fn check_norm(n: &str, e: &HashMap<&str, String>) -> Result<(), String> {
    let n = n.trim_end_matches('\\');
    if n.len() <= 3 || !n.contains('\\') {
        return Err("a drive root".into());
    }
    let win = &e["WINDIR"];
    if norm_in(n, win) {
        let ok = WINDOWS_ROOTS.iter().any(|w| n == format!("{}\\{}", win, w));
        return if ok { Ok(()) } else { Err("not an allowed Windows folder".into()) };
    }
    if n.starts_with(&format!("{}\\", win)) || norm_in(win, n) {
        return Err("contains the Windows folder".into());
    }
    let (profile, appdata, local, pd) = (&e["USERPROFILE"], &e["APPDATA"], &e["LOCALAPPDATA"], &e["PROGRAMDATA"]);
    for base in [profile, appdata, local, pd] {
        if norm_in(base, n) {
            return Err("it contains the profile or a base folder".into());
        }
    }
    for pf in [std::env::var("ProgramFiles").ok(), std::env::var("ProgramFiles(x86)").ok()].into_iter().flatten() {
        if let Some(p) = protect::norm_lower(&pf) {
            if norm_in(n, &p) || norm_in(&p, n) {
                return Err("Program Files".into());
            }
        }
    }
    if norm_in(n, profile) {
        let rel = n[profile.trim_end_matches('\\').len()..].trim_start_matches('\\');
        let first = rel.split('\\').next().unwrap_or("");
        if USER_FOLDERS.iter().any(|f| first == *f || (*f == "onedrive" && first.starts_with("onedrive"))) {
            return Err("a user folder".into());
        }
        let depth = rel.split('\\').count();
        let in_roaming_or_local = norm_in(n, appdata) || norm_in(n, local);
        if in_roaming_or_local && depth == 3 {
            // A vendor folder such as `Local\Microsoft` holds many programs: never a root by itself.
            let last = n.rsplit('\\').next().unwrap_or("");
            if ["microsoft", "google", "mozilla", "packages", "programs", "apps", "temporary internet files"].contains(&last) {
                return Err("a shared vendor folder".into());
            }
        }
        // `Local\D3DSCache` is one level below Local; `.cargo\registry\cache` is three below the profile.
        if (in_roaming_or_local && depth >= 3) || (!in_roaming_or_local && depth >= 2) {
            return Ok(());
        }
        return Err("too close to the profile root".into());
    }
    if norm_in(n, pd) {
        let depth = n[pd.trim_end_matches('\\').len()..].trim_start_matches('\\').split('\\').count();
        return if depth >= 2 { Ok(()) } else { Err("too close to ProgramData".into()) };
    }
    if Some(n.to_string()) == protect::norm_lower(&e["TEMP"]) {
        return Ok(());
    }
    Err("outside every allowed area".into())
}

fn env_norm(env: &Env, canonical: bool) -> HashMap<&'static str, String> {
    let mut m = HashMap::new();
    for k in ["TEMP", "LOCALAPPDATA", "APPDATA", "USERPROFILE", "WINDIR", "PROGRAMDATA"] {
        let v = env.get(k);
        m.insert(k, if canonical { canon(v) } else { protect::norm_lower(v).unwrap_or_default() });
    }
    m
}

/// Is this folder (or single file) allowed as the root of a cleaning category? A root that is a link is refused;
/// the resolved target must pass the same test.
pub fn check_root(root: &Path, env: &Env) -> Result<(), String> {
    let s = root.to_string_lossy().to_string();
    let n = protect::norm_lower(&s).ok_or("not an absolute path")?;
    for own in [crate::paths::data_dir(), crate::paths::config_dir()] {
        let o = own.to_string_lossy().to_string();
        if protect::is_inside(&s, &o) || protect::is_inside(&o, &s) {
            return Err("Wipely's own folder".into());
        }
    }
    if is_reparse(root) {
        return Err("the folder is a link".into());
    }
    check_norm(&n, &env_norm(env, false))?;
    // The same test on the resolved path: no junction in the parents may redirect it elsewhere.
    let c = canon(&s);
    check_norm(&c, &env_norm(env, true)).map_err(|e| format!("resolves to a protected place ({})", e))?;
    #[cfg(test)]
    test_guard(&c);
    Ok(())
}

/// Unit tests only ever touch folders they made themselves.
#[cfg(test)]
fn test_guard(canonical: &str) {
    let t = canon(&std::env::temp_dir().to_string_lossy());
    assert!(canonical.starts_with(&t) && canonical.contains("wipely-cl-"), "a test tried to use a real folder: {}", canonical);
}

/// A relative path from the UI: plain components only.
pub fn rel_ok(rel: &str) -> bool {
    if rel.is_empty() {
        return true;
    }
    if rel.len() > 1024 || rel.contains(':') || rel.contains('/') || rel.starts_with('\\') {
        return false;
    }
    Path::new(rel).components().all(|c| matches!(c, Component::Normal(_))) && !rel.split(['\\', '/']).any(|c| c.is_empty())
}

// ───────────────────────── filters ─────────────────────────

pub fn glob(pat: &str, name: &str) -> bool {
    fn go(p: &[char], n: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|i| go(&p[1..], &n[i..])),
            Some(c) => n.first().map(|x| x.eq_ignore_ascii_case(c)).unwrap_or(false) && go(&p[1..], &n[1..]),
        }
    }
    let p: Vec<char> = pat.chars().collect();
    let n: Vec<char> = name.chars().collect();
    go(&p, &n)
}

fn is_secret_name(lower: &str) -> bool {
    lower.rsplit_once('.').map(|(_, e)| SECRET_EXT.contains(&e)).unwrap_or(false)
}

/// Name and age filters of a rule. `modified` is a Unix time.
pub fn file_matches(r: &Rule, name: &str, modified: u64, now: u64) -> bool {
    let lower = name.to_lowercase();
    if is_secret_name(&lower) {
        return false;
    }
    if matches!(r.group, Group::Browser | Group::App) && is_sensitive_name(&lower) {
        return false;
    }
    if !r.include.is_empty() && !r.include.iter().any(|g| glob(g, name)) {
        return false;
    }
    if r.min_age_hours > 0 && modified > now.saturating_sub(r.min_age_hours * 3600) {
        return false;
    }
    true
}

fn secs(t: std::io::Result<std::time::SystemTime>) -> u64 {
    t.ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

/// The age of a file is judged by the newest of its modified and creation times: files unpacked from an archive keep an
/// old modified time but get a new creation time, and must not look old.
fn newest(md: &std::fs::Metadata) -> u64 {
    secs(md.modified()).max(secs(md.created()))
}

/// True when another program has the file open without sharing (it cannot be deleted now).
pub fn in_use(p: &Path) -> bool {
    match std::fs::OpenOptions::new().read(true).share_mode(0).open(p) {
        Ok(_) => false,
        Err(e) => matches!(e.raw_os_error(), Some(32) | Some(33)),
    }
}

/// Lowercase names of the running processes.
pub fn running_processes() -> HashSet<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    let mut set = HashSet::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return set;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                set.insert(from_wide(&pe.szExeFile).to_lowercase());
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    set
}

/// The running program (from the rule's list) that blocks the category, if any.
pub fn blocked_by(r: &Rule, running: &HashSet<String>) -> Option<String> {
    r.running.iter().find(|p| running.contains(&p.to_lowercase())).cloned()
}

fn excluded_dirs(r: &Rule, running: &HashSet<String>) -> HashSet<String> {
    let mut s: HashSet<String> = r.exclude_dirs.iter().map(|d| d.to_lowercase()).collect();
    if let Some(x) = &r.exclude_dirs_when_running {
        if x.processes.iter().any(|p| running.contains(&p.to_lowercase())) {
            s.extend(x.dirs.iter().map(|d| d.to_lowercase()));
        }
    }
    s
}

// ───────────────────────── walking ─────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct FileHit {
    pub rel: String,
    pub size: u64,
    pub modified: u64,
}

#[derive(Default)]
pub struct Walk {
    pub files: Vec<FileHit>,
    /// Sub-folders (relative), deepest last, for removing the empty ones.
    pub dirs: Vec<(String, u64)>,
    pub links: u64,
    pub denied: u64,
}

/// Lists the files of a root that the rule allows. Links are counted, never followed.
pub fn walk_root(root: &Path, r: &Rule, now: u64, excl: &HashSet<String>) -> Walk {
    let mut w = Walk::default();
    let Ok(md) = std::fs::symlink_metadata(root) else { return w };
    if md.file_attributes() & REPARSE != 0 {
        w.links += 1;
        return w;
    }
    if md.is_file() {
        let name = root.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        if file_matches(r, &name, newest(&md), now) {
            w.files.push(FileHit { rel: String::new(), size: md.len(), modified: newest(&md) });
        }
        return w;
    }
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, rel)) = stack.pop() {
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => {
                w.denied += 1;
                continue;
            }
        };
        for e in rd.flatten() {
            let Ok(md) = e.metadata() else { continue };
            let name = e.file_name().to_string_lossy().to_string();
            let child_rel = if rel.is_empty() { name.clone() } else { format!("{}\\{}", rel, name) };
            if md.file_attributes() & REPARSE != 0 {
                w.links += 1;
                continue;
            }
            if md.is_dir() {
                if rel.is_empty() && excl.contains(&name.to_lowercase()) {
                    continue;
                }
                if r.recurse {
                    w.dirs.push((child_rel.clone(), newest(&md)));
                    stack.push((e.path(), child_rel));
                }
            } else if md.is_file() {
                if file_matches(r, &name, newest(&md), now) {
                    w.files.push(FileHit { rel: child_rel, size: md.len(), modified: newest(&md) });
                }
            }
        }
    }
    w
}

// ───────────────────────── analysis ─────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct RootInfo {
    pub path: String,
    pub size: u64,
    pub files: u64,
    pub links: u64,
    /// Some folders could not be read (usually: needs administrator permission).
    pub denied: bool,
    pub file_root: bool,
    /// Why the root is not used (a protected place, a link).
    pub refused: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Category {
    pub id: String,
    pub level: Level,
    pub group: Group,
    pub kind: Kind,
    pub needs_admin: bool,
    pub roots: Vec<RootInfo>,
    pub size: u64,
    pub files: u64,
    /// The program that is running and keeps this cache in use.
    pub blocked: Option<String>,
    /// Only Safe categories start ticked.
    pub preselected: bool,
}

impl Category {
    pub fn from_rule(r: &Rule) -> Category {
        Category { id: r.id.clone(), level: r.level, group: r.group, kind: r.kind, needs_admin: r.needs_admin, roots: vec![], size: 0, files: 0, blocked: None, preselected: false }
    }

    pub fn finish(&mut self) {
        self.size = self.roots.iter().map(|r| r.size).sum();
        self.files = self.roots.iter().map(|r| r.files).sum();
        self.preselected = self.level == Level::Safe && self.blocked.is_none();
    }
}

pub fn analyze_rule(r: &Rule, env: &Env, now: u64, running: &HashSet<String>) -> Category {
    let mut c = Category::from_rule(r);
    c.blocked = blocked_by(r, running);
    let excl = excluded_dirs(r, running);
    for root in expand_rule(r, env) {
        let mut info = RootInfo { path: root.to_string_lossy().to_string(), file_root: root.is_file(), ..Default::default() };
        if let Err(e) = check_root(&root, env) {
            info.refused = Some(e);
            c.roots.push(info);
            continue;
        }
        let w = walk_root(&root, r, now, &excl);
        info.size = w.files.iter().map(|f| f.size).sum();
        info.files = w.files.len() as u64;
        info.links = w.links;
        info.denied = w.denied > 0;
        c.roots.push(info);
    }
    c.finish();
    c
}

/// Read-only analysis of every file-based category. Recycle Bin and Windows handlers are in `diskclean`.
pub fn analyze(env: &Env, now: u64, running: &HashSet<String>) -> Vec<Category> {
    let list: Vec<&Rule> = rules().iter().filter(|r| r.kind == Kind::Files).collect();
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out = std::sync::Mutex::new(Vec::<(usize, Category)>::new());
    std::thread::scope(|sc| {
        for _ in 0..6 {
            sc.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= list.len() {
                        break;
                    }
                    let c = analyze_rule(list[i], env, now, running);
                    out.lock().unwrap().push((i, c));
                }
            });
        }
    });
    let mut v = out.into_inner().unwrap();
    v.sort_by_key(|(i, _)| *i);
    v.into_iter().map(|(_, c)| c).collect()
}

/// The biggest files of one root, for the expandable list. Returns (files, total count).
pub fn list_files(env: &Env, id: &str, root: &str, now: u64, running: &HashSet<String>, limit: usize) -> Result<(Vec<FileHit>, u64), String> {
    let r = rule(id).ok_or("unknown category")?;
    let found = expand_rule(r, env).into_iter().find(|p| p.to_string_lossy().eq_ignore_ascii_case(root)).ok_or("unknown folder")?;
    check_root(&found, env)?;
    let mut w = walk_root(&found, r, now, &excluded_dirs(r, running));
    let total = w.files.len() as u64;
    w.files.sort_by(|a, b| b.size.cmp(&a.size));
    w.files.truncate(limit);
    Ok((w.files, total))
}

// ───────────────────────── cleaning ─────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct CleanResult {
    pub category: String,
    pub freed: u64,
    pub deleted: u64,
    pub skipped: u64,
    pub errors: u64,
    pub notes: Vec<String>,
    pub dry_run: bool,
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Deleted(u64),
    Skipped(String),
    Failed(String),
}

/// The resolved form of a category root, taken once before anything is listed or deleted. Every handle that is
/// opened later must resolve inside it, so a parent folder swapped for a junction afterwards cannot redirect a deletion.
#[derive(Clone, Debug)]
pub struct Trusted(pub String);

impl Trusted {
    pub fn of(root: &Path) -> Trusted {
        Trusted(canon(&root.to_string_lossy()))
    }

    fn contains(&self, final_path: &str) -> bool {
        final_path.starts_with(&format!("{}\\", self.0.trim_end_matches('\\')))
    }
}

#[cfg(test)]
thread_local! {
    /// Test hook: runs between the path checks and opening the file, to simulate a swap in that gap.
    static GAP_HOOK: std::cell::RefCell<Option<Box<dyn Fn()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub fn set_gap_hook(f: Option<Box<dyn Fn()>>) {
    GAP_HOOK.with(|h| *h.borrow_mut() = f);
}

fn run_gap_hook() {
    #[cfg(test)]
    GAP_HOOK.with(|h| {
        if let Some(f) = h.borrow().as_ref() {
            f();
        }
    });
}

/// Opens a file or folder once, without following a link, with the rights needed to check and delete it.
/// Sharing is permissive, so only a program that holds the file without FILE_SHARE_DELETE makes this fail (in use).
fn open_for_delete(p: &Path, dir: bool) -> std::io::Result<std::fs::File> {
    const DELETE: u32 = 0x0001_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    std::fs::OpenOptions::new().access_mode(DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES).share_mode(7).custom_flags(OPEN_REPARSE_POINT | if dir { BACKUP_SEMANTICS } else { 0 }).open(p)
}

/// Where the open handle really points (all links resolved), normalised like `canon`.
fn final_path(f: &std::fs::File) -> Option<String> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    let mut buf = vec![0u16; 1024];
    let h = f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let mut n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
    if n > buf.len() {
        buf = vec![0u16; n + 1];
        n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
    }
    if n == 0 || n > buf.len() {
        return None;
    }
    let s = String::from_utf16_lossy(&buf[..n]);
    let s = s.strip_prefix("\\\\?\\").unwrap_or(&s).to_string();
    protect::norm_lower(&s)
}

/// Marks the open handle for deletion (the file goes when the handle closes). Clears read-only through the handle.
fn delete_by_handle(f: &std::fs::File, attrs: u32) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::*;
    let h = f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    unsafe {
        if attrs & 0x1 != 0 {
            let mut bi: FILE_BASIC_INFO = std::mem::zeroed();
            let na = attrs & !0x1;
            bi.FileAttributes = if na == 0 { 0x80 } else { na };
            if SetFileInformationByHandle(h, FileBasicInfo, &bi as *const _ as *const _, std::mem::size_of::<FILE_BASIC_INFO>() as u32) == 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        let di = FILE_DISPOSITION_INFO { DeleteFile: true };
        if SetFileInformationByHandle(h, FileDispositionInfo, &di as *const _ as *const _, std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32) == 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Checks one file and deletes it through the same open handle. `rel` is relative to `root` ("" = the root is the file).
/// `trusted` is the resolved root from before the listing: the handle must resolve inside it.
pub fn delete_one(root: &Path, trusted: &Trusted, rel: &str, r: &Rule, now: u64, excl: &HashSet<String>, dry_run: bool) -> Outcome {
    if !rel_ok(rel) {
        return Outcome::Failed("bad relative path".into());
    }
    if let Some(first) = rel.split('\\').next() {
        if !rel.is_empty() && excl.contains(&first.to_lowercase()) {
            return Outcome::Skipped("excluded folder".into());
        }
    }
    // Quick refusal by path: nothing between the root and the file may be a link.
    let mut cur = root.to_path_buf();
    if is_reparse(&cur) {
        return Outcome::Skipped("root is a link".into());
    }
    if !rel.is_empty() {
        for c in rel.split('\\') {
            cur.push(c);
            match std::fs::symlink_metadata(&cur) {
                Err(_) => return Outcome::Skipped("already gone".into()),
                Ok(m) if m.file_attributes() & REPARSE != 0 => return Outcome::Skipped("link".into()),
                Ok(_) => {}
            }
        }
    }
    // The gap this closes: from here on only the handle is trusted, not the path.
    run_gap_hook();
    let f = match open_for_delete(&cur, false) {
        Ok(f) => f,
        Err(e) => {
            return match e.raw_os_error() {
                Some(2) | Some(3) => Outcome::Skipped("already gone".into()),
                Some(32) | Some(33) => Outcome::Skipped("in use".into()),
                Some(5) => Outcome::Skipped("not allowed".into()),
                _ => Outcome::Failed(e.to_string()),
            };
        }
    };
    let Ok(md) = f.metadata() else { return Outcome::Failed("cannot read the file".into()) };
    let attrs = md.file_attributes();
    if attrs & REPARSE != 0 {
        return Outcome::Skipped("link".into());
    }
    if attrs & 0x10 != 0 || !md.is_file() {
        return Outcome::Skipped("not a file".into());
    }
    let Some(fp) = final_path(&f) else { return Outcome::Skipped("cannot resolve the file".into()) };
    let inside = if rel.is_empty() { fp == trusted.0 } else { trusted.contains(&fp) };
    if !inside {
        return Outcome::Skipped("resolves outside the category".into());
    }
    let name = fp.rsplit('\\').next().unwrap_or("").to_string();
    if !file_matches(r, &name, newest(&md), now) {
        return Outcome::Skipped("no longer matches the rule".into());
    }
    let size = md.len();
    if dry_run {
        return Outcome::Deleted(size);
    }
    match delete_by_handle(&f, attrs) {
        Ok(()) => Outcome::Deleted(size),
        Err(e) if matches!(e.raw_os_error(), Some(32) | Some(33) | Some(5)) => Outcome::Skipped("in use or not allowed".into()),
        Err(e) => Outcome::Failed(e.to_string()),
    }
}

fn prune_empty_dirs(root: &Path, trusted: &Trusted, dirs: &[(String, u64)], r: &Rule, now: u64, excl: &HashSet<String>) {
    let mut ds: Vec<&(String, u64)> = dirs.iter().collect();
    ds.sort_by_key(|d| std::cmp::Reverse(d.0.matches('\\').count()));
    let cutoff = now.saturating_sub(r.min_age_hours * 3600);
    for (d, listed_age) in ds {
        if !rel_ok(d) || excl.contains(&d.split('\\').next().unwrap_or("").to_lowercase()) {
            continue;
        }
        if r.min_age_hours > 0 && *listed_age > cutoff {
            continue;
        }
        let Ok(f) = open_for_delete(&root.join(d), true) else { continue };
        let Ok(md) = f.metadata() else { continue };
        if md.file_attributes() & REPARSE != 0 || !md.is_dir() {
            continue;
        }
        if r.min_age_hours > 0 && md.created().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|x| x.as_secs()).unwrap_or(0) > cutoff {
            continue;
        }
        if !final_path(&f).is_some_and(|fp| trusted.contains(&fp)) {
            continue;
        }
        // A non-empty folder refuses to be deleted, so only empty ones go.
        let _ = delete_by_handle(&f, 0);
    }
}

/// Cleans one file-based category (or one root of it, or the listed relative paths of that root).
pub fn clean(env: &Env, id: &str, root_filter: Option<&str>, rels: Option<&[String]>, now: u64, running: &HashSet<String>, dry_run: bool) -> Result<CleanResult, String> {
    let r = rule(id).ok_or("unknown category")?;
    if r.kind != Kind::Files {
        return Err("this category is not cleaned by deleting files".into());
    }
    check_env(env)?;
    let mut res = CleanResult { category: id.to_string(), dry_run, ..Default::default() };
    if let Some(p) = blocked_by(r, running) {
        res.skipped += 1;
        res.notes.push(format!("{} is running, so its cache was left alone", p));
        return Ok(res);
    }
    let excl = excluded_dirs(r, running);
    let roots = expand_rule(r, env);
    if let Some(f) = root_filter {
        if !roots.iter().any(|p| p.to_string_lossy().eq_ignore_ascii_case(f)) {
            return Err("that folder does not belong to the category".into());
        }
    }
    if rels.is_some() && root_filter.is_none() {
        return Err("relative paths need a folder".into());
    }
    for root in roots {
        if let Some(f) = root_filter {
            if !root.to_string_lossy().eq_ignore_ascii_case(f) {
                continue;
            }
        }
        if let Err(e) = check_root(&root, env) {
            res.skipped += 1;
            res.notes.push(format!("a folder was refused: {}", e));
            continue;
        }
        // Resolved once, before anything is listed: every deletion handle must end up inside this.
        let trusted = Trusted::of(&root);
        let (list, dirs): (Vec<String>, Vec<(String, u64)>) = match rels {
            Some(l) => (l.to_vec(), vec![]),
            None => {
                let w = walk_root(&root, r, now, &excl);
                (w.files.into_iter().map(|f| f.rel).collect(), w.dirs)
            }
        };
        for rel in list {
            match delete_one(&root, &trusted, &rel, r, now, &excl, dry_run) {
                Outcome::Deleted(sz) => {
                    res.deleted += 1;
                    res.freed += sz;
                }
                Outcome::Skipped(_) => res.skipped += 1,
                Outcome::Failed(e) => {
                    res.errors += 1;
                    if res.notes.len() < 5 {
                        res.notes.push(e);
                    }
                }
            }
        }
        if !dry_run && rels.is_none() {
            prune_empty_dirs(&root, &trusted, &dirs, r, now, &excl);
        }
    }
    crate::log::info(&format!("cleaner{}: {} -> {} files, {} freed, {} skipped, {} errors", if dry_run { " (dry run)" } else { "" }, id, res.deleted, human_size(res.freed), res.skipped, res.errors));
    Ok(res)
}

#[cfg(test)]
mod tests;
