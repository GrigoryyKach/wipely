//! The protection list: paths, registry keys, registry values and services that Wipely never removes.
//!
//! The same code runs in the UI and again in the helper, which does not trust the UI.
//! Every function answers `Ok(())` when the target may be touched, and `Err(reason)` when it may not.
//! The rules prefer blocking: a false block leaves a trace behind, a false allow could break Windows.

use crate::util::{expand_env, from_wide, wide};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static EXTRA: Mutex<Vec<Vec<String>>> = Mutex::new(Vec::new());

/// Adds a folder (and everything below it) to the protection list for this process.
/// Used for Wipely's own folders and the profile folders the UI passes to the helper.
pub fn add_protected_tree(path: &str) {
    if let Ok((_, comps)) = lexical(path) {
        let lower: Vec<String> = comps.iter().map(|c| c.to_lowercase()).collect();
        let mut g = EXTRA.lock().unwrap();
        if !g.contains(&lower) {
            g.push(lower);
        }
    }
}

// ───────────────────────── paths ─────────────────────────

/// Splits a path into a drive (`C:`) and components, resolving `.`/`..`, trailing dots and spaces,
/// `\\?\` prefixes, environment variables and forward slashes. Rejects anything ambiguous.
pub fn lexical(input: &str) -> Result<(String, Vec<String>), String> {
    let mut s = expand_env(input.trim());
    if s.contains('%') {
        return Err("unexpanded environment variable".into());
    }
    s = s.replace('/', "\\");
    if let Some(r) = s.strip_prefix("\\\\?\\") {
        if r.len() >= 4 && r[..4].eq_ignore_ascii_case("UNC\\") {
            return Err("network path".into());
        }
        s = r.to_string();
    } else if s.starts_with("\\\\") {
        return Err("network or device path".into());
    }
    let bytes = s.as_bytes();
    if bytes.len() < 2 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return Err("not an absolute drive path".into());
    }
    if bytes.len() > 2 && bytes[2] != b'\\' {
        return Err("drive-relative path".into());
    }
    let drive = s[..2].to_uppercase();
    let mut comps: Vec<String> = Vec::new();
    for raw in s[2..].split('\\') {
        if raw.is_empty() || raw == "." {
            continue;
        }
        if raw == ".." {
            if comps.pop().is_none() {
                return Err("path escapes the drive root".into());
            }
            continue;
        }
        if raw.contains(['<', '>', '"', '|', '?', '*', ':']) || raw.chars().any(|c| (c as u32) < 32) {
            return Err("invalid characters in path".into());
        }
        let trimmed = raw.trim_end_matches(['.', ' ']);
        if trimmed.is_empty() {
            return Err("component made of dots or spaces".into());
        }
        comps.push(trimmed.to_string());
    }
    Ok((drive, comps))
}

fn join(drive: &str, comps: &[String]) -> String {
    if comps.is_empty() { format!("{}\\", drive) } else { format!("{}\\{}", drive, comps.join("\\")) }
}

fn looks_like_short_name(c: &str) -> bool {
    // NAME~1 or NAME~12 with an optional short extension.
    let base = c.split('.').next().unwrap_or(c);
    if let Some(pos) = base.rfind('~') {
        let (head, tail) = (&base[..pos], &base[pos + 1..]);
        return !head.is_empty() && head.len() <= 6 && !tail.is_empty() && tail.chars().all(|ch| ch.is_ascii_digit());
    }
    false
}

fn long_path(p: &str) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::GetLongPathNameW;
    let w = wide(p);
    unsafe {
        let n = GetLongPathNameW(w.as_ptr(), std::ptr::null_mut(), 0);
        if n == 0 {
            return None;
        }
        let mut buf = vec![0u16; n as usize + 1];
        let n2 = GetLongPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32);
        if n2 == 0 {
            return None;
        }
        Some(from_wide(&buf))
    }
}

/// The deepest existing ancestor of `comps`, its canonical form (junctions, links and 8.3 names resolved)
/// and the components that do not exist yet.
fn resolve_existing(drive: &str, comps: &[String]) -> Option<(Vec<String>, Vec<String>)> {
    let mut n = comps.len();
    loop {
        let p = join(drive, &comps[..n]);
        if Path::new(&p).exists() {
            let canon = std::fs::canonicalize(&p).ok()?;
            let cs = canon.to_string_lossy().to_string();
            let cs = cs.strip_prefix("\\\\?\\").unwrap_or(&cs).to_string();
            if cs.starts_with("UNC\\") {
                return None;
            }
            let (_, cc) = lexical(&cs).ok()?;
            return Some((cc, comps[n..].to_vec()));
        }
        if n == 0 {
            return None;
        }
        n -= 1;
    }
}

/// Checks a file-system path. Resolves junctions, symlinks and 8.3 names first, then applies the rules to
/// both the written form and the real location.
pub fn check_path(input: &str) -> Result<(), String> {
    let (drive, comps) = lexical(input)?;
    let mut candidates: Vec<Vec<String>> = vec![comps.clone()];
    // Expand 8.3 names where the path exists.
    if comps.iter().any(|c| looks_like_short_name(c)) {
        let lp = long_path(&join(&drive, &comps));
        match lp {
            Some(l) => {
                let (_, lc) = lexical(&l)?;
                candidates.push(lc);
            }
            None => return Err("an 8.3 short name that cannot be resolved".into()),
        }
    }
    if let Some((mut canon, rest)) = resolve_existing(&drive, &comps) {
        canon.extend(rest);
        if canon.iter().any(|c| looks_like_short_name(c)) {
            return Err("an 8.3 short name in the real location".into());
        }
        candidates.push(canon);
    }
    for c in &candidates {
        let lower: Vec<String> = c.iter().map(|x| x.to_lowercase()).collect();
        rules_path(&lower)?;
    }
    Ok(())
}

const SECURITY_PRODUCTS: &[&str] = &[
    "windows defender",
    "windows defender advanced threat protection",
    "windows security",
    "windowsdefender",
    "defender",
    "crowdstrike",
    "kaspersky",
    "kaspersky lab",
    "eset",
    "avast software",
    "avg",
    "bitdefender",
    "mcafee",
    "norton",
    "symantec",
    "malwarebytes",
    "sophos",
    "trend micro",
    "f-secure",
    "webroot",
    "cylance",
    "sentinelone",
    "carbon black",
    "panda security",
    "comodo",
];

/// Folder names that must not be removed when they sit directly under a program root
/// (`Program Files`, `ProgramData`, `AppData\Local`, `AppData\Roaming`, `LocalLow`).
const SHARED_FOLDERS: &[&str] = &[
    "microsoft",
    "windows",
    "packages",
    "windowsapps",
    "microsoft.net",
    "dotnet",
    "common files",
    "windows nt",
    "windows mail",
    "windows media player",
    "windows photo viewer",
    "windows portable devices",
    "windowspowershell",
    "internet explorer",
    "reference assemblies",
    "msbuild",
    "modifiablewindowsapps",
    "microsoft shared",
    "wipely",
    "nimvoro",
];

const USER_FOLDERS: &[&str] = &[
    "documents",
    "desktop",
    "downloads",
    "pictures",
    "music",
    "videos",
    "favorites",
    "links",
    "contacts",
    "saved games",
    "searches",
    "3d objects",
    "my documents",
    "my music",
    "my pictures",
    "my videos",
    "appdata",
    "application data",
    "local settings",
    "start menu",
    "templates",
    "cookies",
    "recent",
    "sendto",
    "nethood",
    "printhood",
];

const SYNC_ROOTS: &[&str] = &["dropbox", "google drive", "googledrive", "icloud drive", "iclouddrive", "box", "mega", "nextcloud", "pcloud drive", "sync"];

fn is_sync_root(c: &str) -> bool {
    c.starts_with("onedrive") || SYNC_ROOTS.contains(&c)
}

fn is_security_name(c: &str) -> bool {
    SECURITY_PRODUCTS.iter().any(|s| c == *s) || c.starts_with("windows defender") || c.starts_with("kaspersky") || c.starts_with("bitdefender") || c.starts_with("malwarebytes") || c.starts_with("eset")
}

fn starts_with(a: &[String], b: &[&str]) -> bool {
    a.len() >= b.len() && a.iter().zip(b).all(|(x, y)| x == y)
}

/// Returns true when `comps` is inside a Start menu programs folder, a desktop or the taskbar pins folder
/// at a depth where a single shortcut (or a shortcut folder) may be removed.
fn shortcut_zone(comps: &[String]) -> bool {
    // comps[0] is the drive.
    let c = &comps[1..];
    // C:\ProgramData\Microsoft\Windows\Start Menu\Programs\<x...>
    if starts_with(c, &["programdata", "microsoft", "windows", "start menu", "programs"]) && c.len() > 5 {
        return true;
    }
    if c.len() > 2 && c[0] == "users" {
        let rest = &c[2..];
        if starts_with(rest, &["appdata", "roaming", "microsoft", "windows", "start menu", "programs"]) && rest.len() > 6 {
            return true;
        }
        if starts_with(rest, &["appdata", "roaming", "microsoft", "internet explorer", "quick launch", "user pinned"]) && rest.len() > 6 {
            return true;
        }
        if starts_with(rest, &["desktop"]) && rest.len() > 1 {
            return true;
        }
    }
    false
}

fn rules_path(comps: &[String]) -> Result<(), String> {
    if comps.len() == 0 {
        return Err("empty path".into());
    }
    // `comps` here has no drive; add a placeholder so the helper functions index consistently.
    let mut full = vec!["c:".to_string()];
    full.extend(comps.iter().cloned());
    let c = &full[1..]; // components below the drive root
    if c.is_empty() {
        return Err("a drive root".into());
    }
    // User-supplied and own protected trees.
    for extra in EXTRA.lock().unwrap().iter() {
        let e = &extra[..];
        if c.len() >= e.len() && c[..e.len()] == *e {
            return Err("a folder Wipely protects (its own data or a profile root)".into());
        }
    }
    // Real %WINDIR% when it is not C:\Windows.
    if let Ok(w) = std::env::var("WINDIR") {
        if let Ok((_, wc)) = lexical(&w) {
            let wl: Vec<String> = wc.iter().map(|x| x.to_lowercase()).collect();
            if !wl.is_empty() && c.len() >= wl.len() && c[..wl.len()] == wl[..] {
                return Err("the Windows folder".into());
            }
        }
    }
    let top = c[0].as_str();
    if top == "windows" {
        return Err("the Windows folder".into());
    }
    if matches!(top, "system volume information" | "$recycle.bin" | "recovery" | "windows.old" | "$windows.~bt" | "$windows.~ws" | "boot" | "efi" | "$sysreset" | "config.msi" | "msocache") {
        return Err("a system folder".into());
    }
    if top.starts_with("$") {
        return Err("a system folder".into());
    }
    if matches!(top, "pagefile.sys" | "hiberfil.sys" | "swapfile.sys" | "bootmgr" | "dumpstack.log.tmp") {
        return Err("a system file".into());
    }
    if is_sync_root(top) {
        return Err("a synced folder".into());
    }
    // Program roots: C:\Program Files, C:\Program Files (x86), C:\ProgramData.
    if matches!(top, "program files" | "program files (x86)" | "programdata") {
        if c.len() == 1 {
            return Err("a program root folder".into());
        }
        let child = c[1].as_str();
        if top == "programdata" && child == "microsoft" && shortcut_zone(&full) {
            return Ok(());
        }
        if SHARED_FOLDERS.contains(&child) || is_security_name(child) {
            if child == "common files" && c.len() > 2 && !SHARED_FOLDERS.contains(&c[2].as_str()) && !is_security_name(&c[2]) && !matches!(c[2].as_str(), "system" | "services" | "speechengines" | "designer" | "mapi") {
                return Ok(());
            }
            return Err("a shared, system or security folder".into());
        }
        if child.starts_with("windows ") || child.starts_with("microsoft.net") {
            return Err("a Windows component folder".into());
        }
        // Security product folders one level deeper (e.g. Program Files\Common Files\<AV>).
        return Ok(());
    }
    // Profiles.
    if top == "users" {
        if c.len() == 1 {
            return Err("the Users folder".into());
        }
        let user = c[1].as_str();
        if c.len() == 2 {
            return Err("a profile root".into());
        }
        if matches!(user, "default" | "default user" | "all users" | "public") && c.len() == 3 {
            // Public\Desktop etc. are roots; children are checked below.
        }
        let rest = &c[2..];
        let r0 = rest[0].as_str();
        if r0.starts_with("ntuser") || r0 == "appdata" && rest.len() == 1 {
            return Err("a profile system file or the AppData root".into());
        }
        if is_sync_root(r0) {
            return Err("a synced folder".into());
        }
        if rest.len() == 1 && USER_FOLDERS.contains(&r0) {
            return Err("a user folder".into());
        }
        if user == "public" && rest.len() == 1 {
            return Err("a Public profile folder".into());
        }
        if shortcut_zone(&full) {
            return Ok(());
        }
        if r0 == "desktop" && rest.len() >= 1 {
            // Files on the desktop other than shortcuts are the user's own.
            return Err("a file on the desktop that is not a shortcut zone".into());
        }
        if matches!(r0, "documents" | "downloads" | "pictures" | "music" | "videos" | "favorites" | "saved games" | "contacts" | "links" | "searches" | "3d objects") {
            return Err("the user's own files".into());
        }
        if r0 == "appdata" {
            let area = rest[1].as_str();
            if rest.len() == 2 {
                if matches!(area, "local" | "roaming" | "locallow") {
                    return Err("an AppData root".into());
                }
            }
            if matches!(area, "local" | "roaming" | "locallow") && rest.len() >= 3 {
                let child = rest[2].as_str();
                if rest.len() == 3 && child == "temp" && area == "local" {
                    return Err("the Temp root".into());
                }
                if SHARED_FOLDERS.contains(&child) || is_security_name(child) {
                    return Err("a shared, system or security folder".into());
                }
                if area == "local" && matches!(child, "programs") && rest.len() == 3 {
                    return Err("the per-user programs root".into());
                }
            }
        }
        return Ok(());
    }
    Ok(())
}

// ───────────────────────── user data ─────────────────────────

const USER_DATA_EXT: &[&str] = &[
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "odt", "ods", "odp", "txt", "rtf", "md", "csv", "jpg", "jpeg", "png", "gif", "bmp", "tif", "tiff", "webp", "heic", "psd", "ai", "svg", "raw", "cr2", "nef",
    "mp3", "wav", "flac", "m4a", "ogg", "mp4", "mkv", "avi", "mov", "wmv", "webm", "zip", "rar", "7z", "tar", "gz", "iso", "kdbx", "pst", "ost", "one", "sqlite", "db", "key", "pem", "pfx", "wallet", "dwg", "blend", "fbx", "sln",
];

/// True for a file whose extension marks it as the user's own data. Such files are never pre-selected
/// and need an explicit tick.
pub fn is_user_data(path: &str) -> bool {
    match Path::new(path).extension().and_then(|e| e.to_str()) {
        Some(e) => USER_DATA_EXT.contains(&e.to_ascii_lowercase().as_str()),
        None => false,
    }
}

// ───────────────────────── registry ─────────────────────────

fn key_parts(full: &str) -> Result<(crate::registry::Hive, Vec<String>), String> {
    let (hive, rest) = crate::registry::split_key(full).ok_or("an unsupported registry hive")?;
    let mut comps: Vec<String> = Vec::new();
    for p in rest.split('\\') {
        if p.is_empty() {
            continue;
        }
        if p == ".." || p == "." {
            return Err("relative registry path".into());
        }
        comps.push(p.to_lowercase());
    }
    // WOW6432Node mirrors SOFTWARE; the same rules apply to it.
    if comps.len() >= 2 && comps[0] == "software" && comps[1] == "wow6432node" {
        comps.remove(1);
    }
    Ok((hive, comps))
}

const VENDOR_BLOCK: &[&str] = &["microsoft", "policies", "clients", "registeredapplications", "odbc", "setup", "windows", "wow6432node", "classes"];

const CLASSES_BLOCK: &[&str] = &[
    "*", "directory", "folder", "drive", "allfilesystemobjects", "systemfileassociations", "mscfile", "lnkfile", "inffile", "exefile", "batfile", "cmdfile", "dllfile", "txtfile", "http", "https", "ftp", "file", "shell", "clsid", "interface", "typelib", "appid", "installer", "wow6432node",
    "local settings", "applications", "protocols", "mime", "filter", "dllfile", "regfile", "cplfile", "sysfile", "htmlfile", "chm.file", "microsoft.windows.search", "ms-settings", "unknown", "any", "audiocd", "cdaudio", "desktop", "network", "printers",
];

const CLASSES_EXT_BLOCK: &[&str] = &[".exe", ".dll", ".lnk", ".bat", ".cmd", ".com", ".msi", ".reg", ".sys", ".inf", ".url", ".txt", ".zip", ".ini", ".cpl", ".scr", ".msc", ".msu", ".cab", ".ocx", ".vbs", ".js", ".ps1", ".htm", ".html", ".xml", ".log", ".tmp", ".lib", ".manifest", ".mui", ".theme"];

const SERVICES_BLOCK: &[&str] = &[
    "windefend", "wdfilter", "wdnissvc", "wdboot", "sense", "wscsvc", "mpssvc", "bfe", "eventlog", "rpcss", "rpceptmapper", "dcomlaunch", "lsm", "samss", "winlogon", "wuauserv", "trustedinstaller", "msiserver", "sharedaccess", "securityhealthservice", "sgrmbroker", "vss", "swprv", "volsnap", "schedule", "profsvc",
    "gpsvc", "dnscache", "dhcp", "netlogon", "lanmanserver", "lanmanworkstation", "winmgmt", "wmiapadapter", "cryptsvc", "bits", "themes", "audiosrv", "plugplay", "power", "spooler", "tcpip", "ntfs", "fastfat", "disk", "partmgr", "volmgr", "mountmgr", "ksecdd", "cng", "ci",
];

/// Checks a registry key that would be deleted together with everything below it.
pub fn check_key(full: &str) -> Result<(), String> {
    let (hive, c) = key_parts(full)?;
    let hklm = hive == crate::registry::Hive::Hklm;
    if c.is_empty() {
        return Err("a registry hive root".into());
    }
    let s: Vec<&str> = c.iter().map(|x| x.as_str()).collect();
    match s[0] {
        "system" => {
            if !hklm {
                return Err("not a supported key".into());
            }
            // Only a service's own key: SYSTEM\CurrentControlSet\Services\<name> (or ControlSet00N).
            if s.len() >= 4 && (s[1] == "currentcontrolset" || (s[1].starts_with("controlset") && s[1].len() == 13)) && s[2] == "services" {
                if SERVICES_BLOCK.contains(&s[3]) {
                    return Err("a core or security service".into());
                }
                return Ok(());
            }
            Err("HKLM\\SYSTEM is protected except a program's own service key".into())
        }
        "software" => {
            if s.len() == 1 {
                return Err("the SOFTWARE root".into());
            }
            let v = s[1];
            if v == "classes" {
                return check_classes(&s[2..]);
            }
            if v == "microsoft" {
                return check_microsoft(&s[2..]);
            }
            if VENDOR_BLOCK.contains(&v) {
                return Err("a shared vendor key".into());
            }
            if is_security_name(v) {
                return Err("a security product key".into());
            }
            Ok(())
        }
        _ => Err("not a supported registry area".into()),
    }
}

fn check_microsoft(r: &[&str]) -> Result<(), String> {
    // Allowed exceptions below Microsoft: one App Paths entry, one Uninstall entry, MSI per-product registration.
    if r.len() >= 4 && r[0] == "windows" && r[1] == "currentversion" {
        if (r[2] == "app paths" || r[2] == "uninstall") && r.len() == 4 {
            return Ok(());
        }
        // A program's own sub-key below its App Paths / Uninstall entry is covered by the entry itself.
        if (r[2] == "app paths" || r[2] == "uninstall") && r.len() > 4 {
            return Ok(());
        }
        if r[2] == "installer" && r.len() >= 7 && r[3] == "userdata" && r[5] == "products" {
            return Ok(());
        }
    }
    Err("HKLM/HKCU Software\\Microsoft is protected except the program's own entries".into())
}

fn check_classes(r: &[&str]) -> Result<(), String> {
    if r.is_empty() {
        return Err("the Classes root".into());
    }
    let name = r[0];
    // Context-menu verbs and handlers on the generic classes.
    if matches!(name, "*" | "directory" | "folder" | "drive" | "allfilesystemobjects" | "directory\\background") {
        let rest = &r[1..];
        let rest = if rest.first() == Some(&"background") { &rest[1..] } else { rest };
        if rest.len() >= 2 && rest[0] == "shell" {
            return Ok(());
        }
        if rest.len() >= 3 && rest[0] == "shellex" && rest[1] == "contextmenuhandlers" {
            return Ok(());
        }
        return Err("a generic shell class".into());
    }
    if name == "applications" {
        if r.len() >= 2 {
            return Ok(());
        }
        return Err("the Applications root".into());
    }
    if matches!(name, "clsid" | "typelib" | "interface" | "appid") {
        if r.len() >= 2 && r[1].starts_with('{') {
            return Ok(());
        }
        return Err("a COM registration root".into());
    }
    if name == "installer" {
        if r.len() >= 3 && matches!(r[1], "products" | "features" | "upgradecodes") {
            return Ok(());
        }
        return Err("the Installer registration root".into());
    }
    if CLASSES_BLOCK.contains(&name) {
        return Err("a system class".into());
    }
    if name.starts_with('.') {
        if CLASSES_EXT_BLOCK.contains(&name) {
            return Err("a system file extension".into());
        }
        let ext = name.trim_start_matches('.');
        if USER_DATA_EXT.contains(&ext) {
            return Err("a user-data file extension".into());
        }
    }
    if name.starts_with("microsoft.") || name.starts_with("windows.") || name.starts_with("ms-") {
        return Err("a Windows class".into());
    }
    Ok(())
}

/// Registry locations where single values (not whole keys) may be removed or changed.
pub fn check_value(key: &str, name: &str) -> Result<(), String> {
    let (_, c) = key_parts(key)?;
    let s = c.join("\\");
    const ALLOWED: &[&str] = &[
        "software\\microsoft\\windows\\currentversion\\run",
        "software\\microsoft\\windows\\currentversion\\runonce",
        "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\run",
        "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\run32",
        "software\\microsoft\\windows\\currentversion\\explorer\\startupapproved\\startupfolder",
        "software\\microsoft\\windows\\currentversion\\sharedlls",
        "system\\currentcontrolset\\services\\sharedaccess\\parameters\\firewallpolicy\\firewallrules",
    ];
    if !ALLOWED.contains(&s.as_str()) {
        // Values of keys that are themselves removable (a program's own key) are fine.
        return check_key(key).map_err(|e| format!("values here are protected: {}", e));
    }
    if name.is_empty() {
        return Err("the default value".into());
    }
    Ok(())
}

pub fn check_service(name: &str) -> Result<(), String> {
    let n = name.to_lowercase();
    if n.is_empty() || n.contains(['\\', '/']) {
        return Err("invalid service name".into());
    }
    if SERVICES_BLOCK.contains(&n.as_str()) {
        return Err("a core or security service".into());
    }
    Ok(())
}

/// The folder a program's files may be found in, resolved for display and comparison (lowercase, normalised).
pub fn norm_lower(p: &str) -> Option<String> {
    let (d, c) = lexical(p).ok()?;
    Some(join(&d, &c).to_lowercase())
}

/// True when `child` is `parent` or lives below it (normalised, case-insensitive).
pub fn is_inside(child: &str, parent: &str) -> bool {
    match (norm_lower(child), norm_lower(parent)) {
        (Some(c), Some(p)) => {
            let p = p.trim_end_matches('\\');
            c == p || c.starts_with(&format!("{}\\", p))
        }
        _ => false,
    }
}

pub fn pathbuf_ok(p: &Path) -> Result<PathBuf, String> {
    let s = p.to_string_lossy().to_string();
    check_path(&s)?;
    Ok(p.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocked(p: &str) -> bool {
        check_path(p).is_err()
    }
    fn ok(p: &str) {
        if let Err(e) = check_path(p) {
            panic!("{} should be allowed: {}", p, e);
        }
    }

    #[test]
    fn windows_folder_and_roots() {
        assert!(blocked("C:\\Windows"));
        assert!(blocked("C:\\Windows\\System32\\drivers\\x.sys"));
        assert!(blocked("C:\\"));
        assert!(blocked("C:\\Program Files"));
        assert!(blocked("C:\\Program Files (x86)"));
        assert!(blocked("C:\\ProgramData"));
        assert!(blocked("C:\\Users"));
        assert!(blocked("C:\\Users\\bob"));
        assert!(blocked("C:\\Users\\bob\\AppData"));
        assert!(blocked("C:\\Users\\bob\\AppData\\Local"));
        assert!(blocked("C:\\Users\\bob\\AppData\\Roaming"));
        assert!(blocked("C:\\Users\\bob\\AppData\\LocalLow"));
        assert!(blocked("C:\\Users\\bob\\Documents"));
        assert!(blocked("C:\\Users\\bob\\Documents\\x"));
        assert!(blocked("C:\\Users\\bob\\Desktop"));
        assert!(blocked("C:\\Users\\bob\\Downloads\\a.zip"));
        assert!(blocked("C:\\Users\\bob\\OneDrive\\Docs"));
        assert!(blocked("D:\\"));
        assert!(blocked("C:\\System Volume Information"));
    }

    #[test]
    fn shared_and_security_folders() {
        assert!(blocked("C:\\Program Files\\Common Files"));
        assert!(blocked("C:\\Program Files\\Common Files\\Microsoft Shared\\x"));
        assert!(blocked("C:\\Program Files\\Windows Defender\\x.dll"));
        assert!(blocked("C:\\Program Files\\WindowsApps\\a"));
        assert!(blocked("C:\\ProgramData\\Microsoft\\Windows\\x"));
        assert!(blocked("C:\\ProgramData\\Packages\\a"));
        assert!(blocked("C:\\Users\\bob\\AppData\\Local\\Microsoft\\Edge"));
        assert!(blocked("C:\\Users\\bob\\AppData\\Local\\Packages\\x"));
        assert!(blocked("C:\\Users\\bob\\AppData\\Local\\Temp"));
        assert!(blocked("C:\\Program Files\\dotnet\\shared"));
        assert!(blocked("C:\\Program Files\\Kaspersky Lab\\x"));
        assert!(blocked("C:\\ProgramData\\Wipely\\Quarantine"));
        assert!(blocked("C:\\Users\\bob\\AppData\\Roaming\\NIMVORO"));
    }

    #[test]
    fn program_folders_are_allowed() {
        ok("C:\\Program Files\\Vendor\\App");
        ok("C:\\Program Files (x86)\\Vendor");
        ok("C:\\ProgramData\\Vendor\\App");
        ok("C:\\Users\\bob\\AppData\\Roaming\\Vendor\\App");
        ok("C:\\Users\\bob\\AppData\\Local\\Vendor");
        ok("C:\\Users\\bob\\AppData\\LocalLow\\Vendor");
        ok("C:\\Users\\bob\\AppData\\Local\\Temp\\Vendor123");
        ok("C:\\Program Files\\Common Files\\VendorShared");
        ok("D:\\Games\\Some Game");
    }

    #[test]
    fn shortcut_zones() {
        ok("C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Vendor\\App.lnk");
        ok("C:\\Users\\bob\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\App.lnk");
        ok("C:\\Users\\bob\\AppData\\Roaming\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned\\TaskBar\\App.lnk");
        ok("C:\\Users\\bob\\Desktop\\App.lnk");
        ok("C:\\Users\\Public\\Desktop\\App.lnk");
        assert!(blocked("C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs"));
        assert!(blocked("C:\\ProgramData\\Microsoft\\Windows\\Start Menu"));
        assert!(blocked("C:\\Users\\bob\\Desktop"));
    }

    #[test]
    fn tricky_forms() {
        assert!(blocked("c:\\WINDOWS\\system32"));
        assert!(blocked("C:\\Windows\\"));
        assert!(blocked("C:/Windows/System32"));
        assert!(blocked("\\\\?\\C:\\Windows\\System32"));
        assert!(blocked("\\\\?\\UNC\\server\\share"));
        assert!(blocked("\\\\server\\share\\x"));
        assert!(blocked("C:\\Windows.\\System32"));
        assert!(blocked("C:\\Windows \\System32"));
        assert!(blocked("C:\\Windows...\\x"));
        assert!(blocked("C:\\Program Files\\Vendor\\..\\..\\Windows\\System32"));
        assert!(blocked("C:\\Program Files\\Vendor\\.."));
        assert!(blocked("C:\\Program Files\\Vendor\\..\\..\\.."));
        assert!(blocked("relative\\path"));
        assert!(blocked("C:relative"));
        assert!(blocked("%UNKNOWNVAR_XYZ%\\x"));
        assert!(blocked("C:\\Program Files\\x:stream"));
        assert!(blocked("C:\\Program Files\\a*"));
        assert!(blocked("C:\\PROGRA~1"));
        assert!(blocked("C:\\Users\\bob\\APPDAT~1"));
        assert!(blocked("C:\\Windows\\SYSTEM~1\\x"));
        assert!(blocked(""));
    }

    #[test]
    fn environment_variables() {
        assert!(blocked("%WINDIR%\\System32"));
        assert!(blocked("%SystemRoot%"));
        assert!(blocked("%ProgramFiles%"));
        assert!(blocked("%APPDATA%"));
        assert!(blocked("%LOCALAPPDATA%"));
        assert!(blocked("%USERPROFILE%"));
        assert!(blocked("%TEMP%\\.."));
    }

    #[test]
    fn real_short_names_resolve() {
        // These exist on every Windows machine and must resolve to the protected long names.
        assert!(blocked("C:\\PROGRA~1"));
        assert!(blocked("C:\\Windows\\SYSTEM~1"));
    }

    #[test]
    fn junction_into_windows_is_blocked() {
        let base = std::env::temp_dir().join(format!("wipely-junction-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let link = base.join("link");
        let st = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(&link).arg("C:\\Windows").output();
        let made = st.map(|o| o.status.success()).unwrap_or(false);
        if made {
            assert!(blocked(&format!("{}\\System32", link.display())), "junction to Windows must be blocked");
            assert!(blocked(&link.display().to_string()), "the junction itself resolves to Windows");
            // remove the link only (rmdir never follows it)
            let _ = std::process::Command::new("cmd").args(["/C", "rmdir"]).arg(&link).output();
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn extra_protected_trees() {
        add_protected_tree("D:\\Extra\\Own");
        assert!(blocked("D:\\Extra\\Own\\x"));
        ok("D:\\Extra\\Other");
    }

    #[test]
    fn user_data_extensions() {
        assert!(is_user_data("C:\\x\\a.DOCX"));
        assert!(is_user_data("C:\\x\\a.jpg"));
        assert!(!is_user_data("C:\\x\\a.dll"));
        assert!(!is_user_data("C:\\x\\noext"));
    }

    #[test]
    fn registry_keys() {
        assert!(check_key("HKLM\\SOFTWARE").is_err());
        assert!(check_key("HKLM").is_err());
        assert!(check_key("HKCU\\Software").is_err());
        assert!(check_key("HKLM\\SOFTWARE\\Microsoft").is_err());
        assert!(check_key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion").is_err());
        assert!(check_key("HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows").is_err());
        assert!(check_key("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run").is_err());
        assert!(check_key("HKLM\\SOFTWARE\\Policies\\X").is_err());
        assert!(check_key("HKLM\\SYSTEM\\CurrentControlSet\\Control").is_err());
        assert!(check_key("HKLM\\SYSTEM").is_err());
        assert!(check_key("HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend").is_err());
        assert!(check_key("HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters").is_err());
        assert!(check_key("HKLM\\SOFTWARE\\Classes").is_err());
        assert!(check_key("HKLM\\SOFTWARE\\Classes\\.exe").is_err());
        assert!(check_key("HKLM\\SOFTWARE\\Classes\\.docx").is_err());
        assert!(check_key("HKLM\\SOFTWARE\\Classes\\CLSID").is_err());
        assert!(check_key("HKLM\\SOFTWARE\\Classes\\Directory\\shell").is_err());
        assert!(check_key("HKLM\\SOFTWARE\\Classes\\*").is_err());
        assert!(check_key("HKEY_USERS\\x").is_err());
        assert!(check_key("HKCU\\Environment").is_err());
        assert!(check_key("HKLM\\SOFTWARE\\Microsoft\\..\\Classes").is_err());
        assert!(check_key("HKLM\\SOFTWARE\\Classes\\Installer").is_err());
        assert!(check_key("HKLM\\SOFTWARE\\Kaspersky Lab\\x").is_err());
    }

    #[test]
    fn registry_allowed() {
        for k in [
            "HKLM\\SOFTWARE\\Vendor\\App",
            "HKCU\\Software\\Vendor",
            "HKLM\\SOFTWARE\\WOW6432Node\\Vendor\\App",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{GUID}",
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\App",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\app.exe",
            "HKLM\\SOFTWARE\\Classes\\.wtest",
            "HKLM\\SOFTWARE\\Classes\\Vendor.App.1",
            "HKLM\\SOFTWARE\\Classes\\CLSID\\{00000000-0000-0000-0000-000000000001}",
            "HKLM\\SOFTWARE\\Classes\\*\\shell\\Open with Vendor",
            "HKLM\\SOFTWARE\\Classes\\Directory\\shell\\VendorVerb",
            "HKLM\\SOFTWARE\\Classes\\Installer\\Products\\ABCDEF",
            "HKLM\\SOFTWARE\\Classes\\Applications\\app.exe",
            "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products\\ABC",
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\VendorSvc",
            "HKLM\\SYSTEM\\ControlSet001\\Services\\VendorSvc",
        ] {
            if let Err(e) = check_key(k) {
                panic!("{} should be allowed: {}", k, e);
            }
        }
    }

    #[test]
    fn registry_values() {
        assert!(check_value("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "App").is_ok());
        assert!(check_value("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "").is_err());
        assert!(check_value("HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "App").is_ok());
        assert!(check_value("HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules", "{GUID}").is_ok());
        assert!(check_value("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion", "ProgramFilesDir").is_err());
        assert!(check_value("HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager", "PendingFileRenameOperations").is_err());
        assert!(check_value("HKLM\\SOFTWARE\\Vendor\\App", "Setting").is_ok());
    }

    #[test]
    fn services() {
        assert!(check_service("WinDefend").is_err());
        assert!(check_service("Spooler").is_err());
        assert!(check_service("a\\b").is_err());
        assert!(check_service("VendorSvc").is_ok());
    }

    #[test]
    fn inside_helper() {
        assert!(is_inside("C:\\Program Files\\A\\b\\c.exe", "c:\\program files\\a"));
        assert!(is_inside("C:\\Program Files\\A", "C:\\Program Files\\A\\"));
        assert!(!is_inside("C:\\Program Files\\AB", "C:\\Program Files\\A"));
        assert!(!is_inside("C:\\x", "relative"));
    }
}
