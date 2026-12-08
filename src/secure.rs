//! Who may change what is under `%ProgramData%\Wipely`.
//!
//! Quarantine holds files that are put back with administrator rights, so nobody but administrators may be able to
//! replace anything in it. Version 0.3.x made `%ProgramData%\Wipely` and everything below it with the default
//! permissions, which let any user create and change things there, and the window (unelevated) created `Logs` before
//! the helper ever ran. This module makes the folders safe, whatever state it finds them in:
//!
//! * The helper secures, before it uses them (and before its first log line): the data folder, `Quarantine`, `Logs`,
//!   `Tracked`, then each trusted session's folder, `manifest.json`, `.reg` and saved-definition files and the container
//!   folders of moved items. A missing folder is created with the protected permissions; an existing one is opened
//!   without following links, checked to be where it should be, and given the owner Administrators and the protected
//!   permissions through that handle (not propagated to what is inside). The moved files themselves keep their own
//!   permissions, so a restore returns them as they were.
//! * A link, or an object that cannot be secured, makes the operation refuse with a clear message. Nothing is deleted
//!   or moved.
//! * A session is trusted only when its folder and `manifest.json` are owned by Administrators or SYSTEM (read before
//!   any repair): the elevated helper made the real ones, a planted one is owned by a user. An untrusted session is
//!   listed as such and can be neither restored nor deleted.
//! * The window only reads. After the repair users keep read access, so the list, the history and the tracked records
//!   stay visible.

use crate::quarantine::Manifest;
use crate::safefs;
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_GENERIC_READ: u32 = 0x0012_0089;
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const REPARSE: u32 = 0x400;
const DIRECTORY: u32 = 0x10;

/// Folders: Administrators (owner) and SYSTEM full control, Users read and traverse only; no inheritance from above.
pub const DIR_SDDL: &str = "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;GRGX;;;BU)";
/// Files made by the helper: the same, for a file.
pub const FILE_SDDL: &str = "O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;GR;;;BU)";

// Reasons (English; the window translates them through `msg`).
const R_LINK: &str = "it is a link, which is never followed";
const R_NOT_FOLDER: &str = "it is not a folder";
const R_NOT_FILE: &str = "it is not a file";
const R_HARDLINKS: &str = "it has several hard links";
const R_ELSEWHERE: &str = "it is somewhere else than expected";

/// Unit tests run as an ordinary user in temporary folders, where none of this applies.
pub fn enforce() -> bool {
    !cfg!(test)
}

#[cfg(test)]
thread_local! {
    /// Tests only: `ensure_roots` on this thread fails with this text, as it does for an unelevated user (error 5 or 1307).
    pub static ROOTS_REFUSED: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Owners the helper's own objects can have: SYSTEM, Administrators, TrustedInstaller.
pub fn owner_trusted(sid: &str) -> bool {
    safefs::ADMIN_SIDS.contains(&sid)
}

fn why_open(e: &std::io::Error) -> String {
    format!("it cannot be opened (error {})", e.raw_os_error().unwrap_or(0))
}

fn why_set(e: &std::io::Error) -> String {
    format!("its permissions could not be set (error {})", e.raw_os_error().unwrap_or(0))
}

/// The message when a folder of the program's own data cannot be used.
pub fn refusal(p: &Path, why: &str) -> String {
    format!("Wipely's data folder {} is not safe to use ({}); nothing was changed. Fix or remove it as an administrator, then try again", p.display(), why)
}

// ───────────────────────── privileges (only while an object is being opened) ─────────────────────────

fn set_privileges(enable: bool) {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID};
    use windows_sys::Win32::Security::{AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut tok) == 0 {
            return;
        }
        for name in ["SeRestorePrivilege", "SeTakeOwnershipPrivilege", "SeBackupPrivilege"] {
            let mut luid: LUID = std::mem::zeroed();
            if LookupPrivilegeValueW(std::ptr::null(), crate::util::wide(name).as_ptr(), &mut luid) == 0 {
                continue;
            }
            let tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: if enable { SE_PRIVILEGE_ENABLED } else { 0 } }] };
            AdjustTokenPrivileges(tok, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut());
        }
        CloseHandle(tok);
    }
}

/// Opens an existing object without following a link. When the permissions of a folder left over from an old version
/// deny even administrators, the privileges an administrator holds are switched on for the open only.
fn open_nofollow(p: &Path, access: u32) -> std::io::Result<File> {
    match safefs::open(p, access, 7, true) {
        Err(e) if e.raw_os_error() == Some(5) && access & (WRITE_DAC | WRITE_OWNER) != 0 => {
            set_privileges(true);
            let r = safefs::open(p, access, 7, true);
            set_privileges(false);
            r
        }
        r => r,
    }
}

// ───────────────────────── owner and permissions through a handle ─────────────────────────

/// The owner of an open object, as a SID string.
pub fn owner_of(f: &File) -> Option<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
    unsafe {
        let mut owner: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
        let r = GetSecurityInfo(f.as_raw_handle() as _, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut sd);
        if r != 0 || sd.is_null() {
            return None;
        }
        let s = safefs::sid_string(owner);
        LocalFree(sd as _);
        if s.is_empty() { None } else { Some(s) }
    }
}

/// Sets the owner and a protected access list on the object behind `f`. Only this object changes: what is inside a
/// folder keeps its own permissions (the call does not propagate).
fn apply_sd(f: &File, sddl: &str) -> std::io::Result<()> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SetKernelObjectSecurity};
    unsafe {
        let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(crate::util::wide(sddl).as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let ok = SetKernelObjectSecurity(f.as_raw_handle() as _, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
        let err = std::io::Error::last_os_error();
        LocalFree(sd as _);
        if ok == 0 { Err(err) } else { Ok(()) }
    }
}

/// The open object is what it must be: not a link, a folder or a file as wanted, one hard link for a file, and exactly
/// at the expected place.
fn check_object(f: &File, expected: &str, dir: bool) -> Result<(), String> {
    let a = f.metadata().map_err(|e| why_open(&e))?.file_attributes();
    if a & REPARSE != 0 {
        return Err(R_LINK.into());
    }
    if (a & DIRECTORY != 0) != dir {
        return Err(if dir { R_NOT_FOLDER } else { R_NOT_FILE }.into());
    }
    if !dir && safefs::link_count(f) > 1 {
        return Err(R_HARDLINKS.into());
    }
    match safefs::verify(f, expected, dir) {
        Ok(()) => Ok(()),
        Err(_) => Err(R_ELSEWHERE.into()),
    }
}

/// Opens `p` (looking first, then with the right to change it), checks it, and gives it the owner Administrators and the
/// protected permissions. Returns the owner it had before.
fn secure_object(p: &Path, dir: bool) -> Result<Option<String>, String> {
    let expected = safefs::expected_for(p).ok_or_else(|| "it cannot be found".to_string())?;
    let look = open_nofollow(p, READ_CONTROL | FILE_READ_ATTRIBUTES).map_err(|e| why_open(&e))?;
    check_object(&look, &expected, dir)?;
    let before = owner_of(&look);
    drop(look);
    // Secured earlier by this process and still owned by Administrators or SYSTEM: only the checks above are repeated.
    // (Nobody but an administrator can have changed it since; the next process secures it again.)
    if before.as_deref().is_some_and(owner_trusted) && done().lock().map(|g| g.contains(&expected)).unwrap_or(false) {
        return Ok(before);
    }
    let f = open_nofollow(p, READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES).map_err(|e| why_open(&e))?;
    check_object(&f, &expected, dir)?;
    apply_sd(&f, if dir { DIR_SDDL } else { FILE_SDDL }).map_err(|e| why_set(&e))?;
    if let Ok(mut g) = done().lock() {
        g.insert(expected);
    }
    Ok(before)
}

static DONE: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();

fn done() -> &'static Mutex<std::collections::HashSet<String>> {
    DONE.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

/// A folder that must exist and be secure: created with the protected permissions when it is missing, repaired when it
/// is there.
fn ensure_dir(p: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            crate::tracking::create_secure_dir(p).map_err(|e| format!("it cannot be created: {}", e))?;
            secure_object(p, true).map(|_| ())
        }
        Err(e) => Err(why_open(&e)),
        Ok(_) => secure_object(p, true).map(|_| ()),
    }
}

// ───────────────────────── the roots ─────────────────────────

static LOGS_OK: AtomicBool = AtomicBool::new(false);
static TRIED: AtomicBool = AtomicBool::new(false);

/// May the elevated side write its log under ProgramData? Only after the folders above it are secure. The first
/// question tries to secure them.
pub fn logs_ready() -> bool {
    if LOGS_OK.load(Ordering::SeqCst) {
        return true;
    }
    if TRIED.swap(true, Ordering::SeqCst) {
        return false;
    }
    let _ = ensure_roots();
    LOGS_OK.load(Ordering::SeqCst)
}

/// The data folder, `Quarantine`, `Logs` and `Tracked`, in this order, each secured before the next is touched. Cheap
/// enough to run before every operation that uses them. Nothing here writes a log line.
pub fn ensure_roots() -> Result<(), String> {
    #[cfg(test)]
    if let Some(m) = ROOTS_REFUSED.with(|r| r.borrow().clone()) {
        return Err(m);
    }
    if !enforce() {
        #[cfg(test)]
        crate::paths::test_init();
        std::fs::create_dir_all(crate::paths::quarantine_dir()).map_err(|e| e.to_string())?;
        let _ = std::fs::create_dir_all(crate::paths::logs_dir());
        LOGS_OK.store(true, Ordering::SeqCst);
        return Ok(());
    }
    LOGS_OK.store(false, Ordering::SeqCst);
    let data = crate::paths::data_dir();
    if !data.parent().is_some_and(|p| p.is_dir()) {
        return Err(refusal(&data, "the folder above it does not exist"));
    }
    let logs = crate::paths::logs_dir();
    for p in [data.clone(), crate::paths::quarantine_dir(), logs.clone(), data.join("Tracked")] {
        ensure_dir(&p).map_err(|why| refusal(&p, &why))?;
        if p == logs {
            LOGS_OK.store(true, Ordering::SeqCst);
        }
    }
    Ok(())
}

/// What a request that only reads the records needs when the caller is not elevated (the window): the data folder is not
/// a link. Nothing is created, repaired or opened for writing; a missing folder is fine (nothing recorded yet). The
/// records folder and each record are then checked by `tracking::Store` (owner and permissions) as they are read.
pub fn check_roots_readonly() -> Result<(), String> {
    if !enforce() {
        return Ok(());
    }
    let data = crate::paths::data_dir();
    match std::fs::symlink_metadata(&data) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(refusal(&data, &why_open(&e))),
        Ok(md) if md.file_attributes() & REPARSE != 0 => Err(refusal(&data, R_LINK)),
        Ok(md) if !md.is_dir() => Err(refusal(&data, R_NOT_FOLDER)),
        Ok(_) => Ok(()),
    }
}

/// Opens the helper's log file for appending: not through a link, and not a file with several hard links.
pub fn open_log_append(p: &Path) -> std::io::Result<File> {
    let f = std::fs::OpenOptions::new().create(true).append(true).share_mode(7).custom_flags(OPEN_REPARSE_POINT).open(p)?;
    if f.metadata()?.file_attributes() & REPARSE != 0 {
        return Err(std::io::Error::other(R_LINK));
    }
    if safefs::link_count(&f) > 1 {
        return Err(std::io::Error::other(R_HARDLINKS));
    }
    Ok(f)
}

// ───────────────────────── sessions ─────────────────────────

static BAD: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn bad() -> &'static Mutex<HashMap<String, String>> {
    BAD.get_or_init(|| Mutex::new(HashMap::new()))
}

/// A session this process could not secure (a link or an object it cannot change inside it).
pub fn bad_session(id: &str) -> Option<String> {
    bad().lock().ok().and_then(|g| g.get(id).cloned())
}

/// Why a session whose folder is owned by `folder` and whose manifest is owned by `manifest` is not trusted (None when
/// it is). `ok` says which owners count.
pub fn decide_owners(folder: Option<&str>, manifest: Option<&str>, ok: &dyn Fn(&str) -> bool) -> Option<String> {
    match folder {
        None => return Some("it was not made by the Wipely helper: its owner cannot be read".into()),
        Some(s) if !ok(s) => return Some(format!("it was not made by the Wipely helper: its folder is owned by {}", s)),
        _ => {}
    }
    match manifest {
        None => Some("it was not made by the Wipely helper: its owner cannot be read".into()),
        Some(s) if !ok(s) => Some(format!("it was not made by the Wipely helper: its manifest is owned by {}", s)),
        _ => None,
    }
}

/// The text of a session's `manifest.json` and, when the session must not be trusted, why. Both the folder and the
/// manifest are opened without following links, and the text is read through the same handle whose owner was checked.
/// `Err` when the folder or the manifest cannot be read as such (a link, missing).
pub fn read_manifest_with(dir: &Path, ok: &dyn Fn(&str) -> bool) -> Result<(String, Option<String>), String> {
    let expected = safefs::expected_for(dir).ok_or_else(|| "it cannot be found".to_string())?;
    let df = open_nofollow(dir, READ_CONTROL | FILE_READ_ATTRIBUTES).map_err(|e| why_open(&e))?;
    check_object(&df, &expected, true)?;
    let folder_owner = owner_of(&df);
    let mf = open_nofollow(&dir.join("manifest.json"), READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_GENERIC_READ).map_err(|e| why_open(&e))?;
    check_object(&mf, &safefs::join_expected(&expected, "manifest.json"), false)?;
    let manifest_owner = owner_of(&mf);
    let mut text = String::new();
    (&mf).take(32 * 1024 * 1024).read_to_string(&mut text).map_err(|e| e.to_string())?;
    Ok((text, decide_owners(folder_owner.as_deref(), manifest_owner.as_deref(), ok)))
}

/// `read_manifest_with` for the real thing (owners must be Administrators or SYSTEM); a plain read in unit tests.
pub fn read_manifest(dir: &Path) -> Result<(String, Option<String>), String> {
    if !enforce() {
        return std::fs::read_to_string(dir.join("manifest.json")).map(|t| (t, None)).map_err(|e| e.to_string());
    }
    read_manifest_with(dir, &owner_trusted)
}

/// The folders between the session folder and a payload, and the payload itself when it is a file the helper wrote
/// (a `.reg` or a saved definition). Moved items (under `files\`) are never listed: their permissions stay as they were.
pub fn session_objects(m: &Manifest) -> (Vec<String>, Vec<String>) {
    let mut dirs: Vec<String> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    for it in &m.items {
        let Some(rel) = it.payload.as_ref() else { continue };
        let parts: Vec<&str> = rel.split(['\\', '/']).filter(|s| !s.is_empty() && *s != "." && *s != "..").collect();
        if parts.is_empty() {
            continue;
        }
        let moved = parts[0].eq_ignore_ascii_case("files");
        let upto = if moved { parts.len().saturating_sub(1) } else { parts.len() - 1 };
        for n in 1..=upto {
            let d = parts[..n].join("\\");
            if !dirs.contains(&d) {
                dirs.push(d);
            }
        }
        if !moved {
            files.push(parts.join("\\"));
        }
    }
    (dirs, files)
}

/// Secures a trusted session: its folder, the manifest, the container folders and the files the helper wrote.
fn repair_session(dir: &Path, m: &Manifest) -> Result<(), String> {
    secure_object(dir, true)?;
    secure_object(&dir.join("manifest.json"), false)?;
    let (dirs, files) = session_objects(m);
    for d in dirs {
        let p = dir.join(&d);
        if p.exists() || std::fs::symlink_metadata(&p).is_ok() {
            secure_object(&p, true).map_err(|w| format!("{}: {}", d, w))?;
        }
    }
    for f in files {
        let p = dir.join(&f);
        if std::fs::symlink_metadata(&p).is_ok() {
            secure_object(&p, false).map_err(|w| format!("{}: {}", f, w))?;
        }
    }
    Ok(())
}

pub struct Prepared {
    pub secured: usize,
    pub rejected: Vec<(String, String)>,
}

/// The helper's first step: the roots, then every session found. A session that is not trusted is left exactly as it
/// is; one that cannot be secured is remembered as unusable. Never deletes or moves anything.
pub fn prepare() -> Result<Prepared, String> {
    ensure_roots()?;
    let mut out = Prepared { secured: 0, rejected: Vec::new() };
    if !enforce() {
        return Ok(out);
    }
    let Ok(rd) = std::fs::read_dir(crate::paths::quarantine_dir()) else { return Ok(out) };
    let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    dirs.sort();
    for dir in dirs {
        let name = dir.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let (text, untrusted) = match read_manifest(&dir) {
            Ok(r) => r,
            Err(why) => {
                out.rejected.push((name, why));
                continue;
            }
        };
        if let Some(why) = untrusted {
            out.rejected.push((name, why));
            continue;
        }
        let Ok(m) = serde_json::from_str::<Manifest>(&text) else {
            out.rejected.push((name, "its manifest cannot be read".into()));
            continue;
        };
        if m.id != name {
            out.rejected.push((name, "its folder name does not match its manifest".into()));
            continue;
        }
        match repair_session(&dir, &m) {
            Ok(()) => out.secured += 1,
            Err(why) => {
                if let Ok(mut g) = bad().lock() {
                    g.insert(name.clone(), why.clone());
                }
                out.rejected.push((name, why));
            }
        }
    }
    Ok(out)
}

// ───────────────────────── single files (restore-frequency.json) ─────────────────────────

/// A small file only the helper may have written: read without following a link, and only when it is owned by
/// Administrators or SYSTEM. `Ok(None)` when it does not exist.
pub fn read_trusted_file(p: &Path, max: u64) -> Result<Option<String>, String> {
    if !enforce() {
        return match std::fs::read_to_string(p) {
            Ok(t) => Ok(Some(t)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        };
    }
    if std::fs::symlink_metadata(p).is_err() {
        return Ok(None);
    }
    let expected = safefs::expected_for(p).ok_or_else(|| "it cannot be found".to_string())?;
    let f = open_nofollow(p, READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_GENERIC_READ).map_err(|e| why_open(&e))?;
    check_object(&f, &expected, false)?;
    match owner_of(&f) {
        Some(o) if owner_trusted(&o) => {}
        Some(o) => return Err(format!("it is owned by {}", o)),
        None => return Err("its owner cannot be read".into()),
    }
    let mut text = String::new();
    (&f).take(max).read_to_string(&mut text).map_err(|e| e.to_string())?;
    Ok(Some(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wipely-secure-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn junction(link: &Path, to: &Path) -> bool {
        std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(to).output().map(|o| o.status.success()).unwrap_or(false)
    }

    #[test]
    fn only_administrators_system_and_the_installer_count_as_owners() {
        assert!(owner_trusted("S-1-5-18"));
        assert!(owner_trusted("S-1-5-32-544"));
        assert!(owner_trusted("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"));
        assert!(!owner_trusted("S-1-5-32-545"), "Users");
        assert!(!owner_trusted("S-1-5-21-111-222-333-1001"), "an ordinary account");
        assert!(!owner_trusted("S-1-1-0"), "Everyone");
        assert!(!owner_trusted(""));
    }

    #[test]
    fn a_session_needs_both_owners_to_be_trusted() {
        let ok = |s: &str| owner_trusted(s);
        assert_eq!(decide_owners(Some("S-1-5-32-544"), Some("S-1-5-18"), &ok), None);
        let a = decide_owners(Some("S-1-5-21-1-2-3-1001"), Some("S-1-5-18"), &ok).unwrap();
        assert!(a.contains("folder is owned by S-1-5-21-1-2-3-1001"), "{}", a);
        let b = decide_owners(Some("S-1-5-18"), Some("S-1-5-21-1-2-3-1001"), &ok).unwrap();
        assert!(b.contains("manifest is owned by"), "{}", b);
        assert!(decide_owners(None, Some("S-1-5-18"), &ok).is_some());
        assert!(decide_owners(Some("S-1-5-18"), None, &ok).is_some());
    }

    #[test]
    fn the_owner_of_a_real_folder_and_manifest_decides() {
        let d = tmp("owner");
        std::fs::write(d.join("manifest.json"), "{}").unwrap();
        let me = owner_of(&File::open(d.join("manifest.json")).unwrap()).expect("an owner");
        // Everything here is owned by the account running the test, so it is trusted only when that is allowed.
        let (text, why) = read_manifest_with(&d, &|s| s == me).unwrap();
        assert_eq!(text, "{}");
        assert!(why.is_none(), "{:?}", why);
        let (_, why) = read_manifest_with(&d, &|_| false).unwrap();
        assert!(why.is_some_and(|w| w.contains("not made by the Wipely helper")));
        // Real owners in a test are not Administrators (unless the test runs under one): decide with the real rule.
        let (_, strict) = read_manifest_with(&d, &owner_trusted).unwrap();
        assert_eq!(strict.is_none(), owner_trusted(&me));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_session_folder_or_manifest_that_is_a_link_is_not_read() {
        let d = tmp("linked");
        let real = d.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("manifest.json"), "{\"x\":1}").unwrap();
        // The session folder is a junction to a folder with a manifest.
        let link = d.join("sess");
        assert!(junction(&link, &real));
        let e = read_manifest_with(&link, &|_| true).unwrap_err();
        assert_eq!(e, R_LINK);
        // The manifest is a hard link: refused too.
        let s2 = d.join("s2");
        std::fs::create_dir_all(&s2).unwrap();
        std::fs::hard_link(real.join("manifest.json"), s2.join("manifest.json")).unwrap();
        assert_eq!(read_manifest_with(&s2, &|_| true).unwrap_err(), R_HARDLINKS);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn securing_refuses_a_link_a_hard_link_and_the_wrong_sort_without_changing_anything() {
        let d = tmp("refuse");
        let target = d.join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("keep.txt"), "x").unwrap();
        let link = d.join("quarantine");
        assert!(junction(&link, &target));
        assert_eq!(secure_object(&link, true).unwrap_err(), R_LINK);
        assert_eq!(ensure_dir(&link).unwrap_err(), R_LINK);
        // A file where a folder must be.
        let f = d.join("afile");
        std::fs::write(&f, "x").unwrap();
        assert_eq!(secure_object(&f, true).unwrap_err(), R_NOT_FOLDER);
        // A folder where a file must be, and a hard-linked file.
        assert_eq!(secure_object(&target, false).unwrap_err(), R_NOT_FILE);
        let h = d.join("h.log");
        std::fs::hard_link(&f, &h).unwrap();
        assert_eq!(secure_object(&h, false).unwrap_err(), R_HARDLINKS);
        // Nothing was touched.
        assert!(target.join("keep.txt").exists() && f.exists() && h.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_log_file_is_not_opened_through_a_link_or_with_several_hard_links() {
        let d = tmp("log");
        let ok = d.join("a.log");
        assert!(open_log_append(&ok).is_ok());
        let other = d.join("other.txt");
        std::fs::write(&other, "x").unwrap();
        let hl = d.join("b.log");
        std::fs::hard_link(&other, &hl).unwrap();
        assert!(open_log_append(&hl).is_err());
        // Nothing was appended to the file it is linked to.
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "x");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn what_a_session_repair_touches_leaves_the_moved_files_alone() {
        use crate::quarantine::{Manifest, QItem, Status};
        use crate::scan::Kind;
        let item = |payload: &str| QItem { id: 1, kind: Kind::Dir, original: "x".into(), value: None, payload: Some(payload.into()), size: 0, sha256: String::new(), attributes: 0, sddl: None, files: vec![], status: Status::Quarantined, note: String::new(), locked_by: vec![], extra: None, resolved: None };
        let m = Manifest { version: 1, id: "s".into(), created: 0, program: "p".into(), restore_point: String::new(), reboot_needed: false, items: vec![item("files\\1\\Vendor"), item("reg\\2.reg"), item("tasks\\3.xml")] };
        let (dirs, files) = session_objects(&m);
        assert_eq!(dirs, vec!["files", "files\\1", "reg", "tasks"]);
        assert_eq!(files, vec!["reg\\2.reg", "tasks\\3.xml"], "the moved tree under files\\1 is not listed");
        // A path that tries to leave the session never turns into a parent reference.
        let m2 = Manifest { items: vec![item("..\\..\\x\\1.reg")], ..m };
        let (d2, f2) = session_objects(&m2);
        assert!(d2.iter().chain(f2.iter()).all(|s| !s.contains("..")), "{:?} {:?}", d2, f2);
    }

    #[test]
    fn the_refusal_names_the_folder_and_the_reason() {
        let t = refusal(Path::new("C:\\ProgramData\\Wipely"), R_LINK);
        assert!(t.contains("C:\\ProgramData\\Wipely") && t.contains("link") && t.contains("nothing was changed"));
    }

    #[test]
    fn the_roots_are_made_in_unit_tests_without_any_hardening() {
        crate::paths::test_init();
        assert!(ensure_roots().is_ok());
        assert!(crate::paths::quarantine_dir().is_dir());
        assert!(read_trusted_file(&crate::paths::data_dir().join("none.json"), 100).unwrap().is_none());
    }

    #[test]
    fn refusals_and_reasons_come_out_in_every_language() {
        let path = Path::new(r"C:\ProgramData\Wipely\Quarantine");
        for why in [R_LINK, R_NOT_FOLDER, R_NOT_FILE, R_HARDLINKS, R_ELSEWHERE, "it cannot be opened (error 5)", "its permissions could not be set (error 1307)", "it cannot be created: access denied", "the folder above it does not exist"] {
            let t = refusal(path, why);
            for lang in ["ru", "uk"] {
                let x = crate::msg::tr(&t, lang);
                assert!(!x.contains("not safe") && !x.contains(why) && x.contains(r"C:\ProgramData\Wipely\Quarantine"), "{} -> {}", t, x);
            }
        }
        let why = decide_owners(Some("S-1-5-21-1-2-3-1001"), Some("S-1-5-18"), &owner_trusted).unwrap();
        let t = crate::quarantine::untrusted_message(&why);
        for lang in ["ru", "uk"] {
            let x = crate::msg::tr(&t, lang);
            assert!(x.contains("S-1-5-21-1-2-3-1001") && !x.contains("owned by") && !x.contains("not trusted"), "{}", x);
        }
        assert!(crate::msg::known(&crate::quarantine::untrusted_message("its manifest cannot be read")));
    }
}
