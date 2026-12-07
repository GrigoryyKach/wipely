//! Sandbox scenario of the permissions of Wipely's own data under ProgramData, with the real elevated helper.
//! The data folder is moved with `WIPELY_DATA_DIR` to a test folder so the shapes of an old (0.3.x) install and of a
//! hostile one can be built without touching the real `%ProgramData%\Wipely`.
//!
//! * `a`: a root shaped like an existing 0.3.x install (user-owned root, default permissions, one real session made
//!   by the helper, one planted session owned by the user).
//! * `b`: a clean machine where the window starts first.
//! * `c`: `Quarantine` or `Logs` is a junction.

use super::*;
use crate::quarantine::{FileEntry, Manifest, QItem, Status};
use crate::quarantine;

const BASE: &str = "C:\\WipelyScSec";

// ───────────────────────── building the shapes ─────────────────────────

/// Sets the owner and/or the access list of an existing object through a handle, whatever its current permissions.
fn set_sd(p: &Path, sddl: &str, flags: u32) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::SetKernelObjectSecurity;
    let Ok(f) = crate::safefs::open(p, 0x0002_0000 | 0x0004_0000 | 0x0008_0000 | 0x80, 7, true) else { return false };
    unsafe {
        let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(crate::util::wide(sddl).as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
            return false;
        }
        let ok = SetKernelObjectSecurity(f.as_raw_handle() as _, flags, sd);
        LocalFree(sd as _);
        ok != 0
    }
}

const OWNER: u32 = 1;
const DACL: u32 = 4;
const UNPROTECTED: u32 = 0x2000_0000;

/// What a folder or file made by an ordinary user looks like: owned by the user, everybody may change it.
fn as_user(p: &Path, sid: &str) -> bool {
    set_sd(p, &format!("O:{}D:(A;OICI;FA;;;WD)", sid), OWNER | DACL | UNPROTECTED)
}

/// What the 0.3.x helper left in a user-owned root: the owner stays, the permissions are the open inherited ones.
fn loosen(p: &Path) -> bool {
    set_sd(p, "D:(A;OICI;FA;;;WD)", DACL | UNPROTECTED)
}

fn sddl(p: &Path) -> String {
    crate::quarantine::get_sddl(p).unwrap_or_default()
}

/// Runs `f` on this thread as an ordinary user: the process token with the Administrators group switched to
/// deny-only and the privileges removed (what a non-elevated window has), impersonated for the duration of the call.
fn as_limited<T>(f: impl FnOnce() -> T) -> Option<T> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{CreateRestrictedToken, DuplicateTokenEx, ImpersonateLoggedOnUser, RevertToSelf, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    const LUA_TOKEN: u32 = 4;
    const SECURITY_IMPERSONATION: i32 = 2;
    const TOKEN_IMPERSONATION: i32 = 2;
    unsafe {
        let mut t: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &mut t) == 0 {
            return None;
        }
        let mut lt: HANDLE = std::ptr::null_mut();
        let ok = CreateRestrictedToken(t, LUA_TOKEN, 0, std::ptr::null(), 0, std::ptr::null(), 0, std::ptr::null(), &mut lt);
        CloseHandle(t);
        if ok == 0 {
            return None;
        }
        let mut it: HANDLE = std::ptr::null_mut();
        let ok = DuplicateTokenEx(lt, TOKEN_IMPERSONATE | TOKEN_QUERY | TOKEN_DUPLICATE, std::ptr::null(), SECURITY_IMPERSONATION, TOKEN_IMPERSONATION, &mut it);
        CloseHandle(lt);
        if ok == 0 {
            return None;
        }
        if ImpersonateLoggedOnUser(it) == 0 {
            CloseHandle(it);
            return None;
        }
        let r = f();
        RevertToSelf();
        CloseHandle(it);
        Some(r)
    }
}

fn acl_ok(r: &mut Report, label: &str, p: &Path, dir: bool) {
    let s = sddl(p);
    match crate::tracking::acl_sddl_ok(&s, dir) {
        Ok(()) => r.check(label, true, ""),
        Err(e) => r.check(label, false, format!("{} ({})", e, s)),
    }
}

fn start_helper(r: &mut Report, label: &str) -> Option<Client> {
    match ipc::connect_helper() {
        Ok(h) => {
            let up = matches!(h.call(Request::Ping), Ok(Response::Ok));
            r.check(&format!("{}: the helper started and answers", label), up, "");
            Some(h)
        }
        Err(e) => {
            r.check(&format!("{}: the helper started", label), false, e);
            None
        }
    }
}

fn point_at(data: &Path, config: &Path) {
    unsafe {
        std::env::set_var("WIPELY_DATA_DIR", data);
        std::env::set_var("WIPELY_CONFIG_DIR", config);
    }
}

fn entries(p: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(p).map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect()).unwrap_or_default();
    v.sort();
    v
}

fn log_text(dir: &Path) -> String {
    entries(dir).iter().filter(|n| n.ends_with(".log")).filter_map(|n| std::fs::read_to_string(dir.join(n)).ok()).collect::<Vec<_>>().join("\n")
}

fn err_text(resp: Result<Response, String>) -> String {
    match resp {
        Ok(Response::Err { message }) => message,
        Ok(_) => "(it succeeded)".into(),
        Err(e) => e,
    }
}

// ───────────────────────── a: an existing 0.3.x install ─────────────────────────

fn case_old_install(r: &mut Report, user: &str) {
    let base = Path::new(BASE).join("a");
    let data = base.join("Wipely");
    let apps = base.join("Apps");
    let vendor = apps.join("Vendor");
    std::fs::create_dir_all(vendor.join("inner")).unwrap();
    std::fs::write(vendor.join("one.dat"), vec![7u8; 2048]).unwrap();
    std::fs::write(vendor.join("inner").join("two.txt"), b"two").unwrap();
    // Their own permissions, not the inherited ones: the restore must bring exactly these back.
    r.check("the item's own permissions were set", set_sd(&vendor.join("one.dat"), "D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;0x1200a9;;;WD)", DACL | 0x8000_0000) && set_sd(&vendor, "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;WD)", DACL | 0x8000_0000), "");
    let vendor_sddl = sddl(&vendor);
    let one_sddl = sddl(&vendor.join("one.dat"));
    point_at(&data, &base.join("cfg"));
    // The real session, made by the helper.
    let Some(h1) = start_helper(r, "a: first run") else { return };
    let spec = ItemSpec { kind: Kind::Dir, target: vendor.to_string_lossy().to_string(), value: None };
    let session = match h1.call(Request::Quarantine { program: "Vendor".into(), restore_point: String::new(), items: vec![spec], dry_run: false, tracked: None }) {
        Ok(Response::Quarantine { session_id, results, .. }) => {
            r.check("a: the real session was made by the helper", results.iter().all(|i| i.ok) && !vendor.exists(), format!("{:?}", results.iter().map(|i| i.note.clone()).collect::<Vec<_>>()));
            session_id
        }
        other => {
            r.check("a: the quarantine ran", false, format!("{:?}", other.map(|_| ())));
            let _ = h1.call(Request::Shutdown);
            return;
        }
    };
    let _ = h1.call(Request::Shutdown);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let q = data.join("Quarantine");
    let real = q.join(&session);
    // Turn what the helper made into what 0.3.x left: a user-owned root with the open default permissions.
    for p in [&data, &q, &data.join("Logs")] {
        r.check(&format!("a: {} made like 0.3.x (user-owned, open)", p.file_name().unwrap().to_string_lossy()), as_user(p, user), "");
    }
    for p in [real.clone(), real.join("manifest.json"), real.join("files"), real.join("files\\1")] {
        loosen(&p);
    }
    let _ = std::fs::remove_dir_all(data.join("Tracked"));
    // The payload keeps its own permissions through all this.
    let payload = real.join("files\\1\\Vendor");
    let payload_before = sddl(&payload);
    r.check("a: the moved item kept its own permissions in quarantine", payload_before == vendor_sddl, format!("{} vs {}", payload_before, vendor_sddl));
    // A planted session: made by the user, a valid-looking manifest whose restore would write a file.
    let planted_id = "20260101-000000-plnt";
    let planted = q.join(planted_id);
    let victim = apps.join("Planted").join("target.txt");
    let _ = std::fs::create_dir_all(planted.join("files\\1"));
    let _ = std::fs::write(planted.join("files\\1\\target.txt"), b"planted");
    let item = QItem {
        id: 1,
        kind: Kind::File,
        original: victim.to_string_lossy().to_string(),
        value: None,
        payload: Some("files\\1\\target.txt".into()),
        size: 7,
        sha256: crate::quarantine::hash_file(&planted.join("files\\1\\target.txt")).unwrap_or_default(),
        attributes: 0,
        sddl: None,
        files: vec![FileEntry { rel: String::new(), size: 7, sha256: String::new() }],
        status: Status::Quarantined,
        note: String::new(),
        locked_by: vec![],
        extra: None,
        resolved: None,
    };
    let m = Manifest { version: 1, id: planted_id.into(), created: 9_999_999_999, program: "Planted".into(), restore_point: String::new(), reboot_needed: false, items: vec![item] };
    let _ = std::fs::write(planted.join("manifest.json"), serde_json::to_string_pretty(&m).unwrap());
    r.check("a: the planted session is owned by the user", as_user(&planted, user) && as_user(&planted.join("manifest.json"), user), "");
    r.check("a: the root is user-owned before the helper runs (the 0.3.x shape)", sddl(&data).starts_with(&format!("O:{}", user)), sddl(&data));

    // What the window sees before the helper repaired anything.
    let seen = quarantine::list_sessions();
    let real_seen = seen.iter().find(|s| s.manifest.id == session);
    let planted_seen = seen.iter().find(|s| s.manifest.id == planted_id);
    r.check("a: before the repair the window lists the real session as trusted", real_seen.is_some_and(|s| s.untrusted.is_none()), format!("{:?}", real_seen.map(|s| s.untrusted.clone())));
    r.check("a: before the repair the window lists the planted session as untrusted", planted_seen.is_some_and(|s| s.untrusted.is_some()), format!("{:?}", planted_seen.map(|s| s.untrusted.clone())));

    // The helper starts again: it repairs what is trusted and leaves the rest.
    let Some(h2) = start_helper(r, "a: after the upgrade") else { return };
    acl_ok(r, "a: the data folder is secured", &data, true);
    acl_ok(r, "a: Quarantine is secured", &q, true);
    acl_ok(r, "a: Logs is secured", &data.join("Logs"), true);
    acl_ok(r, "a: Tracked was created secured", &data.join("Tracked"), true);
    acl_ok(r, "a: the real session folder is secured", &real, true);
    acl_ok(r, "a: its manifest is secured", &real.join("manifest.json"), false);
    acl_ok(r, "a: files is secured", &real.join("files"), true);
    acl_ok(r, "a: files\\1 is secured", &real.join("files\\1"), true);
    r.check("a: the moved item still has its own permissions (the repair did not propagate)", sddl(&payload) == payload_before && sddl(&payload.join("one.dat")) == one_sddl, format!("{} / {}", sddl(&payload), sddl(&payload.join("one.dat"))));
    r.check("a: the planted session was left exactly as it was (still user-owned)", sddl(&planted).starts_with(&format!("O:{}", user)) && sddl(&planted.join("manifest.json")).starts_with(&format!("O:{}", user)) && planted.join("files\\1\\target.txt").exists(), sddl(&planted));
    let log = log_text(&data.join("Logs"));
    r.check("a: the helper wrote its log under the secured Logs folder", log.contains("helper started"), log.lines().last().unwrap_or("").to_string());
    r.check("a: the log says the planted session is not trusted", log.contains(planted_id) && log.contains("not trusted"), "");

    // The window (an ordinary user) can still read, and cannot change anything. A control read first proves that the
    // probe really runs as an ordinary user that can use the disk (a refusal below is then a refusal by the permissions).
    let man = real.join("manifest.json");
    let control = Path::new(BASE).join("control.txt");
    let _ = std::fs::write(&control, b"control");
    let logs = data.join("Logs");
    let first_log = entries(&logs).into_iter().find(|n| n.ends_with(".log")).map(|n| logs.join(n)).unwrap_or_else(|| logs.join("none.log"));
    let probes: Vec<(&str, bool, Option<bool>)> = vec![
        ("reads a file it is allowed to read (control)", true, as_limited(|| std::fs::read(&control).is_ok())),
        ("reads the real manifest", true, as_limited(|| std::fs::read(&man).is_ok())),
        ("lists Quarantine", true, as_limited(|| std::fs::read_dir(&q).map(|d| d.count() >= 2).unwrap_or(false))),
        ("lists Logs", true, as_limited(|| std::fs::read_dir(&logs).is_ok())),
        ("reads the helper's log", true, as_limited(|| std::fs::read_to_string(&first_log).map(|t| t.contains("helper started")).unwrap_or(false))),
        ("lists the real session's files", true, as_limited(|| std::fs::read_dir(real.join("files")).is_ok())),
        ("creates a file in the data folder", false, as_limited(|| std::fs::write(data.join("x.txt"), b"x").is_ok())),
        ("creates a file in Quarantine", false, as_limited(|| std::fs::write(q.join("x.txt"), b"x").is_ok())),
        ("creates a folder in Quarantine", false, as_limited(|| std::fs::create_dir(q.join("newdir")).is_ok())),
        ("creates a file in Logs", false, as_limited(|| std::fs::write(logs.join("x.txt"), b"x").is_ok())),
        ("appends to the real manifest", false, as_limited(|| std::fs::OpenOptions::new().append(true).open(&man).is_ok())),
        ("replaces the real manifest", false, as_limited(|| std::fs::write(&man, b"{}").is_ok())),
        ("renames the real session", false, as_limited(|| std::fs::rename(&real, q.join("renamed")).is_ok())),
        ("deletes the real manifest", false, as_limited(|| std::fs::remove_file(&man).is_ok())),
    ];
    for (label, want_ok, got) in probes {
        match got {
            Some(ok) => r.check(&format!("a: an ordinary user {}: {}", label, if want_ok { "allowed" } else { "refused" }), ok == want_ok, format!("result: {}", ok)),
            None => r.check(&format!("a: the limited probe \"{}\" could run", label), false, "the filtered token could not be used"),
        }
    }
    r.check("a: nothing of that changed the real session", real.exists() && std::fs::read_to_string(&man).map(|t| t.contains(&session) && !t.trim_end().ends_with('x')).unwrap_or(false), "");

    // After the repair: the window still lists both, the real one trusted, the planted one not.
    let seen = quarantine::list_sessions();
    let real_seen = seen.iter().find(|s| s.manifest.id == session);
    let planted_seen = seen.iter().find(|s| s.manifest.id == planted_id);
    r.check("a: after the repair the window lists the real session (trusted, with its item)", real_seen.is_some_and(|s| s.untrusted.is_none() && s.manifest.items.len() == 1), format!("{:?}", real_seen.map(|s| s.untrusted.clone())));
    r.check("a: after the repair the planted session is listed as untrusted", planted_seen.is_some_and(|s| s.untrusted.is_some()), format!("{:?}", planted_seen.map(|s| s.untrusted.clone())));

    // The planted one: refused, nothing written, not deleted.
    let e = err_text(h2.call(Request::RestoreFromQuarantine { session_id: planted_id.into(), only: None, overwrite: true }));
    r.check("a: restoring the planted session is refused with a clear message", e.contains("not trusted") && e.contains("not restored and not deleted"), e);
    r.check("a: nothing was written where the planted session pointed", !victim.exists() && !victim.parent().unwrap().exists(), "");
    let e = err_text(h2.call(Request::DeleteSession { session_id: planted_id.into() }));
    r.check("a: deleting the planted session is refused", e.contains("not trusted"), e);
    r.check("a: the planted session is still there", planted.join("manifest.json").exists() && planted.join("files\\1\\target.txt").exists(), "");

    // The real one: Undo works and the item's permissions come back as they were.
    match h2.call(Request::RestoreFromQuarantine { session_id: session.clone(), only: None, overwrite: false }) {
        Ok(Response::Restore { results }) => {
            r.check("a: Undo of the real session works", results.iter().all(|i| i.ok) && vendor.join("one.dat").exists() && vendor.join("inner").join("two.txt").exists(), format!("{:?}", results.iter().map(|i| i.note.clone()).collect::<Vec<_>>()));
        }
        other => r.check("a: the restore ran", false, format!("{:?}", other.map(|_| ()))),
    }
    r.check("a: the folder has its original permissions again", sddl(&vendor) == vendor_sddl, format!("{} vs {}", sddl(&vendor), vendor_sddl));
    r.check("a: the file has its original permissions again", sddl(&vendor.join("one.dat")) == one_sddl, format!("{} vs {}", sddl(&vendor.join("one.dat")), one_sddl));
    r.check("a: the content is intact", std::fs::read(vendor.join("one.dat")).map(|b| b == vec![7u8; 2048]).unwrap_or(false), "");
    let _ = h2.call(Request::Shutdown);
}

// ───────────────────────── b: a clean machine, the window first ─────────────────────────

fn case_clean_machine(r: &mut Report) {
    let base = Path::new(BASE).join("b");
    let data = base.join("Wipely");
    let cfg = base.join("cfg");
    std::fs::create_dir_all(&base).unwrap();
    point_at(&data, &cfg);
    // The window starts: it logs, lists the quarantine and reads the log. It runs as the user.
    crate::log::set_role("ui");
    crate::log::info("window started (scenario)");
    let listed = quarantine::list_sessions().len();
    let _ = crate::log::tail(50);
    crate::log::set_role("scenario");
    r.check("b: the window's log went to the per-user folder", log_text(&cfg.join("Logs")).contains("window started (scenario)"), "");
    r.check("b: the window created nothing under the data folder", !data.exists(), format!("{:?}", entries(&data)));
    r.check("b: the window found no sessions", listed == 0, "");
    let Some(h) = start_helper(r, "b") else { return };
    // Something that needs the folders makes sure they exist (the helper made them at its start).
    r.check("b: the helper created the data folder", data.is_dir(), "");
    acl_ok(r, "b: the data folder was created secured", &data, true);
    acl_ok(r, "b: Quarantine was created secured", &data.join("Quarantine"), true);
    acl_ok(r, "b: Logs was created secured (by the helper, not by the window)", &data.join("Logs"), true);
    acl_ok(r, "b: Tracked was created secured", &data.join("Tracked"), true);
    let hl = log_text(&data.join("Logs"));
    r.check("b: the helper's log is under ProgramData and has no window line", hl.contains("helper started") && !hl.contains("window started"), "");
    r.check("b: the window's log still has no helper line", !log_text(&cfg.join("Logs")).contains("helper started"), "");
    let merged = crate::log::tail(50);
    let pos = |needle: &str| merged.iter().position(|l| l.contains(needle));
    r.check("b: the log view shows both, the window line first", pos("window started").is_some() && pos("helper started").is_some() && pos("window started") < pos("helper started"), format!("{:?}", merged));
    let _ = h.call(Request::Shutdown);
}

// ───────────────────────── c: a junction where a folder must be ─────────────────────────

fn case_junction(r: &mut Report, which: &str) {
    let base = Path::new(BASE).join(format!("c-{}", which.to_lowercase()));
    let data = base.join("Wipely");
    let elsewhere = base.join("Elsewhere");
    let app = base.join("Apps\\Keep");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("keep.dat"), b"keep").unwrap();
    std::fs::write(elsewhere.join("sentinel.txt"), b"not ours").unwrap();
    if which == "Logs" {
        let _ = std::fs::create_dir_all(data.join("Quarantine"));
    }
    r.check(&format!("c: {} is a junction to another folder", which), super::cleaner_sc::mklink(&data.join(which), &elsewhere), "");
    let before_entries = entries(&elsewhere);
    let before_sddl = sddl(&elsewhere);
    let before_sentinel = sddl(&elsewhere.join("sentinel.txt"));
    point_at(&data, &base.join("cfg"));
    let Some(h) = start_helper(r, &format!("c ({})", which)) else { return };
    let spec = ItemSpec { kind: Kind::Dir, target: app.to_string_lossy().to_string(), value: None };
    let e = err_text(h.call(Request::Quarantine { program: "Keep".into(), restore_point: String::new(), items: vec![spec], dry_run: false, tracked: None }));
    r.check(&format!("c ({}): quarantining is refused with a clear message", which), e.contains("not safe to use") && e.contains("link") && e.contains(which), e);
    r.check(&format!("c ({}): the item was not moved", which), app.join("keep.dat").exists(), "");
    let e = err_text(h.call(Request::RestoreFromQuarantine { session_id: "20260101-000000-abcd".into(), only: None, overwrite: false }));
    r.check(&format!("c ({}): restoring is refused the same way", which), e.contains("not safe to use"), e);
    let e = err_text(h.call(Request::DeleteSession { session_id: "20260101-000000-abcd".into() }));
    r.check(&format!("c ({}): deleting is refused the same way", which), e.contains("not safe to use"), e);
    let _ = h.call(Request::Shutdown);
    std::thread::sleep(std::time::Duration::from_millis(1000));
    r.check(&format!("c ({}): the junction is still there, not replaced or removed", which), crate::quarantine::is_reparse(&data.join(which)), "");
    r.check(&format!("c ({}): nothing was created in the folder it leads to", which), entries(&elsewhere) == before_entries, format!("{:?} vs {:?}", entries(&elsewhere), before_entries));
    r.check(&format!("c ({}): that folder and its file kept their permissions and content", which), sddl(&elsewhere) == before_sddl && sddl(&elsewhere.join("sentinel.txt")) == before_sentinel && std::fs::read(elsewhere.join("sentinel.txt")).ok().as_deref() == Some(b"not ours".as_slice()), "");
    r.check(&format!("c ({}): the helper wrote no log through the junction", which), !log_text(&elsewhere).contains("helper"), "");
    if which == "Quarantine" {
        r.check("c (Quarantine): the data folder itself was secured before the refusal (the root comes first)", crate::tracking::acl_sddl_ok(&sddl(&data), true).is_ok(), sddl(&data));
        r.check("c (Quarantine): Logs was not created behind the refused folder", !data.join("Logs").exists(), "");
    }
}

pub(super) fn sc_secure_root() -> Report {
    let mut r = Report::new("secure_root");
    let user = ipc::current_user_sid().unwrap_or_default();
    r.check("the account's SID is known", user.starts_with("S-1-5-"), user.clone());
    r.check("the scenario is elevated", ipc::is_elevated(), "");
    let _ = std::fs::remove_dir_all(BASE);
    let _ = std::fs::create_dir_all(BASE);
    case_old_install(&mut r, &user);
    case_clean_machine(&mut r);
    case_junction(&mut r, "Quarantine");
    case_junction(&mut r, "Logs");
    unsafe {
        std::env::remove_var("WIPELY_DATA_DIR");
        std::env::remove_var("WIPELY_CONFIG_DIR");
    }
    for which in ["c-quarantine", "c-logs"] {
        let _ = std::fs::remove_dir(Path::new(BASE).join(which).join("Wipely\\Quarantine"));
        let _ = std::fs::remove_dir(Path::new(BASE).join(which).join("Wipely\\Logs"));
    }
    let _ = std::fs::remove_dir_all(BASE);
    r.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The probe that stands in for the unelevated window runs a closure as a filtered user (harmless operations only).
    #[test]
    fn the_limited_probe_runs_a_closure_as_an_ordinary_user() {
        let f = std::env::temp_dir().join(format!("wipely-probe-{}.txt", std::process::id()));
        std::fs::write(&f, "x").unwrap();
        assert_eq!(as_limited(|| std::fs::read(&f).is_ok()), Some(true));
        assert_eq!(as_limited(|| std::fs::read(f.with_extension("missing")).is_ok()), Some(false));
        assert_eq!(as_limited(|| 7), Some(7));
        let _ = std::fs::remove_file(&f);
    }
}
