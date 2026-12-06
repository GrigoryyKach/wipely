//! The operations that change the system: the restore point, running the built-in uninstaller, moving the chosen
//! leftovers into quarantine (services and tasks included) and undoing a session. These run in the helper
//! (or in-process for tests). Every target is checked against the protection list again here.

use crate::log;
use crate::protect;
use crate::quarantine::{RestoreError, Session, Status};
use crate::registry::*;
use crate::scan::Kind;
use crate::util::*;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ItemSpec {
    pub kind: Kind,
    pub target: String,
    pub value: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct ItemResult {
    pub target: String,
    pub ok: bool,
    pub status: String,
    pub note: String,
    pub size: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum RestorePoint {
    Created(i64),
    /// Windows reported success but made no new point (its 24-hour limit), or System Restore is off.
    Skipped(String),
    Failed(String),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct UninstallRun {
    pub exit_code: u32,
    pub reboot: bool,
    pub command: String,
}

// ───────────────────────── restore point ─────────────────────────

#[repr(C, packed)]
struct RestorePointInfoW {
    event_type: u32,
    point_type: u32,
    sequence: i64,
    description: [u16; 256],
}

#[repr(C, packed)]
struct StateMgrStatus {
    status: u32,
    sequence: i64,
}

/// Creates a System Restore point through `SRSetRestorePointW`, the call behind WMI `SystemRestore.CreateRestorePoint`.
/// It never changes the System Restore settings or the 24-hour frequency value.
pub fn create_restore_point(description: &str) -> RestorePoint {
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    unsafe {
        let lib = LoadLibraryW(wide("srclient.dll").as_ptr());
        if lib.is_null() {
            return RestorePoint::Failed("srclient.dll is not available".into());
        }
        let Some(proc_) = GetProcAddress(lib, b"SRSetRestorePointW\0".as_ptr()) else {
            return RestorePoint::Failed("SRSetRestorePointW is not available".into());
        };
        type F = unsafe extern "system" fn(*const RestorePointInfoW, *mut StateMgrStatus) -> i32;
        let f: F = std::mem::transmute(proc_);
        let mut desc = [0u16; 256];
        for (i, c) in description.encode_utf16().take(255).enumerate() {
            desc[i] = c;
        }
        let begin = RestorePointInfoW { event_type: 100, point_type: 1, sequence: 0, description: desc };
        let mut st = StateMgrStatus { status: 0, sequence: 0 };
        let ok = f(&begin, &mut st);
        let (status, seq) = (st.status, st.sequence);
        if ok == 0 {
            return match status {
                1058 | 1060 => RestorePoint::Skipped("System Restore is turned off".into()),
                s => RestorePoint::Failed(format!("Windows refused (error {})", s)),
            };
        }
        let end = RestorePointInfoW { event_type: 101, point_type: 1, sequence: seq, description: [0; 256] };
        let mut st2 = StateMgrStatus { status: 0, sequence: 0 };
        f(&end, &mut st2);
        if seq == 0 {
            RestorePoint::Skipped("Windows did not create a new point (it allows one every 24 hours, or System Restore is off)".into())
        } else {
            RestorePoint::Created(seq)
        }
    }
}

// ───────────────────────── running the uninstaller ─────────────────────────

pub fn valid_uninstall_key(key: &str) -> bool {
    let k = key.to_lowercase().replace('/', "\\");
    ["hklm\\software\\microsoft\\windows\\currentversion\\uninstall\\", "hklm\\software\\wow6432node\\microsoft\\windows\\currentversion\\uninstall\\", "hkcu\\software\\microsoft\\windows\\currentversion\\uninstall\\", "hkcu\\software\\wow6432node\\microsoft\\windows\\currentversion\\uninstall\\"]
        .iter()
        .any(|p| k.starts_with(p) && k.len() > p.len() && !k[p.len()..].contains(".."))
}

/// The command line of the uninstall entry `key`, read from the registry (never taken from the caller).
pub fn uninstall_command(key: &str, quiet: bool) -> Result<String, String> {
    if !valid_uninstall_key(key) {
        return Err("not an uninstall entry".into());
    }
    let (h, sub) = split_key(key).ok_or("bad key")?;
    let k = Key::open(h, &sub).ok_or("the uninstall entry does not exist")?;
    let us = k.get_string("UninstallString").filter(|s| !s.trim().is_empty());
    let qs = k.get_string("QuietUninstallString").filter(|s| !s.trim().is_empty());
    let code = us.as_deref().and_then(crate::programs::msi_product_code);
    if let Some(code) = code {
        return Ok(format!("msiexec.exe /x {}{}", code, if quiet { " /qn /norestart" } else { "" }));
    }
    let cmd = if quiet { qs.or(us) } else { us };
    cmd.ok_or_else(|| "the entry has no uninstall command".into())
}

/// Runs the built-in uninstaller of an entry and waits for it and everything it starts (a job object).
/// Its own UI is shown. Nothing is killed: on a timeout the caller is told and the processes are left alone.
pub fn run_uninstaller(key: &str, quiet: bool, timeout_secs: u64) -> Result<UninstallRun, String> {
    let command = uninstall_command(key, quiet)?;
    let parsed = crate::programs::parse_command(&command).ok_or("cannot read the command")?;
    let exe_ok = Path::new(&parsed.exe).exists() || !parsed.exe.contains(['\\', '/']);
    if !exe_ok {
        return Err(format!("the uninstaller is missing: {}", parsed.exe));
    }
    let line = if parsed.args.is_empty() { quote_arg(&parsed.exe) } else { format!("{} {}", quote_arg(&parsed.exe), parsed.args) };
    log::info(&format!("running uninstaller: {}", line));
    run_and_wait(&line, timeout_secs).map(|code| UninstallRun { exit_code: code, reboot: code == 3010 || code == 1641, command: line })
}

fn run_and_wait(line: &str, timeout_secs: u64) -> Result<u32, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::JobObjects::*;
    use windows_sys::Win32::System::Threading::*;
    unsafe {
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let mut cl = wide(line);
        let ok = CreateProcessW(std::ptr::null(), cl.as_mut_ptr(), std::ptr::null(), std::ptr::null(), 0, CREATE_SUSPENDED, std::ptr::null(), std::ptr::null(), &si, &mut pi);
        if ok == 0 {
            return Err(format!("could not start the uninstaller (error {})", std::io::Error::last_os_error()));
        }
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        let in_job = !job.is_null() && AssignProcessToJobObject(job, pi.hProcess) != 0;
        ResumeThread(pi.hThread);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
        let result = loop {
            let done = if in_job {
                let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = std::mem::zeroed();
                let q = QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &mut info as *mut _ as *mut _, std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32, std::ptr::null_mut());
                q != 0 && info.ActiveProcesses == 0
            } else {
                WaitForSingleObject(pi.hProcess, 300) == WAIT_OBJECT_0
            };
            if done {
                let mut code = 0u32;
                GetExitCodeProcess(pi.hProcess, &mut code);
                break Ok(code);
            }
            if std::time::Instant::now() > deadline {
                break Err("timed out waiting for the uninstaller; it was left running".to_string());
            }
            std::thread::sleep(std::time::Duration::from_millis(300));
        };
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if !job.is_null() {
            CloseHandle(job);
        }
        result
    }
}

// ───────────────────────── services ─────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug)]
struct ServiceConfig {
    name: String,
    display_name: String,
    binary: String,
    service_type: u32,
    start_type: u32,
    error_control: u32,
    dependencies: Vec<String>,
    account: Option<String>,
}

fn read_ptr_str(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe {
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

fn read_multi(p: *const u16) -> Vec<String> {
    let mut out = Vec::new();
    if p.is_null() {
        return out;
    }
    unsafe {
        let mut i = 0usize;
        loop {
            let s = read_ptr_str(p.add(i));
            if s.is_empty() {
                break;
            }
            i += s.encode_utf16().count() + 1;
            out.push(s);
        }
    }
    out
}

fn query_service_config(name: &str) -> Result<ServiceConfig, String> {
    use windows_sys::Win32::System::Services::*;
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err("cannot open the service manager".into());
        }
        let svc = OpenServiceW(scm, wide(name).as_ptr(), SERVICE_QUERY_CONFIG);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return Err("the service does not exist".into());
        }
        let mut needed = 0u32;
        QueryServiceConfigW(svc, std::ptr::null_mut(), 0, &mut needed);
        let mut buf = vec![0u8; needed.max(1024) as usize];
        let ok = QueryServiceConfigW(svc, buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW, buf.len() as u32, &mut needed);
        let res = if ok != 0 {
            let c = &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW);
            let acct = read_ptr_str(c.lpServiceStartName);
            Ok(ServiceConfig {
                name: name.to_string(),
                display_name: read_ptr_str(c.lpDisplayName),
                binary: read_ptr_str(c.lpBinaryPathName),
                service_type: c.dwServiceType,
                start_type: c.dwStartType,
                error_control: c.dwErrorControl,
                dependencies: read_multi(c.lpDependencies),
                account: if acct.is_empty() || acct.eq_ignore_ascii_case("LocalSystem") { None } else { Some(acct) },
            })
        } else {
            Err("cannot read the service configuration".to_string())
        };
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        res
    }
}

/// Stops the service (waiting up to `wait_secs`) and deletes it. It never kills a process: if the service does
/// not stop, nothing is deleted.
fn stop_and_delete_service(name: &str, wait_secs: u64) -> Result<(), String> {
    use windows_sys::Win32::System::Services::*;
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err("cannot open the service manager".into());
        }
        let svc = OpenServiceW(scm, wide(name).as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS | 0x10000);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return Err(format!("cannot open the service (error {})", std::io::Error::last_os_error()));
        }
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        QueryServiceStatus(svc, &mut st);
        let mut res = Ok(());
        if st.dwCurrentState != SERVICE_STOPPED {
            ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(wait_secs);
            loop {
                QueryServiceStatus(svc, &mut st);
                if st.dwCurrentState == SERVICE_STOPPED {
                    break;
                }
                if std::time::Instant::now() > deadline {
                    res = Err("the service did not stop in time, so it was not removed".to_string());
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
        }
        if res.is_ok() && DeleteService(svc) == 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() != Some(1072) {
                res = Err(format!("DeleteService failed: {}", e));
            }
        }
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        res
    }
}

fn create_service_from(c: &ServiceConfig) -> Result<(), String> {
    use windows_sys::Win32::System::Services::*;
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CREATE_SERVICE);
        if scm.is_null() {
            return Err("cannot open the service manager".into());
        }
        let deps: Option<Vec<u16>> = if c.dependencies.is_empty() {
            None
        } else {
            let mut v: Vec<u16> = Vec::new();
            for d in &c.dependencies {
                v.extend(d.encode_utf16());
                v.push(0);
            }
            v.push(0);
            Some(v)
        };
        let acct = c.account.as_ref().map(|a| wide(a));
        let h = CreateServiceW(
            scm,
            wide(&c.name).as_ptr(),
            wide(&c.display_name).as_ptr(),
            SERVICE_ALL_ACCESS,
            c.service_type,
            c.start_type,
            c.error_control,
            wide(&c.binary).as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            deps.as_ref().map(|d| d.as_ptr()).unwrap_or(std::ptr::null()),
            acct.as_ref().map(|a| a.as_ptr()).unwrap_or(std::ptr::null()),
            std::ptr::null(),
        );
        let res = if h.is_null() { Err(format!("CreateService failed: {}", std::io::Error::last_os_error())) } else { Ok(()) };
        if !h.is_null() {
            CloseServiceHandle(h);
        }
        CloseServiceHandle(scm);
        res
    }
}

// ───────────────────────── tasks ─────────────────────────

fn valid_task_name(name: &str) -> bool {
    name.starts_with('\\') && !name.contains("..") && !name.contains(['"', '/', ':', '*', '?', '<', '>', '|']) && !name.to_lowercase().starts_with("\\microsoft\\") && name.len() > 1
}

fn task_file(name: &str) -> PathBuf {
    crate::scan::tasks_dir(&std::env::var("WINDIR").unwrap_or_default()).join(name.trim_start_matches('\\'))
}

fn schtasks(args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let sys = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into());
    let exe = Path::new(&sys).join("System32").join("schtasks.exe");
    let out = std::process::Command::new(exe).args(args).creation_flags(0x0800_0000).output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)).trim().to_string())
    }
}

// ───────────────────────── removal ─────────────────────────

fn svc_key(name: &str) -> String {
    format!("HKLM\\SYSTEM\\CurrentControlSet\\Services\\{}", name)
}

/// Moves the chosen items into the quarantine session and removes them from the system.
/// With `dry_run` nothing is changed; the results say what would happen.
pub fn remove_items(session: &mut Session, items: &[ItemSpec], dry_run: bool) -> Vec<ItemResult> {
    let mut out = Vec::new();
    let dirs: Vec<String> = items.iter().filter(|i| matches!(i.kind, Kind::Dir | Kind::Shortcut) && Path::new(&i.target).is_dir()).map(|i| i.target.to_lowercase().trim_end_matches('\\').to_string()).collect();
    for it in items {
        // An item inside another selected folder travels with that folder.
        if matches!(it.kind, Kind::Dir | Kind::File | Kind::Shortcut) {
            let me = it.target.to_lowercase();
            let me = me.trim_end_matches('\\');
            if dirs.iter().any(|d| me.len() > d.len() && me.starts_with(d.as_str()) && me.as_bytes()[d.len()] == b'\\') {
                out.push(ItemResult { target: it.target.clone(), ok: true, status: if dry_run { "would travel with its folder".into() } else { "covered by its folder".into() }, note: String::new(), size: 0 });
                continue;
            }
        }
        let r = remove_one(session, it, dry_run);
        let res = match r {
            Ok((status, note, size)) => ItemResult { target: it.target.clone(), ok: true, status, note, size },
            Err(e) => ItemResult { target: it.target.clone(), ok: false, status: "failed".into(), note: e, size: 0 },
        };
        log::info(&format!("{} {:?} {} -> {} {}", if dry_run { "DRY-RUN" } else { "remove" }, it.kind, it.target, res.status, res.note));
        out.push(res);
    }
    let _ = session.save();
    out
}

fn remove_one(s: &mut Session, it: &ItemSpec, dry: bool) -> Result<(String, String, u64), String> {
    match it.kind {
        Kind::Dir | Kind::File | Kind::Shortcut => {
            protect::check_path(&it.target).map_err(|e| format!("protected: {}", e))?;
            if dry {
                let size = if Path::new(&it.target).is_dir() { crate::programs::dir_size(Path::new(&it.target), 200_000) } else { std::fs::metadata(&it.target).map(|m| m.len()).unwrap_or(0) };
                return Ok(("would be quarantined".into(), String::new(), size));
            }
            let idx = s.quarantine_fs(it.kind, &it.target)?;
            let item = &s.manifest.items[idx];
            let st = match item.status {
                Status::Quarantined => "quarantined",
                Status::PendingReboot => "quarantined, original removed at restart",
                Status::Partial => "partly quarantined",
                _ => "done",
            };
            let mut note = item.note.clone();
            if !item.locked_by.is_empty() {
                note = format!("{} (in use by {})", note, item.locked_by.join(", "));
            }
            Ok((st.into(), note, item.size))
        }
        Kind::RegKey => {
            protect::check_key(&it.target).map_err(|e| format!("protected: {}", e))?;
            let (h, sub) = split_key(&it.target).ok_or("bad key")?;
            if !key_exists(h, &sub) {
                return Ok(("already gone".into(), "the key no longer exists (removed together with a mirrored key)".into(), 0));
            }
            if dry {
                return Ok(("would be exported and deleted".into(), String::new(), 0));
            }
            let idx = s.save_reg_key(&it.target)?;
            if !delete_tree(h, &sub) {
                s.set_status(idx, Status::Failed, "could not delete the key");
                return Err("the key could not be deleted (saved copy kept)".into());
            }
            Ok(("exported and deleted".into(), String::new(), 0))
        }
        Kind::RegValue | Kind::SharedDll => {
            let name = it.value.clone().ok_or("no value name")?;
            protect::check_value(&it.target, &name).map_err(|e| format!("protected: {}", e))?;
            let (h, sub) = split_key(&it.target).ok_or("bad key")?;
            let key = Key::open_write(h, &sub).ok_or("cannot open the key for writing")?;
            let Some(cur) = key.get(&name) else {
                return Ok(("already gone".into(), "the value no longer exists".into(), 0));
            };
            if dry {
                return Ok(("would be exported and removed".into(), String::new(), 0));
            }
            s.save_reg_value(it.kind, &it.target, &name)?;
            if it.kind == Kind::SharedDll {
                if let Some(n) = cur.as_dword() {
                    if n > 1 {
                        key.set(&name, &Value::dword(n - 1));
                        return Ok(("counter decremented".into(), format!("{} -> {}", n, n - 1), 0));
                    }
                }
            }
            if !key.delete_value(&name) {
                return Err("the value could not be deleted".into());
            }
            Ok(("exported and deleted".into(), String::new(), 0))
        }
        Kind::Service => {
            protect::check_service(&it.target).map_err(|e| format!("protected: {}", e))?;
            protect::check_key(&svc_key(&it.target)).map_err(|e| format!("protected: {}", e))?;
            let cfg = query_service_config(&it.target)?;
            if cfg.service_type & 0x0B != 0 {
                return Err("it is a driver; drivers are never removed".into());
            }
            let bin = crate::programs::parse_command(&cfg.binary).map(|c| c.exe).unwrap_or_default();
            if protect::is_inside(&bin, &std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into())) {
                return Err("its program lives in the Windows folder".into());
            }
            if dry {
                return Ok(("would be stopped, saved and deleted".into(), cfg.binary, 0));
            }
            let (h, sub) = split_key(&svc_key(&it.target)).unwrap();
            let dump = crate::regfile::dump_key(h, &sub);
            let reg = dump.map(|d| crate::regfile::to_file_bytes(&crate::regfile::to_text(&d))).unwrap_or_default();
            let json = serde_json::to_string(&cfg).map_err(|e| e.to_string())?;
            let idx = s.save_blob(Kind::Service, &it.target, "services", "reg", &reg, Some(json))?;
            if let Err(e) = stop_and_delete_service(&it.target, 20) {
                s.set_status(idx, Status::Failed, &e);
                return Err(e);
            }
            Ok(("saved and deleted".into(), String::new(), 0))
        }
        Kind::Task => {
            if !valid_task_name(&it.target) {
                return Err("protected: not a removable task name".into());
            }
            let f = task_file(&it.target);
            let xml = std::fs::read(&f).map_err(|e| format!("cannot read the task: {}", e))?;
            if dry {
                return Ok(("would be exported and deleted".into(), String::new(), 0));
            }
            let idx = s.save_blob(Kind::Task, &it.target, "tasks", "xml", &xml, None)?;
            if let Err(e) = schtasks(&["/delete", "/tn", &it.target, "/f"]) {
                s.set_status(idx, Status::Failed, &e);
                return Err(e);
            }
            Ok(("exported and deleted".into(), String::new(), 0))
        }
        Kind::Driver => Err("drivers are listed only, never removed".into()),
    }
}

// ───────────────────────── undo ─────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct RestoreResult {
    pub item_id: u32,
    pub target: String,
    pub ok: bool,
    /// The original path exists again and the user must confirm an overwrite.
    pub exists: bool,
    pub note: String,
}

/// Restores items of a session (`only` = item ids, or all that are not restored yet).
pub fn restore_session(session_id: &str, only: Option<&[u32]>, overwrite: bool) -> Result<Vec<RestoreResult>, String> {
    if session_id.is_empty() || session_id.contains(['\\', '/', '.']) {
        return Err("bad session id".into());
    }
    let mut s = Session::open(&crate::paths::quarantine_dir().join(session_id))?;
    let mut out = Vec::new();
    for idx in 0..s.manifest.items.len() {
        let item = s.manifest.items[idx].clone();
        if item.status == Status::Restored || item.status == Status::Failed && item.payload.is_none() {
            continue;
        }
        if let Some(o) = only {
            if !o.contains(&item.id) {
                continue;
            }
        }
        let r = match item.kind {
            Kind::Service => restore_service(&mut s, idx),
            Kind::Task => restore_task(&mut s, idx),
            _ => s.restore_fs_or_reg(idx, overwrite),
        };
        let res = match r {
            Ok(()) => RestoreResult { item_id: item.id, target: item.original.clone(), ok: true, exists: false, note: String::new() },
            Err(RestoreError::Exists(_)) => RestoreResult { item_id: item.id, target: item.original.clone(), ok: false, exists: true, note: "the original path exists again".into() },
            Err(RestoreError::Other(e)) => RestoreResult { item_id: item.id, target: item.original.clone(), ok: false, exists: false, note: e },
        };
        log::info(&format!("restore {:?} {} -> {} {}", item.kind, item.original, if res.ok { "ok" } else { "not restored" }, res.note));
        out.push(res);
    }
    Ok(out)
}

fn restore_service(s: &mut Session, idx: usize) -> Result<(), RestoreError> {
    let item = s.manifest.items[idx].clone();
    let cfg: ServiceConfig = serde_json::from_str(item.extra.as_deref().unwrap_or("")).map_err(|e| RestoreError::Other(e.to_string()))?;
    protect::check_service(&cfg.name).map_err(RestoreError::Other)?;
    create_service_from(&cfg).map_err(RestoreError::Other)?;
    // Put back the rest of the key (parameters, failure actions, description) over the fresh one.
    if let Some(p) = s.payload_path(&item) {
        if let Ok(b) = std::fs::read(p) {
            let _ = crate::regfile::import_text(&crate::regfile::text_from_bytes(&b));
        }
    }
    s.set_status(idx, Status::Restored, "");
    Ok(())
}

fn restore_task(s: &mut Session, idx: usize) -> Result<(), RestoreError> {
    let item = s.manifest.items[idx].clone();
    if !valid_task_name(&item.original) {
        return Err(RestoreError::Other("not a restorable task name".into()));
    }
    let p = s.payload_path(&item).ok_or_else(|| RestoreError::Other("the saved task is missing".into()))?;
    schtasks(&["/create", "/tn", &item.original, "/xml", &p.to_string_lossy(), "/f"]).map_err(RestoreError::Other)?;
    s.set_status(idx, Status::Restored, "");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uninstall_key_validation() {
        assert!(valid_uninstall_key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{ABC}"));
        assert!(valid_uninstall_key("HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\App"));
        assert!(valid_uninstall_key("HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\App"));
        assert!(!valid_uninstall_key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\"));
        assert!(!valid_uninstall_key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"));
        assert!(!valid_uninstall_key("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\..\\Run"));
        assert!(uninstall_command("HKLM\\SOFTWARE\\Nope", false).is_err());
    }

    #[test]
    fn task_names() {
        assert!(valid_task_name("\\Vendor\\Updater"));
        assert!(valid_task_name("\\Updater"));
        assert!(!valid_task_name("\\Microsoft\\Windows\\Defrag\\X"));
        assert!(!valid_task_name("Updater"));
        assert!(!valid_task_name("\\..\\x"));
        assert!(!valid_task_name("\\a\" /f"));
        assert!(!valid_task_name("\\"));
    }

    #[test]
    fn dry_run_changes_nothing() {
        let root = std::env::temp_dir().join(format!("wipely-eng-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("Vendor Thing")).unwrap();
        std::fs::write(root.join("Vendor Thing").join("a.dat"), b"abc").unwrap();
        crate::paths::test_init();
        let mut s = Session::create("T").unwrap();
        let spec = ItemSpec { kind: Kind::Dir, target: root.join("Vendor Thing").to_string_lossy().to_string(), value: None };
        let spec2 = ItemSpec { kind: Kind::Dir, target: "C:\\Windows\\System32".into(), value: None };
        let r = remove_items(&mut s, &[spec, spec2], true);
        assert!(r[0].ok && r[0].status.starts_with("would"));
        assert!(!r[1].ok, "protected path is refused even in a dry run");
        assert!(root.join("Vendor Thing").join("a.dat").exists());
        assert!(s.manifest.items.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn helper_refuses_protected_targets() {
        let root = std::env::temp_dir().join(format!("wipely-eng2-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        crate::paths::test_init();
        let mut s = Session::create("T").unwrap();
        let specs = vec![
            ItemSpec { kind: Kind::Dir, target: "C:\\Program Files".into(), value: None },
            ItemSpec { kind: Kind::RegKey, target: "HKLM\\SOFTWARE\\Microsoft".into(), value: None },
            ItemSpec { kind: Kind::Service, target: "WinDefend".into(), value: None },
            ItemSpec { kind: Kind::Task, target: "\\Microsoft\\Windows\\X".into(), value: None },
            ItemSpec { kind: Kind::RegValue, target: "HKLM\\SYSTEM\\CurrentControlSet\\Control".into(), value: Some("x".into()) },
            ItemSpec { kind: Kind::Driver, target: "x".into(), value: None },
        ];
        let r = remove_items(&mut s, &specs, false);
        assert!(r.iter().all(|x| !x.ok), "{:?}", r);
        let _ = std::fs::remove_dir_all(&root);
    }
}
