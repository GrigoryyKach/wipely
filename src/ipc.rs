//! The UI <-> helper protocol. One JSON message per line over a named pipe with a random per-session name,
//! limited to the user's SID and SYSTEM. The first message must carry the random token from the command line.
//! The command set is small and typed: there is no "run a command" and no "delete a path" without validation.

use crate::engine::{self, ItemResult, ItemSpec, RestorePoint, RestoreResult, UninstallRun};
use crate::programs::Program;
use crate::protect;
use crate::quarantine::Session;
use crate::scan::{self, Evidence, Kind, ScanResult, UserDirs};
use crate::util::*;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "cmd")]
pub enum Request {
    Hello { token: String, dirs: UserDirs },
    Ping,
    ListPrograms,
    Scan { evidence: Evidence },
    CreateRestorePoint { description: String },
    /// Would Windows skip a restore point right now (its 24-hour limit)?
    RestorePointStatus,
    /// The opt-in setting "more than one restore point per day".
    SetMultiRestore { enable: bool },
    RunUninstaller { key_path: String, quiet: bool, timeout_secs: u64 },
    RemoveStorePackage { full_name: String },
    /// `tracked`: items of a tracked-install record, named by record id and item ids (never by path).
    Quarantine { program: String, restore_point: String, items: Vec<ItemSpec>, dry_run: bool, #[serde(default)] tracked: Option<crate::track_ipc::TrackedSel> },
    RestoreFromQuarantine { session_id: String, only: Option<Vec<u32>>, overwrite: bool },
    DeleteSession { session_id: String },
    /// Starts an install-tracking session: the helper takes the baseline. `installer` is a file name only.
    TrackStart { name: String, installer: String },
    TrackStatus { id: String },
    /// Ends the session and returns what changed, for the user to review. Nothing is stored yet.
    TrackFinish { id: String },
    /// Stores the reviewed result: `keep` are the item ids the user left ticked.
    TrackSave { id: String, keep: Vec<u32>, name: String },
    /// Drops a session or its unsaved result. Nothing on the PC was changed.
    TrackCancel { id: String },
    /// Finishes a session that was interrupted (the window or the PC closed).
    TrackResume { id: String },
    TrackList,
    TrackedScan { record_id: String, others: Vec<scan::Other> },
    /// Forgets a record (removes the record only, never anything it describes).
    TrackedForget { record_id: String },
    /// Cleans one junk category. Only a category id from the built-in rules is accepted; `root` must be one of the
    /// folders the helper itself derives for it, `rels` are paths relative to that folder. Never a free path.
    Clean { category: String, root: Option<String>, rels: Option<Vec<String>>, dry_run: bool },
    /// Empties the Recycle Bin (Windows' own API).
    CleanRecycle { dry_run: bool },
    /// Runs Disk Cleanup handlers by name (allow-listed names only).
    CleanHandlers { keys: Vec<String>, dry_run: bool },
    Shutdown,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "kind")]
pub enum Response {
    Ok,
    Err { message: String },
    Programs { programs: Vec<Program> },
    Scan { result: ScanResult },
    RestorePoint { outcome: RestorePoint },
    RestoreStatus { status: engine::RestoreStatus },
    Uninstall { run: UninstallRun },
    Quarantine { session_id: String, results: Vec<ItemResult>, reboot_needed: bool },
    Restore { results: Vec<RestoreResult> },
    Cleaned { result: crate::cleaner::CleanResult },
    TrackStarted { id: String, method: String, notes: Vec<String>, stats: crate::tracker::Stats },
    TrackStatus { files: u64, wrapped: bool },
    TrackDraft { id: String, name: String, method: String, notes: Vec<String>, items: Vec<scan::Item>, stats: crate::tracker::Stats },
    TrackSaved { record_id: String },
    TrackedList { records: Vec<crate::tracking::TrackedSummary>, problems: Vec<String> },
}

const MAX_ITEMS: usize = 200_000;

fn safe_id(s: &str) -> bool {
    !s.is_empty() && s.len() < 80 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// Rejects malformed or dangerous requests before any work is done. The protection list is applied here and again
/// per item inside the engine.
pub fn validate(req: &Request) -> Result<(), String> {
    match req {
        Request::Hello { token, .. } => {
            if token.len() < 16 {
                return Err("bad token".into());
            }
        }
        Request::Scan { evidence } => {
            if evidence.name.trim().is_empty() {
                return Err("the evidence has no program name".into());
            }
            if let Some(i) = &evidence.install_location {
                if protect::lexical(i).is_err() {
                    return Err("the install location is not an absolute path".into());
                }
            }
        }
        Request::CreateRestorePoint { description } => {
            if description.len() > 200 {
                return Err("description too long".into());
            }
        }
        Request::RunUninstaller { key_path, timeout_secs, .. } => {
            if !engine::valid_uninstall_key(key_path) {
                return Err("only a registered uninstall entry can be run".into());
            }
            if *timeout_secs == 0 || *timeout_secs > 4 * 3600 {
                return Err("bad timeout".into());
            }
        }
        Request::RemoveStorePackage { full_name } => {
            if full_name.is_empty() || full_name.len() > 200 || !full_name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '~')) {
                return Err("bad package name".into());
            }
        }
        Request::TrackStart { name, installer } => {
            if name.trim().is_empty() || name.len() > 200 || name.chars().any(|c| c.is_control()) {
                return Err("bad program name".into());
            }
            if installer.len() > 200 || installer.contains(['\\', '/']) || installer.chars().any(|c| c.is_control()) {
                return Err("the installer must be a file name".into());
            }
        }
        Request::TrackStatus { id } | Request::TrackFinish { id } | Request::TrackCancel { id } | Request::TrackResume { id } => {
            if !safe_id(id) {
                return Err("bad session id".into());
            }
        }
        Request::TrackSave { id, keep, name } => {
            if !safe_id(id) || keep.len() > MAX_ITEMS || name.trim().is_empty() || name.len() > 200 || name.chars().any(|c| c.is_control()) {
                return Err("bad save request".into());
            }
        }
        Request::TrackedScan { record_id, others } => {
            if !safe_id(record_id) || others.len() > 5000 {
                return Err("bad record".into());
            }
        }
        Request::TrackedForget { record_id } => {
            if !safe_id(record_id) {
                return Err("bad record".into());
            }
        }
        Request::Quarantine { items, restore_point, tracked, .. } => {
            if let Some(t) = tracked {
                if !safe_id(&t.record_id) || t.item_ids.len() > MAX_ITEMS || t.others.len() > 5000 {
                    return Err("bad tracked selection".into());
                }
            }
            if items.len() > MAX_ITEMS {
                return Err("too many items".into());
            }
            if restore_point.len() > 200 {
                return Err("bad restore point text".into());
            }
            for it in items {
                validate_item(it)?;
            }
        }
        Request::RestoreFromQuarantine { session_id, .. } | Request::DeleteSession { session_id } => {
            if !safe_id(session_id) {
                return Err("bad session id".into());
            }
        }
        Request::Clean { category, rels, .. } => {
            match crate::cleaner::rule(category) {
                Some(r) if r.kind == crate::cleaner::Kind::Files => {}
                _ => return Err("unknown cleaning category".into()),
            }
            if let Some(l) = rels {
                if l.len() > MAX_ITEMS {
                    return Err("too many files".into());
                }
                if let Some(bad) = l.iter().find(|r| !crate::cleaner::rel_ok(r)) {
                    return Err(format!("not a relative path: {}", bad));
                }
            }
        }
        Request::CleanHandlers { keys, .. } => {
            if keys.is_empty() || keys.len() > 8 || keys.iter().any(|k| !crate::cleaner::HANDLER_ALLOWLIST.contains(&k.as_str())) {
                return Err("only the built-in Windows cleanup handlers can run".into());
            }
        }
        Request::Ping | Request::CleanRecycle { .. } | Request::ListPrograms | Request::TrackList | Request::Shutdown | Request::RestorePointStatus | Request::SetMultiRestore { .. } => {}
    }
    Ok(())
}

pub fn validate_item(it: &ItemSpec) -> Result<(), String> {
    let bad = |e: String| format!("{}: {}", it.target, e);
    match it.kind {
        Kind::Dir | Kind::File | Kind::Shortcut => protect::check_path(&it.target).map_err(bad),
        Kind::RegKey => protect::check_key(&it.target).map_err(bad),
        Kind::RegValue | Kind::SharedDll => protect::check_value(&it.target, it.value.as_deref().unwrap_or("")).map_err(bad),
        Kind::Service => protect::check_service(&it.target).map_err(bad),
        Kind::Task => {
            if it.target.to_lowercase().starts_with("\\microsoft\\") || !it.target.starts_with('\\') || it.target.contains("..") {
                Err(bad("not a removable task".into()))
            } else {
                Ok(())
            }
        }
        Kind::Driver => Err(bad("drivers are never removed".into())),
    }
}

/// State of one helper session.
#[derive(Default)]
pub struct HelperState {
    pub dirs: Option<UserDirs>,
    pub tracker: Option<crate::tracker::Tracker>,
    pub drafts: std::collections::HashMap<String, crate::tracker::Draft>,
    /// Tests and Sandbox scenarios only: where and what to track instead of the whole machine.
    pub test_opts: Option<crate::tracker::TrackOpts>,
    pub test_store: Option<crate::tracking::Store>,
}

/// Executes one request. Used by the helper loop and by the in-process client.
fn needs_data_folders(req: &Request) -> bool {
    matches!(
        req,
        Request::SetMultiRestore { .. }
            | Request::Quarantine { .. }
            | Request::RestoreFromQuarantine { .. }
            | Request::DeleteSession { .. }
            | Request::TrackStart { .. }
            | Request::TrackStatus { .. }
            | Request::TrackFinish { .. }
            | Request::TrackSave { .. }
            | Request::TrackCancel { .. }
            | Request::TrackResume { .. }
            | Request::TrackList
            | Request::TrackedScan { .. }
            | Request::TrackedForget { .. }
    )
}

/// Requests that only read the records. An unelevated caller (the window) may run them: nothing is created or repaired.
fn read_only(req: &Request) -> bool {
    matches!(req, Request::TrackList | Request::TrackedScan { .. })
}

pub fn handle(st: &mut HelperState, req: Request) -> Response {
    handle_as(st, req, is_elevated())
}

/// `handle` with the caller's rights given (tests).
pub fn handle_as(st: &mut HelperState, req: Request, elevated: bool) -> Response {
    if let Err(e) = validate(&req) {
        crate::log::warn(&format!("rejected a request: {}", e));
        return Response::Err { message: e };
    }
    // Everything that reads or writes Wipely's own data under ProgramData first makes sure that data is in folders only
    // administrators can change. A link or a folder that cannot be secured refuses the request, and nothing is touched.
    // Reading the records repairs nothing, so an unelevated caller only checks that the data folder is not a link;
    // securing the folders (which needs administrator rights) stays with the elevated helper.
    if needs_data_folders(&req) {
        let checked = if read_only(&req) && !elevated { crate::secure::check_roots_readonly() } else { crate::secure::ensure_roots() };
        if let Err(message) = checked {
            crate::log::error(&format!("refused: {}", message));
            return Response::Err { message };
        }
    }
    match req {
        Request::Hello { dirs, .. } => {
            // User folders can only widen the protection list, never narrow it.
            st.dirs = Some(dirs);
            Response::Ok
        }
        Request::Ping => Response::Ok,
        Request::ListPrograms => {
            let mut p = crate::programs::list_win32();
            p.extend(crate::winrt::list_store());
            Response::Programs { programs: p }
        }
        Request::Scan { evidence } => Response::Scan { result: scan::scan(&evidence) },
        Request::CreateRestorePoint { description } => Response::RestorePoint { outcome: engine::create_restore_point(&description) },
        Request::RestorePointStatus => match engine::restore_status() {
            Ok(status) => Response::RestoreStatus { status },
            Err(message) => Response::Err { message },
        },
        Request::SetMultiRestore { enable } => match engine::set_multi_restore(enable) {
            Ok(_) => Response::Ok,
            Err(message) => Response::Err { message },
        },
        Request::RunUninstaller { key_path, quiet, timeout_secs } => match engine::run_uninstaller(&key_path, quiet, timeout_secs) {
            Ok(run) => Response::Uninstall { run },
            Err(message) => Response::Err { message },
        },
        Request::RemoveStorePackage { full_name } => match crate::winrt::remove_store_package(&full_name) {
            Ok(()) => Response::Ok,
            Err(message) => Response::Err { message },
        },
        Request::Quarantine { program, restore_point, items, dry_run, tracked } => {
            let mut s = if dry_run {
                Session::dry(&program)
            } else {
                match Session::create(&program) {
                    Ok(s) => s,
                    Err(e) => return Response::Err { message: format!("cannot create the quarantine session: {}", e) },
                }
            };
            s.manifest.restore_point = restore_point;
            let mut results = Vec::new();
            if let Some(sel) = &tracked {
                match crate::track_ipc::apply_selection(st, &mut s, sel, dry_run) {
                    Ok(r) => results.extend(r),
                    Err(message) => return Response::Err { message },
                }
            }
            results.extend(engine::remove_items(&mut s, &items, dry_run));
            let _ = s.save();
            Response::Quarantine { session_id: s.manifest.id.clone(), results, reboot_needed: s.manifest.reboot_needed }
        }
        Request::RestoreFromQuarantine { session_id, only, overwrite } => match engine::restore_session(&session_id, only.as_deref(), overwrite) {
            Ok(results) => Response::Restore { results },
            Err(message) => Response::Err { message },
        },
        Request::DeleteSession { session_id } => match crate::quarantine::delete_session(&session_id) {
            Ok(()) => Response::Ok,
            Err(message) => Response::Err { message },
        },
        Request::Clean { category, root, rels, dry_run } => {
            let env = match &st.dirs {
                Some(d) => crate::cleaner::Env::from_dirs(d),
                None => crate::cleaner::Env::current(),
            };
            match crate::cleaner::clean(&env, &category, root.as_deref(), rels.as_deref(), now_secs(), &crate::cleaner::running_processes(), dry_run) {
                Ok(result) => Response::Cleaned { result },
                Err(message) => Response::Err { message },
            }
        }
        Request::CleanRecycle { dry_run } => match crate::diskclean::recycle_empty(dry_run) {
            Ok(result) => Response::Cleaned { result },
            Err(message) => Response::Err { message },
        },
        Request::CleanHandlers { keys, dry_run } => match crate::diskclean::handlers_purge(&keys, dry_run) {
            Ok(result) => Response::Cleaned { result },
            Err(message) => Response::Err { message },
        },
        Request::TrackStart { name, installer } => crate::track_ipc::start(st, name, installer),
        Request::TrackStatus { id } => crate::track_ipc::status(st, &id),
        Request::TrackFinish { id } => crate::track_ipc::finish(st, &id),
        Request::TrackSave { id, keep, name } => crate::track_ipc::save(st, &id, &keep, &name),
        Request::TrackCancel { id } => crate::track_ipc::cancel(st, &id),
        Request::TrackResume { id } => crate::track_ipc::resume(st, &id),
        Request::TrackList => crate::track_ipc::list(st),
        Request::TrackedScan { record_id, others } => crate::track_ipc::scan(st, &record_id, &others),
        Request::TrackedForget { record_id } => crate::track_ipc::forget(st, &record_id),
        Request::Shutdown => Response::Ok,
    }
}

// ───────────────────────── client ─────────────────────────

pub enum Client {
    /// The helper's code running in this process (tests, scenarios, dry-run scans).
    Local(std::sync::Mutex<HelperState>),
    Pipe(std::sync::Mutex<PipeConn>),
}

pub struct PipeConn {
    reader: BufReader<std::fs::File>,
    writer: std::fs::File,
    pub child_pid: u32,
}

impl Client {
    pub fn local() -> Client {
        Client::Local(std::sync::Mutex::new(HelperState::default()))
    }

    pub fn call(&self, req: Request) -> Result<Response, String> {
        match self {
            Client::Local(st) => Ok(handle(&mut st.lock().unwrap(), req)),
            Client::Pipe(c) => c.lock().unwrap().call(&req),
        }
    }

    pub fn is_local(&self) -> bool {
        matches!(self, Client::Local(_))
    }
}

impl PipeConn {
    pub fn call(&mut self, req: &Request) -> Result<Response, String> {
        let mut line = serde_json::to_string(req).map_err(|e| e.to_string())?;
        line.push('\n');
        self.writer.write_all(line.as_bytes()).map_err(|e| format!("the helper is not reachable: {}", e))?;
        self.writer.flush().ok();
        let mut resp = String::new();
        let n = self.reader.read_line(&mut resp).map_err(|e| format!("the helper is not reachable: {}", e))?;
        if n == 0 {
            return Err("the helper closed the connection".into());
        }
        serde_json::from_str(&resp).map_err(|e| format!("bad answer from the helper: {}", e))
    }
}

// ───────────────────────── launching the helper ─────────────────────────

pub fn is_elevated() -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut tok = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return false;
        }
        let mut el = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(tok, TokenElevation, &mut el as *mut _ as *mut _, std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut len);
        CloseHandle(tok);
        ok != 0 && el.TokenIsElevated != 0
    }
}

pub fn current_user_sid() -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut tok = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return None;
        }
        let mut len = 0u32;
        GetTokenInformation(tok, TokenUser, std::ptr::null_mut(), 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        let ok = GetTokenInformation(tok, TokenUser, buf.as_mut_ptr() as *mut _, len, &mut len);
        CloseHandle(tok);
        if ok == 0 {
            return None;
        }
        let tu = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(tu.User.Sid, &mut s) == 0 {
            return None;
        }
        let mut n = 0;
        while *s.add(n) != 0 {
            n += 1;
        }
        let r = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
        LocalFree(s as _);
        Some(r)
    }
}

pub fn helper_path() -> std::path::PathBuf {
    if let Some(p) = std::env::var_os("WIPELY_HELPER") {
        return p.into();
    }
    std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join("WipelyHelper.exe"))).unwrap_or_else(|| "WipelyHelper.exe".into())
}

/// Starts the helper (one UAC prompt unless this process is already elevated) and connects to it.
/// `explain` is shown to the user by the caller before this is called; here we only launch.
pub fn connect_helper() -> Result<Client, String> {
    let exe = helper_path();
    if !exe.exists() {
        return Err(format!("WipelyHelper.exe was not found next to Wipely.exe ({})", exe.display()));
    }
    let name = format!("wipely-{}", random_hex(12));
    let token = random_hex(24);
    let sid = current_user_sid().ok_or("cannot read the user account")?;
    let parent = std::process::id();
    let args = format!("--pipe {} --token {} --parent {} --sid {}", name, token, parent, sid);
    let child_pid = if is_elevated() { spawn_plain(&exe, &args)? } else { spawn_runas(&exe, &args)? };
    let path = format!("\\\\.\\pipe\\{}", name);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    let file = loop {
        match std::fs::OpenOptions::new().read(true).write(true).open(&path) {
            Ok(f) => break f,
            Err(e) => {
                let code = e.raw_os_error().unwrap_or(0);
                if std::time::Instant::now() > deadline || !matches!(code, 2 | 231) {
                    return Err(format!("could not connect to the helper: {}", e));
                }
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
        }
    };
    let writer = file.try_clone().map_err(|e| e.to_string())?;
    let mut conn = PipeConn { reader: BufReader::new(file), writer, child_pid };
    match conn.call(&Request::Hello { token, dirs: UserDirs::current() })? {
        Response::Ok => Ok(Client::Pipe(std::sync::Mutex::new(conn))),
        Response::Err { message } => Err(message),
        _ => Err("unexpected answer from the helper".into()),
    }
}

fn spawn_plain(exe: &std::path::Path, args: &str) -> Result<u32, String> {
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new(exe);
    for a in args.split(' ') {
        cmd.arg(a);
    }
    let c = cmd.creation_flags(0x0800_0000).spawn().map_err(|e| e.to_string())?;
    Ok(c.id())
}

fn spawn_runas(exe: &std::path::Path, args: &str) -> Result<u32, String> {
    use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows_sys::Win32::System::Threading::GetProcessId;
    unsafe {
        let verb = wide("runas");
        let file = wide_path(exe);
        let params = wide(args);
        let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
        sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb.as_ptr();
        sei.lpFile = file.as_ptr();
        sei.lpParameters = params.as_ptr();
        sei.nShow = 0;
        if ShellExecuteExW(&mut sei) == 0 {
            let e = std::io::Error::last_os_error();
            return Err(if e.raw_os_error() == Some(1223) { "the administrator prompt was declined".to_string() } else { format!("could not start the helper: {}", e) });
        }
        Ok(GetProcessId(sei.hProcess))
    }
}

// ───────────────────────── server (used by WipelyHelper.exe) ─────────────────────────

/// Runs the helper's server loop until the client leaves, `Shutdown` arrives, the parent exits or 10 minutes pass idle.
pub fn serve(pipe_name: &str, token: &str, parent_pid: u32, sid: &str) -> Result<(), String> {
    use std::io::Read;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::*;

    if !pipe_name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') || pipe_name.len() < 8 {
        return Err("bad pipe name".into());
    }
    if !sid.starts_with("S-1-") || !sid.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err("bad SID".into());
    }
    let sddl = wide(&format!("D:P(A;;GA;;;{})(A;;GA;;;SY)", sid));
    unsafe {
        let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd, std::ptr::null_mut()) == 0 {
            return Err("cannot build the pipe security descriptor".into());
        }
        let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
        let full = wide(&format!("\\\\.\\pipe\\{}", pipe_name));
        let h = CreateNamedPipeW(full.as_ptr(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 1 << 20, 1 << 20, 0, &sa);
        LocalFree(sd as _);
        if h == INVALID_HANDLE_VALUE {
            return Err(format!("cannot create the pipe: {}", std::io::Error::last_os_error()));
        }
        let activity = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(now_secs()));
        spawn_watchers(parent_pid, activity.clone());
        loop {
            let ok = ConnectNamedPipe(h, std::ptr::null_mut());
            if ok == 0 && std::io::Error::last_os_error().raw_os_error() != Some(535) {
                return Err("the pipe connection failed".into());
            }
            activity.store(now_secs(), std::sync::atomic::Ordering::Relaxed);
            let file = std::fs::File::from_raw_handle(h as _);
            let writer = file.try_clone().map_err(|e| e.to_string())?;
            let mut reader = BufReader::new(file.try_clone().map_err(|e| e.to_string())?);
            let mut writer = writer;
            let mut st = HelperState::default();
            let mut authed = false;
            let mut line = String::new();
            let mut done = false;
            loop {
                line.clear();
                let n = (&mut reader).take(64 << 20).read_line(&mut line).unwrap_or(0);
                if n == 0 {
                    break;
                }
                activity.store(now_secs(), std::sync::atomic::Ordering::Relaxed);
                let resp = match serde_json::from_str::<Request>(&line) {
                    Err(e) => Response::Err { message: format!("bad request: {}", e) },
                    Ok(req) => {
                        if !authed {
                            match &req {
                                Request::Hello { token: t, .. } if constant_eq(t, token) => {
                                    authed = true;
                                    handle(&mut st, req)
                                }
                                _ => {
                                    crate::log::warn("a client without the right token was rejected");
                                    let _ = writeln!(writer, "{}", serde_json::to_string(&Response::Err { message: "not authorised".into() }).unwrap());
                                    break;
                                }
                            }
                        } else {
                            let stop = matches!(req, Request::Shutdown);
                            let r = handle(&mut st, req);
                            if stop {
                                done = true;
                            }
                            r
                        }
                    }
                };
                let mut out = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"kind\":\"Err\",\"message\":\"serialisation failed\"}".into());
                out.push('\n');
                if writer.write_all(out.as_bytes()).is_err() {
                    break;
                }
                let _ = writer.flush();
                if done {
                    break;
                }
            }
            if authed || done {
                return Ok(());
            }
            // An unauthenticated client was dropped: wait for the next one.
            DisconnectNamedPipe(h);
            std::mem::forget(file);
        }
    }
}

fn constant_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn spawn_watchers(parent_pid: u32, activity: std::sync::Arc<std::sync::atomic::AtomicU64>) {
    std::thread::spawn(move || {
        use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
        unsafe {
            let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, parent_pid);
            if h.is_null() {
                std::process::exit(0);
            }
            loop {
                if WaitForSingleObject(h, 2000) == 0 {
                    std::process::exit(0);
                }
                if now_secs().saturating_sub(activity.load(std::sync::atomic::Ordering::Relaxed)) > 600 {
                    std::process::exit(0);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(kind: Kind, target: &str) -> ItemSpec {
        ItemSpec { kind, target: target.into(), value: None }
    }

    #[test]
    fn bad_paths_are_rejected() {
        for t in ["C:\\Windows\\System32", "C:\\", "C:\\Program Files", "relative", "\\\\server\\share", "C:\\Users\\bob\\Documents"] {
            let r = validate(&Request::Quarantine { program: "p".into(), restore_point: String::new(), items: vec![item(Kind::Dir, t)], dry_run: true, tracked: None });
            assert!(r.is_err(), "{} must be rejected", t);
        }
        assert!(validate(&Request::Quarantine { program: "p".into(), restore_point: String::new(), items: vec![item(Kind::RegKey, "HKLM\\SOFTWARE\\Microsoft")], dry_run: true, tracked: None }).is_err());
        assert!(validate(&Request::Quarantine { program: "p".into(), restore_point: String::new(), items: vec![item(Kind::Service, "Spooler")], dry_run: true, tracked: None }).is_err());
        assert!(validate(&Request::Quarantine { program: "p".into(), restore_point: String::new(), items: vec![item(Kind::Driver, "x")], dry_run: true, tracked: None }).is_err());
        assert!(validate(&Request::Quarantine { program: "p".into(), restore_point: String::new(), items: vec![item(Kind::Task, "\\Microsoft\\Windows\\X")], dry_run: true, tracked: None }).is_err());
        assert!(validate(&Request::Quarantine { program: "p".into(), restore_point: String::new(), items: vec![item(Kind::Dir, "D:\\Games\\Some Game")], dry_run: true, tracked: None }).is_ok());
    }

    #[test]
    fn uninstall_requests_are_limited_to_registered_entries() {
        assert!(validate(&Request::RunUninstaller { key_path: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\X".into(), quiet: false, timeout_secs: 60 }).is_ok());
        assert!(validate(&Request::RunUninstaller { key_path: "C:\\evil.exe".into(), quiet: false, timeout_secs: 60 }).is_err());
        assert!(validate(&Request::RunUninstaller { key_path: "HKLM\\SOFTWARE\\Run".into(), quiet: false, timeout_secs: 60 }).is_err());
        assert!(validate(&Request::RunUninstaller { key_path: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\X".into(), quiet: false, timeout_secs: 0 }).is_err());
    }

    #[test]
    fn ids_and_names_are_checked() {
        assert!(validate(&Request::RestoreFromQuarantine { session_id: "..\\..\\x".into(), only: None, overwrite: false }).is_err());
        assert!(validate(&Request::DeleteSession { session_id: "".into() }).is_err());
        assert!(validate(&Request::DeleteSession { session_id: "20260101-000000-abcd".into() }).is_ok());
        assert!(validate(&Request::RemoveStorePackage { full_name: "Vendor.App_1.0.0.0_x64__abc123".into() }).is_ok());
        assert!(validate(&Request::RemoveStorePackage { full_name: "a b; calc".into() }).is_err());
        assert!(validate(&Request::Hello { token: "short".into(), dirs: UserDirs::default() }).is_err());
    }

    #[test]
    fn messages_round_trip() {
        let r = Request::Quarantine { program: "p".into(), restore_point: "x".into(), items: vec![item(Kind::Dir, "D:\\x")], dry_run: true, tracked: None };
        let s = serde_json::to_string(&r).unwrap();
        assert!(!s.contains('\n'));
        let back: Request = serde_json::from_str(&s).unwrap();
        assert!(matches!(back, Request::Quarantine { dry_run: true, .. }));
        let resp = Response::Err { message: "m".into() };
        let t = serde_json::to_string(&resp).unwrap();
        assert!(matches!(serde_json::from_str::<Response>(&t).unwrap(), Response::Err { .. }));
    }

    #[test]
    fn clean_requests_accept_only_ids_and_relative_paths() {
        let ok = |c: &str, rels: Option<Vec<&str>>| validate(&Request::Clean { category: c.into(), root: None, rels: rels.map(|v| v.into_iter().map(String::from).collect()), dry_run: true });
        assert!(ok("user_temp", None).is_ok());
        assert!(ok("user_temp", Some(vec!["a.tmp", r"sub\b.tmp"])).is_ok());
        assert!(ok(r"C:\Windows", None).is_err());
        assert!(ok("nope", None).is_err());
        assert!(ok("recycle", None).is_err());
        assert!(ok("handlers", None).is_err());
        for bad in [r"..\x", r"C:\Windows\x", r"\\srv\s\x", r"a\..\b", "/abs"] {
            assert!(ok("user_temp", Some(vec![bad])).is_err(), "{}", bad);
        }
        assert!(validate(&Request::CleanHandlers { keys: vec!["Update Cleanup".into()], dry_run: true }).is_ok());
        assert!(validate(&Request::CleanHandlers { keys: vec!["Windows Defender".into()], dry_run: true }).is_err());
        assert!(validate(&Request::CleanHandlers { keys: vec![], dry_run: true }).is_err());
        let s = serde_json::to_string(&Request::Clean { category: "user_temp".into(), root: Some("x".into()), rels: None, dry_run: true }).unwrap();
        assert!(matches!(serde_json::from_str::<Request>(&s).unwrap(), Request::Clean { .. }));
    }

    #[test]
    fn a_folder_the_helper_did_not_derive_is_refused() {
        crate::paths::test_init();
        let mut st = HelperState::default();
        let r = handle(&mut st, Request::Clean { category: "user_temp".into(), root: Some(r"C:\Windows\System32".into()), rels: None, dry_run: true });
        assert!(matches!(r, Response::Err { .. }), "{:?}", r);
    }

    #[test]
    fn constant_time_compare() {
        assert!(constant_eq("abc", "abc"));
        assert!(!constant_eq("abc", "abd"));
        assert!(!constant_eq("abc", "abcd"));
    }

    #[test]
    fn handle_rejects_before_working() {
        let mut st = HelperState::default();
        let r = handle(&mut st, Request::Quarantine { program: "p".into(), restore_point: String::new(), items: vec![item(Kind::Dir, "C:\\Windows")], dry_run: false, tracked: None });
        assert!(matches!(r, Response::Err { .. }));
    }
}
