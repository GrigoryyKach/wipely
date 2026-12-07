//! Starting a chosen installer the way a double click does, and following everything it starts.
//! The installer is started by the (unelevated) window through the shell, so it asks for its own UAC prompt.
//! The tracker never starts anything with extra rights. Following is a ToolHelp poll: the installer's process tree
//! (Inno and NSIS start a temp copy of themselves, MSI setups start msiexec) until nothing of it is alive any more.

use crate::registry::*;
use crate::util::*;
use std::collections::HashMap;
use std::path::Path;

/// Opens a file with its default action (`open`), exactly like a double click in Explorer. Never `runas`.
pub fn shell_open(path: &Path) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::{SEE_MASK_FLAG_NO_UI, SHELLEXECUTEINFOW, ShellExecuteExW};
    let verb = wide("open");
    let file = wide_path(path);
    let dir = path.parent().map(wide_path);
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_FLAG_NO_UI;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    if let Some(d) = &dir {
        sei.lpDirectory = d.as_ptr();
    }
    sei.nShow = 1;
    if unsafe { ShellExecuteExW(&mut sei) } == 0 {
        return Err(format!("the installer could not be started: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Procs {
    /// Processes of the installer's tree that are alive right now.
    pub alive: usize,
    /// At least one process of the tree has been seen since the start.
    pub seen: bool,
}

struct Snap {
    pid: u32,
    ppid: u32,
    name: String,
}

fn snapshot() -> Vec<Snap> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    let mut v = Vec::new();
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return v;
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(h, &mut e);
        while ok != 0 {
            v.push(Snap { pid: e.th32ProcessID, ppid: e.th32ParentProcessID, name: from_wide(&e.szExeFile) });
            ok = Process32NextW(h, &mut e);
        }
        CloseHandle(h);
    }
    v
}

fn creation_time(pid: u32) -> u64 {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return 0;
        }
        let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut c, mut x, mut k, mut u) = (z, z, z, z);
        let ok = GetProcessTimes(h, &mut c, &mut x, &mut k, &mut u);
        CloseHandle(h);
        if ok == 0 { 0 } else { ((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64 }
    }
}

/// Follows the processes started by `parent` after `Watcher::new` was called (and everything they start).
pub struct Watcher {
    parent: u32,
    since: u64,
    /// pid -> creation time of every process that belongs to the tree (kept after it exits, for its orphans).
    tree: HashMap<u32, u64>,
    pub seen: bool,
}

fn now_filetime() -> u64 {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
    let mut f = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    unsafe { GetSystemTimeAsFileTime(&mut f) };
    ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64
}

impl Watcher {
    pub fn new(parent: u32) -> Watcher {
        Watcher { parent, since: now_filetime(), tree: HashMap::new(), seen: false }
    }

    /// Is this process part of the followed tree and still running?
    pub fn is_alive(&self, pid: u32) -> bool {
        self.tree.get(&pid).is_some_and(|ct| snapshot().iter().any(|p| p.pid == pid) && (*ct == 0 || creation_time(pid) == *ct))
    }

    pub fn poll(&mut self) -> Procs {
        let all = snapshot();
        let mut alive = 0;
        loop {
            let mut grew = false;
            for p in &all {
                if self.tree.contains_key(&p.pid) || p.name.eq_ignore_ascii_case("WipelyHelper.exe") || p.name.eq_ignore_ascii_case("conhost.exe") {
                    continue;
                }
                let ct = creation_time(p.pid);
                let child_of_root = p.ppid == self.parent && ct >= self.since.saturating_sub(10_000_000);
                let child_of_tree = self.tree.get(&p.ppid).is_some_and(|pc| ct >= *pc || ct == 0);
                if child_of_root || child_of_tree {
                    self.tree.insert(p.pid, ct);
                    self.seen = true;
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        for p in &all {
            if let Some(ct) = self.tree.get(&p.pid) {
                if *ct == 0 || creation_time(p.pid) == *ct {
                    alive += 1;
                }
            }
        }
        Procs { alive, seen: self.seen }
    }
}

// ───────────────────────── "Install with Wipely tracking" in the Explorer menu ─────────────────────────

/// File types that get the entry (the classes `.exe` and `.msi` resolve to).
pub const MENU_CLASSES: &[&str] = &["exefile", "Msi.Package"];
const MENU_KEY: &str = "WipelyTrack";

fn menu_sub(base: &str, class: &str) -> String {
    format!("{}\\{}\\shell\\{}", base, class, MENU_KEY)
}

/// Adds or removes the menu entry below `base` (`Software\Classes` of the current user in real use: no admin rights,
/// no change for other users). Off by default; only the settings switch calls this.
pub fn set_menu(base: &str, enable: bool, exe: &str, label: &str) -> bool {
    let mut ok = true;
    for class in MENU_CLASSES {
        let sub = menu_sub(base, class);
        if enable {
            let Some(k) = Key::create(Hive::Hkcu, &sub) else {
                ok = false;
                continue;
            };
            ok &= k.set("", &Value::sz(label));
            ok &= k.set("Icon", &Value::sz(&format!("\"{}\"", exe)));
            let Some(c) = Key::create(Hive::Hkcu, &format!("{}\\command", sub)) else {
                ok = false;
                continue;
            };
            ok &= c.set("", &Value::sz(&format!("\"{}\" --track \"%1\"", exe)));
        } else if menu_enabled_at(base, class) {
            // Only an entry that points at a Wipely command is ever deleted.
            ok &= delete_tree(Hive::Hkcu, &sub);
        }
    }
    ok
}

fn menu_enabled_at(base: &str, class: &str) -> bool {
    Key::open(Hive::Hkcu, &format!("{}\\command", menu_sub(base, class))).and_then(|k| k.get_string("")).is_some_and(|c| c.contains("--track"))
}

pub fn menu_enabled(base: &str) -> bool {
    MENU_CLASSES.iter().all(|c| menu_enabled_at(base, c))
}

pub const MENU_BASE: &str = "Software\\Classes";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_menu_entry_is_per_user_and_removable() {
        let base = format!("Software\\WipelyMenuTest-{}", std::process::id());
        assert!(!menu_enabled(&base));
        assert!(set_menu(&base, true, "C:\\Tools\\Wipely.exe", "Install with Wipely tracking"));
        assert!(menu_enabled(&base));
        let c = Key::open(Hive::Hkcu, &format!("{}\\exefile\\shell\\WipelyTrack\\command", base)).unwrap().get_string("").unwrap();
        assert_eq!(c, "\"C:\\Tools\\Wipely.exe\" --track \"%1\"");
        assert!(Key::open(Hive::Hklm, &format!("{}\\exefile", base)).is_none(), "nothing is written below HKLM");
        // A foreign entry with the same key name is not deleted.
        Key::create(Hive::Hkcu, &format!("{}\\Msi.Package\\shell\\WipelyTrack\\command", base)).unwrap().set("", &Value::sz("notepad.exe"));
        assert!(set_menu(&base, false, "", ""));
        assert!(key_exists(Hive::Hkcu, &format!("{}\\Msi.Package\\shell\\WipelyTrack", base)), "not ours: kept");
        assert!(!key_exists(Hive::Hkcu, &format!("{}\\exefile\\shell\\WipelyTrack", base)));
        delete_tree(Hive::Hkcu, &base);
    }

    #[test]
    fn a_child_process_is_followed_until_it_ends() {
        // Other tests of this process start children too, so the check is about this child only.
        let mut w = Watcher::new(std::process::id());
        let mut c = std::process::Command::new("cmd").args(["/C", "ping -n 3 127.0.0.1 >nul"]).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let p = w.poll();
        assert!(p.seen && w.is_alive(c.id()), "{:?}", p);
        let _ = c.wait();
        std::thread::sleep(std::time::Duration::from_millis(300));
        w.poll();
        assert!(!w.is_alive(c.id()));
    }
}
