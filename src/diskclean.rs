//! The two cleaners that use Windows' own APIs instead of deleting files by hand: the Recycle Bin
//! (`SHQueryRecycleBinW` / `SHEmptyRecycleBinW`) and the official Disk Cleanup handlers
//! (`IEmptyVolumeCache` / `IEmptyVolumeCache2`, registered under `...\Explorer\VolumeCaches`).
//!
//! Analysis only ever asks for sizes and descriptions. Emptying and purging are separate functions that nothing
//! in the analysis path calls, and that refuse to run inside unit tests.

use crate::cleaner::{CleanResult, HANDLER_ALLOWLIST};
use crate::util::*;
use serde::{Deserialize, Serialize};

// ───────────────────────── Recycle Bin ─────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct DriveBin {
    pub drive: String,
    pub size: u64,
    pub items: u64,
}

/// Fixed drives such as `C:\`.
pub fn fixed_drives() -> Vec<String> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    let mask = unsafe { GetLogicalDrives() };
    let mut v = Vec::new();
    for i in 0..26u32 {
        if mask & (1 << i) != 0 {
            let root = format!("{}:\\", (b'A' + i as u8) as char);
            if unsafe { GetDriveTypeW(wide(&root).as_ptr()) } == 3 {
                v.push(root);
            }
        }
    }
    v
}

/// Size and item count of the Recycle Bin on every fixed drive. Read-only.
pub fn recycle_query() -> Vec<DriveBin> {
    use windows_sys::Win32::UI::Shell::{SHQUERYRBINFO, SHQueryRecycleBinW};
    fixed_drives()
        .into_iter()
        .map(|d| {
            let mut info: SHQUERYRBINFO = unsafe { std::mem::zeroed() };
            info.cbSize = std::mem::size_of::<SHQUERYRBINFO>() as u32;
            let hr = unsafe { SHQueryRecycleBinW(wide(&d).as_ptr(), &mut info) };
            if hr == 0 { DriveBin { drive: d, size: info.i64Size.max(0) as u64, items: info.i64NumItems.max(0) as u64 } } else { DriveBin { drive: d, size: 0, items: 0 } }
        })
        .collect()
}

/// Empties the Recycle Bin of every fixed drive that has something in it. Permanent.
pub fn recycle_empty(dry_run: bool) -> Result<CleanResult, String> {
    if cfg!(test) {
        return Err("the Recycle Bin is never emptied from unit tests".into());
    }
    {
        use windows_sys::Win32::UI::Shell::SHEmptyRecycleBinW;
        let mut res = CleanResult { category: "recycle".into(), dry_run, ..Default::default() };
        for b in recycle_query() {
            if b.items == 0 {
                continue;
            }
            if dry_run {
                res.deleted += b.items;
                res.freed += b.size;
                continue;
            }
            // SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND
            let hr = unsafe { SHEmptyRecycleBinW(std::ptr::null_mut(), wide(&b.drive).as_ptr(), 1 | 2 | 4) };
            if hr == 0 {
                res.deleted += b.items;
                res.freed += b.size;
            } else {
                res.errors += 1;
                res.notes.push(format!("{} could not be emptied (0x{:08x})", b.drive, hr as u32));
            }
        }
        crate::log::info(&format!("cleaner{}: recycle -> {} items, {} freed, {} errors", if dry_run { " (dry run)" } else { "" }, res.deleted, human_size(res.freed), res.errors));
        Ok(res)
    }
}

// ───────────────────────── Disk Cleanup handlers ─────────────────────────

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct HandlerInfo {
    /// The registry key name under `VolumeCaches`.
    pub key: String,
    /// The handler's own display name and description (as Windows shows them in Disk Cleanup).
    pub name: String,
    pub desc: String,
    pub size: u64,
    /// The handler answered. False: it needs administrator permission or is not usable here.
    pub ok: bool,
    pub note: String,
}

const VOLUME_CACHES: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VolumeCaches";

/// The allow-listed handlers that exist on this PC.
pub fn handler_keys() -> Vec<String> {
    use windows_sys::Win32::System::Registry::*;
    let mut found = Vec::new();
    unsafe {
        let mut root: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(VOLUME_CACHES).as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut root) != 0 {
            return found;
        }
        let mut i = 0;
        loop {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            let r = RegEnumKeyExW(root, i, name.as_mut_ptr(), &mut len, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
            if r != 0 {
                break;
            }
            let n = from_wide(&name[..len as usize]);
            if let Some(k) = HANDLER_ALLOWLIST.iter().find(|a| a.eq_ignore_ascii_case(&n)) {
                found.push(k.to_string());
            }
            i += 1;
        }
        RegCloseKey(root);
    }
    found
}

mod com {
    use super::*;
    use windows::Win32::System::Com::*;
    use windows::Win32::UI::LegacyWindowsEnvironmentFeatures::*;
    use windows::core::{GUID, Interface, PCWSTR, PWSTR, Result as WResult, implement};

    #[implement(IEmptyVolumeCacheCallBack)]
    struct Callback;

    impl IEmptyVolumeCacheCallBack_Impl for Callback_Impl {
        fn ScanProgress(&self, _used: u64, _flags: u32, _status: &PCWSTR) -> WResult<()> {
            Ok(())
        }
        fn PurgeProgress(&self, _freed: u64, _to_free: u64, _flags: u32, _status: &PCWSTR) -> WResult<()> {
            Ok(())
        }
    }

    struct ComGuard;
    impl ComGuard {
        fn new() -> ComGuard {
            unsafe {
                let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            }
            ComGuard
        }
    }
    impl Drop for ComGuard {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }

    fn take(p: PWSTR) -> String {
        if p.is_null() {
            return String::new();
        }
        let s = unsafe { p.to_string().unwrap_or_default() };
        unsafe { CoTaskMemFree(Some(p.0 as *const _)) };
        s
    }

    struct Opened {
        key: windows_sys::Win32::System::Registry::HKEY,
        clsid: GUID,
    }

    fn open(key_name: &str) -> Result<Opened, String> {
        use windows_sys::Win32::System::Registry::*;
        unsafe {
            let path = format!("{}\\{}", VOLUME_CACHES, key_name);
            let mut key: HKEY = std::ptr::null_mut();
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(&path).as_ptr(), 0, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &mut key) != 0 && RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(&path).as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut key) != 0 {
                return Err("the handler is not registered".into());
            }
            let mut buf = [0u16; 128];
            let mut len = (buf.len() * 2) as u32;
            let mut ty = 0u32;
            if RegQueryValueExW(key, std::ptr::null(), std::ptr::null_mut(), &mut ty, buf.as_mut_ptr() as *mut u8, &mut len) != 0 {
                RegCloseKey(key);
                return Err("the handler has no class id".into());
            }
            let s = from_wide(&buf);
            let clsid = GUID::try_from(s.trim_matches(|c| c == '{' || c == '}')).map_err(|_| "bad class id".to_string())?;
            Ok(Opened { key, clsid })
        }
    }

    pub struct Loaded {
        cache: IEmptyVolumeCache,
        cb: IEmptyVolumeCacheCallBack,
        o: Opened,
        pub name: String,
        pub desc: String,
        _com: ComGuard,
    }

    impl Drop for Loaded {
        fn drop(&mut self) {
            unsafe { windows_sys::Win32::System::Registry::RegCloseKey(self.o.key) };
        }
    }

    pub fn load(key_name: &str) -> Result<Loaded, String> {
        let com = ComGuard::new();
        let o = open(key_name)?;
        unsafe {
            let cache: IEmptyVolumeCache = CoCreateInstance(&o.clsid, None, CLSCTX_INPROC_SERVER).map_err(|e| format!("cannot start the handler: {}", e))?;
            let cb: IEmptyVolumeCacheCallBack = Callback.into();
            let vol = wide(&format!("{}\\", std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into())));
            let (mut name, mut desc, mut btn) = (PWSTR::null(), PWSTR::null(), PWSTR::null());
            let mut flags = EMPTY_VOLUME_CACHE_FLAGS(0);
            let hk = windows::Win32::System::Registry::HKEY(o.key);
            let r = match cache.cast::<IEmptyVolumeCache2>() {
                Ok(c2) => c2.InitializeEx(hk, PCWSTR(vol.as_ptr()), PCWSTR(wide(key_name).as_ptr()), &mut name, &mut desc, &mut btn, &mut flags),
                Err(_) => cache.Initialize(hk, PCWSTR(vol.as_ptr()), &mut name, &mut desc, &mut flags),
            };
            let (n, d, _b) = (take(name), take(desc), take(btn));
            r.map_err(|e| format!("{}", e))?;
            Ok(Loaded { cache, cb, o, name: n, desc: d, _com: com })
        }
    }

    impl Loaded {
        pub fn space_used(&self) -> Result<u64, String> {
            let mut used = 0u64;
            unsafe { self.cache.GetSpaceUsed(&mut used, &self.cb).map_err(|e| e.to_string())? };
            Ok(used)
        }

        pub fn purge(&self) -> Result<(), String> {
            unsafe { self.cache.Purge(u64::MAX, &self.cb).map_err(|e| e.to_string())? };
            unsafe {
                let _ = self.cache.Deactivate();
            }
            Ok(())
        }
    }
}

/// Asks one handler for its description and size. Read-only (`Initialize` and `GetSpaceUsed`).
pub fn handler_info(key: &str) -> HandlerInfo {
    let mut info = HandlerInfo { key: key.to_string(), name: key.to_string(), ..Default::default() };
    match com::load(key) {
        Ok(h) => {
            if !h.name.is_empty() {
                info.name = h.name.clone();
            }
            info.desc = h.desc.clone();
            match h.space_used() {
                Ok(s) => {
                    info.size = s;
                    info.ok = true;
                }
                Err(e) => info.note = e,
            }
        }
        Err(e) => info.note = e,
    }
    info
}

/// All available handlers, each asked on its own thread (some take a while). A handler that does not answer
/// within `timeout_secs` is listed without a size.
pub fn handlers_list(timeout_secs: u64) -> Vec<HandlerInfo> {
    let keys = handler_keys();
    let (tx, rx) = std::sync::mpsc::channel();
    for k in &keys {
        let (tx, k) = (tx.clone(), k.clone());
        std::thread::spawn(move || {
            let _ = tx.send(handler_info(&k));
        });
    }
    drop(tx);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    let mut got: Vec<HandlerInfo> = Vec::new();
    while got.len() < keys.len() {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match rx.recv_timeout(left) {
            Ok(i) => got.push(i),
            Err(_) => break,
        }
    }
    for k in &keys {
        if !got.iter().any(|g| &g.key == k) {
            got.push(HandlerInfo { key: k.clone(), name: k.clone(), note: "timeout".into(), ..Default::default() });
        }
    }
    got.sort_by_key(|g| HANDLER_ALLOWLIST.iter().position(|a| *a == g.key).unwrap_or(99));
    got
}

/// Runs the chosen handlers (only allow-listed names). Needs administrator permission.
pub fn handlers_purge(keys: &[String], dry_run: bool) -> Result<CleanResult, String> {
    if cfg!(test) {
        return Err("Disk Cleanup handlers are never purged from unit tests".into());
    }
    {
        let mut res = CleanResult { category: "handlers".into(), dry_run, ..Default::default() };
        for k in keys {
            if !HANDLER_ALLOWLIST.contains(&k.as_str()) {
                return Err(format!("{} is not an allowed handler", k));
            }
        }
        for k in keys {
            let k2 = k.clone();
            let work = std::thread::spawn(move || -> Result<(u64, String), String> {
                let h = com::load(&k2)?;
                let used = h.space_used().unwrap_or(0);
                let name = if h.name.is_empty() { k2.clone() } else { h.name.clone() };
                if !dry_run {
                    h.purge()?;
                }
                Ok((used, name))
            });
            match work.join() {
                Ok(Ok((used, name))) => {
                    res.deleted += 1;
                    res.freed += used;
                    res.notes.push(format!("{}: {}", name, human_size(used)));
                }
                Ok(Err(e)) => {
                    res.errors += 1;
                    res.notes.push(format!("{}: {}", k, e));
                }
                Err(_) => {
                    res.errors += 1;
                    res.notes.push(format!("{}: the handler crashed", k));
                }
            }
        }
        crate::log::info(&format!("cleaner{}: handlers -> {} ran, {} freed, {} errors", if dry_run { " (dry run)" } else { "" }, res.deleted, human_size(res.freed), res.errors));
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_allow_listed_handlers_exist_in_the_list() {
        for k in handler_keys() {
            assert!(HANDLER_ALLOWLIST.contains(&k.as_str()));
        }
        assert!(HANDLER_ALLOWLIST.iter().all(|k| !k.to_lowercase().contains("defender") && !k.to_lowercase().contains("shadow")));
    }

    #[test]
    fn emptying_and_purging_are_blocked_in_tests() {
        assert!(recycle_empty(false).is_err());
        assert!(handlers_purge(&["Update Cleanup".to_string()], false).is_err());
    }

    #[test]
    fn query_works_without_changing_anything() {
        // Read-only: sizes of the Recycle Bin per drive.
        let q = recycle_query();
        assert_eq!(q.len(), fixed_drives().len());
    }
}
