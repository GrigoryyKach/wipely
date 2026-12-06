//! A dummy application for the Wipely test bed. It does nothing by default.
//!
//!   WipelyTestApp.exe                       exits at once
//!   WipelyTestApp.exe --first-run V A       writes %APPDATA%\V\A\settings.ini and HKCU\Software\V\A\FirstRun
//!   WipelyTestApp.exe --service NAME        runs as a Windows service that only waits to be stopped
//!   WipelyTestApp.exe --task                what a scheduled task would run; exits at once

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use windows_sys::Win32::System::Services::*;

static STOP: AtomicBool = AtomicBool::new(false);
static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn set_state(state: u32) {
    let h = STATUS_HANDLE.load(Ordering::SeqCst) as SERVICE_STATUS_HANDLE;
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP } else { 0 },
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 3000,
    };
    unsafe {
        SetServiceStatus(h, &st);
    }
}

unsafe extern "system" fn handler(ctrl: u32) {
    if ctrl == SERVICE_CONTROL_STOP {
        set_state(SERVICE_STOP_PENDING);
        STOP.store(true, Ordering::SeqCst);
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    unsafe {
        let name = wide("");
        let h = RegisterServiceCtrlHandlerW(name.as_ptr(), Some(handler));
        STATUS_HANDLE.store(h as isize, Ordering::SeqCst);
    }
    set_state(SERVICE_RUNNING);
    while !STOP.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    set_state(SERVICE_STOPPED);
}

fn first_run(vendor: &str, app: &str) {
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let dir = std::path::Path::new(&appdata).join(vendor).join(app);
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("settings.ini"), format!("[{}]\nfirst_run=1\ntheme=dark\n", app));
        let _ = std::fs::write(dir.join("history.dat"), vec![42u8; 2048]);
    }
    // HKCU\Software\<Vendor>\<App>\FirstRun = 1 (REG_DWORD)
    use windows_sys::Win32::System::Registry::*;
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        let path = wide(&format!("Software\\{}\\{}", vendor, app));
        if RegCreateKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, std::ptr::null(), 0, KEY_WRITE, std::ptr::null(), &mut key, std::ptr::null_mut()) == 0 {
            let v: u32 = 1;
            RegSetValueExW(key, wide("FirstRun").as_ptr(), 0, REG_DWORD, &v as *const u32 as *const u8, 4);
            RegCloseKey(key);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("--first-run") if args.len() >= 3 => first_run(&args[1], &args[2]),
        Some("--service") => unsafe {
            let name = wide(args.get(1).map(|s| s.as_str()).unwrap_or("WipelyTestSvc"));
            let table = [SERVICE_TABLE_ENTRYW { lpServiceName: name.as_ptr() as *mut u16, lpServiceProc: Some(service_main) }, SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None }];
            StartServiceCtrlDispatcherW(table.as_ptr());
        },
        _ => {}
    }
}
