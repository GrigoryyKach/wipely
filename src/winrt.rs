//! COM and WinRT helpers: Store (MSIX) packages through `PackageManager`, and `.lnk` target resolution.

use crate::programs::{Arch, Program, Source};
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, IPersistFile, STGM_READ};
use windows::Win32::Storage::FileSystem::WIN32_FIND_DATAW;
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::core::{HSTRING, Interface, PCWSTR};

fn init_com() {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
    }
}

/// The target path of a `.lnk` file, or `None` when it cannot be read or points at no file system path.
pub fn resolve_lnk(path: &str) -> Option<String> {
    init_com();
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let pf: IPersistFile = link.cast().ok()?;
        let w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        pf.Load(PCWSTR(w.as_ptr()), STGM_READ).ok()?;
        let mut buf = [0u16; 1024];
        let mut fd = WIN32_FIND_DATAW::default();
        // Flag 4 = SLGP_RAWPATH: do not expand or search, keep the stored path.
        link.GetPath(&mut buf, &mut fd, 4).ok()?;
        let s = crate::util::from_wide(&buf);
        if s.is_empty() { None } else { Some(s) }
    }
}

/// Store apps installed for the current user. Frameworks, resource packages and system packages are skipped.
pub fn list_store() -> Vec<Program> {
    init_com();
    let mut out = Vec::new();
    let Ok(pm) = windows::Management::Deployment::PackageManager::new() else { return out };
    let Ok(pkgs) = pm.FindPackagesByUserSecurityId(&HSTRING::new()) else { return out };
    for p in pkgs {
        let skip = p.IsFramework().unwrap_or(true) || p.IsResourcePackage().unwrap_or(true) || p.IsBundle().unwrap_or(false);
        if skip {
            continue;
        }
        let Ok(id) = p.Id() else { continue };
        let family = id.Name().map(|s| s.to_string()).unwrap_or_default();
        let full = id.FullName().map(|s| s.to_string()).unwrap_or_default();
        if full.is_empty() {
            continue;
        }
        let system = matches!(p.SignatureKind(), Ok(windows::ApplicationModel::PackageSignatureKind::System));
        let name = p.DisplayName().map(|s| s.to_string()).ok().filter(|s| !s.is_empty()).unwrap_or_else(|| family.clone());
        let publisher = p.PublisherDisplayName().map(|s| s.to_string()).unwrap_or_default();
        let v = id.Version().ok();
        let version = v.map(|v| format!("{}.{}.{}.{}", v.Major, v.Minor, v.Build, v.Revision)).unwrap_or_default();
        let loc = p.InstalledPath().ok().map(|s| s.to_string()).filter(|s| !s.is_empty());
        let nonremovable = p.SignatureKind().map(|k| k == windows::ApplicationModel::PackageSignatureKind::System).unwrap_or(false);
        out.push(Program {
            id: format!("store:{}", full),
            name,
            publisher,
            version,
            install_date: String::new(),
            size_kb: None,
            install_location: loc,
            display_icon: None,
            uninstall_string: None,
            quiet_uninstall_string: None,
            source: Source::Store,
            arch: Arch::Unknown,
            per_user: true,
            key_path: None,
            product_code: None,
            system_component: system,
            is_update: false,
            url: None,
            all_values: vec![("PackageFullName".into(), full.clone()), ("PackageName".into(), family)],
            store_full_name: Some(full),
            removable: !nonremovable,
        });
    }
    out
}

/// Removes a Store package for the current user through `PackageManager.RemovePackageAsync`.
pub fn remove_store_package(full_name: &str) -> Result<(), String> {
    init_com();
    let pm = windows::Management::Deployment::PackageManager::new().map_err(|e| e.to_string())?;
    let op = pm.RemovePackageAsync(&HSTRING::from(full_name)).map_err(|e| e.to_string())?;
    let res = op.join().map_err(|e| e.to_string())?;
    match res.ExtendedErrorCode() {
        Ok(code) if code.is_ok() => Ok(()),
        Ok(code) => Err(format!("{} ({})", res.ErrorText().map(|s| s.to_string()).unwrap_or_default(), code)),
        Err(e) => Err(e.to_string()),
    }
}
