//! Handle-based file operations for the elevated side. The rule is the one `cleaner::delete_one` follows: a path is
//! never trusted after it was checked. The object is opened once, without following links; the handle is compared with
//! the location resolved beforehand; and the move, copy, delete or security change then acts on that handle.
//!
//! * a parent folder swapped for a junction before the open makes the final path differ, so the operation is refused;
//! * a swap after the open changes nothing, because the handle still points at the original object;
//! * a destination is addressed through an open, verified directory handle (`RootDirectory`), never by a full path.

use crate::cleaner::{delete_by_handle, final_path};
use crate::protect;
use std::ffi::OsStr;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;

const DELETE: u32 = 0x0001_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
const FILE_ADD_FILE: u32 = 0x2;
const FILE_ADD_SUBDIRECTORY: u32 = 0x4;
const FILE_WRITE_DATA: u32 = 0x2;
const GENERIC_READ: u32 = 0x8000_0000;
const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const BACKUP_SEMANTICS: u32 = 0x0200_0000;
const REPARSE: u32 = 0x400;
const DIRECTORY: u32 = 0x10;

#[derive(Debug)]
pub enum FsErr {
    /// The check failed: a link, a different location, a protected place. Nothing was changed.
    Refused(String),
    /// The two paths are on different volumes: a move needs a copy and a delete.
    CrossVolume,
    Io(std::io::Error),
}

impl FsErr {
    pub fn text(&self) -> String {
        match self {
            FsErr::Refused(s) => s.clone(),
            FsErr::CrossVolume => "different volumes".into(),
            FsErr::Io(e) => e.to_string(),
        }
    }
}

impl From<std::io::Error> for FsErr {
    fn from(e: std::io::Error) -> Self {
        if e.raw_os_error() == Some(17) { FsErr::CrossVolume } else { FsErr::Io(e) }
    }
}

#[cfg(test)]
thread_local! {
    /// Test hook: called with a stage name ("before_open", "after_open") to simulate a swap at that moment.
    static HOOK: std::cell::RefCell<Option<Box<dyn Fn(&str)>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub fn set_hook(f: Option<Box<dyn Fn(&str)>>) {
    HOOK.with(|h| *h.borrow_mut() = f);
}

fn hook(_stage: &str) {
    #[cfg(test)]
    HOOK.with(|h| {
        if let Some(f) = h.borrow().as_ref() {
            f(_stage);
        }
    });
}

/// The real location of an existing folder (links, 8.3 names and case resolved), normalised like `final_path`.
pub fn resolve(p: &Path) -> Option<String> {
    let c = std::fs::canonicalize(p).ok()?;
    protect::norm_lower(&c.to_string_lossy())
}

/// Where `p` must resolve to: its parent resolved now, plus its own name.
pub fn expected_for(p: &Path) -> Option<String> {
    let name = p.file_name()?;
    let root = resolve(p.parent()?)?;
    Some(join_expected(&root, &name.to_string_lossy()))
}

/// Joins a relative path (as the manifest stores it) to an expected location.
pub fn join_expected(base: &str, rel: &str) -> String {
    if rel.is_empty() {
        base.to_string()
    } else {
        format!("{}\\{}", base.trim_end_matches('\\'), rel.replace('/', "\\").to_lowercase())
    }
}

fn open(p: &Path, access: u32, share: u32, dir: bool) -> std::io::Result<File> {
    std::fs::OpenOptions::new().access_mode(access).share_mode(share).custom_flags(OPEN_REPARSE_POINT | if dir { BACKUP_SEMANTICS } else { 0 }).open(p)
}

/// The open object must not be a link, must be of the expected sort and must be exactly where it was expected.
fn verify(f: &File, expected: &str, want_dir: bool) -> Result<(), FsErr> {
    let md = f.metadata()?;
    let a = md.file_attributes();
    if a & REPARSE != 0 {
        return Err(FsErr::Refused("it is a link; links are never followed or removed".into()));
    }
    if (a & DIRECTORY != 0) != want_dir {
        return Err(FsErr::Refused("it changed from a file to a folder or back".into()));
    }
    let fp = final_path(f).ok_or_else(|| FsErr::Refused("cannot resolve where it is".into()))?;
    if fp != expected {
        return Err(FsErr::Refused("it is somewhere else than expected (a link in the path was changed)".into()));
    }
    Ok(())
}

/// The protection list applied to a resolved location (callers do this for every user-side path they act on).
pub fn check_protected(resolved: &str) -> Result<(), FsErr> {
    protect::check_path(resolved).map_err(|e| FsErr::Refused(format!("protected: {}", e)))
}

// The Win32 `SetFileInformationByHandle` refuses a `RootDirectory` in the rename information (error 87); the native
// call takes it. It is a plain static import, used for this one purpose: renaming an open object into an open folder.
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtSetInformationFile(file: *mut core::ffi::c_void, iosb: *mut windows_sys::Win32::System::IO::IO_STATUS_BLOCK, info: *const core::ffi::c_void, len: u32, class: i32) -> i32;
}

#[repr(C)]
struct RenameInfo {
    replace: u32,
    root: *mut core::ffi::c_void,
    name_len: u32,
    name: [u16; 1],
}

fn rename_by_handle(src: &File, dir: &File, name: &OsStr, replace: bool) -> std::io::Result<()> {
    const FILE_RENAME_INFORMATION_CLASS: i32 = 10;
    let name16: Vec<u16> = name.encode_wide().collect();
    let total = std::mem::size_of::<RenameInfo>() + name16.len() * 2;
    let mut buf = vec![0u64; total.div_ceil(8)];
    unsafe {
        let p = buf.as_mut_ptr() as *mut RenameInfo;
        (*p).replace = replace as u32;
        (*p).root = dir.as_raw_handle() as _;
        (*p).name_len = (name16.len() * 2) as u32;
        let dst = std::ptr::addr_of_mut!((*p).name) as *mut u16;
        std::ptr::copy_nonoverlapping(name16.as_ptr(), dst, name16.len());
        let mut iosb: windows_sys::Win32::System::IO::IO_STATUS_BLOCK = std::mem::zeroed();
        let st = NtSetInformationFile(src.as_raw_handle() as _, &mut iosb, p as *const _, total as u32, FILE_RENAME_INFORMATION_CLASS);
        if st < 0 {
            return Err(std::io::Error::from_raw_os_error(nt_to_win32(st)));
        }
    }
    Ok(())
}

/// The few statuses that matter here, mapped to the Win32 codes the rest of the code looks at.
fn nt_to_win32(st: i32) -> i32 {
    match st as u32 {
        0xC000_0043 => 32,  // sharing violation
        0xC000_0022 => 5,   // access denied
        0xC000_00D4 => 17,  // not the same device
        0xC000_0035 | 0xC000_0101 => 183, // name collision, directory not empty -> treated as "exists"
        0xC000_0034 | 0xC000_003A => 2,
        0xC000_0056 => 5,   // delete pending
        _ => 87,
    }
}

/// Moves `src` (expected at `src_expected`) into the folder `dest_dir` (expected at `dest_expected`) under `name`.
/// A file that another program holds open without sharing is not moved: the open fails with a sharing violation.
pub fn move_into(src: &Path, src_expected: &str, dest_dir: &Path, dest_expected: &str, name: &OsStr, replace: bool) -> Result<(), FsErr> {
    let is_dir = std::fs::symlink_metadata(src).map(|m| m.file_attributes() & DIRECTORY != 0).unwrap_or(false);
    hook("before_open");
    let f = open(src, DELETE | FILE_READ_ATTRIBUTES, if is_dir { 7 } else { 0 }, is_dir)?;
    verify(&f, src_expected, is_dir)?;
    let d = open(dest_dir, FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_READ_ATTRIBUTES, 7, true)?;
    verify(&d, dest_expected, true)?;
    hook("after_open");
    rename_by_handle(&f, &d, name, replace)?;
    Ok(())
}

/// Copies one file through an open handle: the source must be where it was expected, then its content is read from
/// that handle. Times and the usual attributes are carried over.
pub fn copy_checked(src: &Path, src_expected: &str, dst: &Path) -> Result<(), FsErr> {
    use std::fs::FileTimes;
    use std::os::windows::fs::FileTimesExt;
    hook("before_open");
    let mut f = open(src, GENERIC_READ | FILE_READ_ATTRIBUTES, 7, false)?;
    verify(&f, src_expected, false)?;
    let md = f.metadata()?;
    let mut out = File::create(dst)?;
    std::io::copy(&mut f, &mut out)?;
    let mut t = FileTimes::new();
    if let Ok(m) = md.modified() {
        t = t.set_modified(m);
    }
    if let Ok(a) = md.accessed() {
        t = t.set_accessed(a);
    }
    if let Ok(c) = md.created() {
        t = t.set_created(c);
    }
    let _ = out.set_times(t);
    drop(out);
    let a = md.file_attributes() & 0x27; // read-only, hidden, system, archive
    if a != 0 {
        let w = crate::util::wide_path(dst);
        unsafe {
            windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(w.as_ptr(), a);
        }
    }
    Ok(())
}

/// Deletes a file or an empty folder through a verified handle. A file in use makes the open fail (`Io`).
pub fn delete_checked(p: &Path, expected: &str, is_dir: bool) -> Result<(), FsErr> {
    hook("before_open");
    let f = open(p, DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES, if is_dir { 7 } else { 0 }, is_dir)?;
    verify(&f, expected, is_dir)?;
    let attrs = f.metadata()?.file_attributes();
    delete_by_handle(&f, attrs)?;
    Ok(())
}

/// Writes a file into a user-writable folder: it is created (or opened) without following a link, then checked
/// against the expected location before anything is written. A file created in the wrong place is removed again.
pub fn write_checked(src: &Path, dst: &Path, dst_expected: &str) -> Result<(), FsErr> {
    hook("before_open");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).access_mode(FILE_WRITE_DATA | DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES).share_mode(0).custom_flags(OPEN_REPARSE_POINT);
    let mut created = true;
    let f = match o.clone().create_new(true).open(dst) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            created = false;
            o.open(dst)?
        }
        Err(e) => return Err(e.into()),
    };
    if let Err(e) = verify(&f, dst_expected, false) {
        if created {
            let a = f.metadata().map(|m| m.file_attributes()).unwrap_or(0);
            let _ = delete_by_handle(&f, a);
        }
        return Err(e);
    }
    let mut f = f;
    f.set_len(0)?;
    let mut input = File::open(src)?;
    std::io::copy(&mut input, &mut f)?;
    Ok(())
}

/// A folder must exist exactly where it is expected (no link in between).
pub fn check_dir(p: &Path, expected: &str) -> Result<(), FsErr> {
    let f = open(p, FILE_READ_ATTRIBUTES, 7, true)?;
    verify(&f, expected, true)
}

/// Applies a saved DACL to an object through a verified handle (the path is not used to write anything).
pub fn set_dacl_checked(p: &Path, expected: &str, sddl: &str) -> Result<(), FsErr> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SE_FILE_OBJECT, SetSecurityInfo};
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl};
    let is_dir = std::fs::symlink_metadata(p).map(|m| m.file_attributes() & DIRECTORY != 0).unwrap_or(false);
    let f = open(p, WRITE_DAC | FILE_READ_ATTRIBUTES, 7, is_dir)?;
    verify(&f, expected, is_dir)?;
    unsafe {
        let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
        let w = crate::util::wide(sddl);
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), 1, &mut sd, std::ptr::null_mut()) == 0 || sd.is_null() {
            return Err(FsErr::Io(std::io::Error::last_os_error()));
        }
        let mut present = 0i32;
        let mut dacl: *mut windows_sys::Win32::Security::ACL = std::ptr::null_mut();
        let mut defaulted = 0i32;
        let ok = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted);
        let mut res = Ok(());
        if ok != 0 && present != 0 {
            let r = SetSecurityInfo(f.as_raw_handle() as _, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), dacl, std::ptr::null_mut());
            if r != 0 {
                res = Err(FsErr::Io(std::io::Error::from_raw_os_error(r as i32)));
            }
        }
        LocalFree(sd as _);
        res
    }
}
