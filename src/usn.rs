//! The NTFS change journal (USN journal): which files were created or changed since a saved position.
//! Parsing is separate from the I/O so it is tested with byte fixtures. A journal record carries no process id,
//! so it says what changed and when, never which program did it (the tracker says so honestly).

use crate::util::*;
use std::collections::HashMap;
use std::os::windows::io::AsRawHandle;

pub const REASON_DATA_OVERWRITE: u32 = 0x1;
pub const REASON_DATA_EXTEND: u32 = 0x2;
pub const REASON_DATA_TRUNCATION: u32 = 0x4;
pub const REASON_FILE_CREATE: u32 = 0x100;
pub const REASON_FILE_DELETE: u32 = 0x200;
pub const REASON_RENAME_NEW: u32 = 0x2000;
pub const REASON_CLOSE: u32 = 0x8000_0000;
pub const ATTR_DIRECTORY: u32 = 0x10;

const FSCTL_QUERY_USN_JOURNAL: u32 = 0x0009_00f4;
const FSCTL_READ_USN_JOURNAL: u32 = 0x0009_00bb;
const ERROR_JOURNAL_NOT_ACTIVE: i32 = 1179;
const ERROR_JOURNAL_DELETE_IN_PROGRESS: i32 = 1178;
const ERROR_JOURNAL_ENTRY_DELETED: i32 = 1181;

#[derive(Clone, Debug, PartialEq)]
pub struct UsnRecord {
    pub frn: u64,
    pub parent: u64,
    pub usn: i64,
    pub reason: u32,
    pub attrs: u32,
    pub name: String,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8).map(|x| u64::from_le_bytes(x.try_into().unwrap()))
}

/// Parses what FSCTL_READ_USN_JOURNAL returns: the next USN (8 bytes), then USN_RECORD_V2 entries.
/// Damaged or unknown records stop the walk instead of being guessed at.
pub fn parse_buffer(buf: &[u8]) -> (i64, Vec<UsnRecord>) {
    let next = u64_at(buf, 0).unwrap_or(0) as i64;
    let mut out = Vec::new();
    let mut off = 8usize;
    while off + 60 <= buf.len() {
        let len = u32_at(buf, off).unwrap_or(0) as usize;
        if len < 60 || off + len > buf.len() || len % 8 != 0 {
            break;
        }
        let rec = &buf[off..off + len];
        let major = u16_at(rec, 4).unwrap_or(0);
        if major == 2 {
            let name_len = u16_at(rec, 56).unwrap_or(0) as usize;
            let name_off = u16_at(rec, 58).unwrap_or(0) as usize;
            if name_off + name_len <= len && name_len % 2 == 0 {
                let units: Vec<u16> = rec[name_off..name_off + name_len].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                out.push(UsnRecord {
                    frn: u64_at(rec, 8).unwrap_or(0),
                    parent: u64_at(rec, 16).unwrap_or(0),
                    usn: u64_at(rec, 24).unwrap_or(0) as i64,
                    reason: u32_at(rec, 40).unwrap_or(0),
                    attrs: u32_at(rec, 52).unwrap_or(0),
                    name: String::from_utf16_lossy(&units),
                });
            }
        }
        off += len;
    }
    (next, out)
}

/// What happened to one file over the whole session.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Agg {
    pub parent: u64,
    pub name: String,
    pub reasons: u32,
    pub attrs: u32,
}

impl Agg {
    pub fn created(&self) -> bool {
        self.reasons & (REASON_FILE_CREATE | REASON_RENAME_NEW) != 0
    }
    pub fn deleted(&self) -> bool {
        self.reasons & REASON_FILE_DELETE != 0
    }
    pub fn changed(&self) -> bool {
        self.reasons & (REASON_DATA_OVERWRITE | REASON_DATA_EXTEND | REASON_DATA_TRUNCATION) != 0
    }
    pub fn is_dir(&self) -> bool {
        self.attrs & ATTR_DIRECTORY != 0
    }
}

/// Folds records into one entry per file (by file reference), newest name and attributes win.
#[derive(Default)]
pub struct Accumulator {
    pub files: HashMap<u64, Agg>,
}

impl Accumulator {
    pub fn feed(&mut self, r: &UsnRecord) {
        let a = self.files.entry(r.frn).or_default();
        a.reasons |= r.reason & !REASON_CLOSE;
        a.attrs = r.attrs;
        if r.reason & REASON_RENAME_NEW != 0 || r.reason & REASON_FILE_CREATE != 0 || a.name.is_empty() {
            a.name = r.name.clone();
            a.parent = r.parent;
        }
    }
}

#[derive(Debug)]
pub enum OpenError {
    /// The journal is switched off on this volume.
    NotActive,
    Other(String),
}

/// One fixed NTFS volume with an active journal and the position the session started at.
pub struct Volume {
    pub letter: char,
    file: std::fs::File,
    pub journal_id: u64,
    pub next: i64,
    pub start: i64,
}

pub fn fixed_ntfs_volumes() -> Vec<char> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW};
    let mut v = Vec::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let c = (b'A' + i as u8) as char;
        let root = wide(&format!("{}:\\", c));
        unsafe {
            if GetDriveTypeW(root.as_ptr()) != 3 {
                continue;
            }
            let mut fs = [0u16; 32];
            if GetVolumeInformationW(root.as_ptr(), std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), fs.as_mut_ptr(), 32) != 0 && from_wide(&fs).eq_ignore_ascii_case("NTFS") {
                v.push(c);
            }
        }
    }
    v
}

fn ioctl(f: &std::fs::File, code: u32, input: &[u8], out: &mut [u8]) -> Result<usize, i32> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    let mut got = 0u32;
    let ok = unsafe { DeviceIoControl(f.as_raw_handle() as _, code, if input.is_empty() { std::ptr::null() } else { input.as_ptr() as _ }, input.len() as u32, out.as_mut_ptr() as _, out.len() as u32, &mut got, std::ptr::null_mut()) };
    if ok == 0 { Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)) } else { Ok(got as usize) }
}

fn open_volume_handle(letter: char) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    // Query and read only; no write access to the volume.
    std::fs::OpenOptions::new().read(true).share_mode(7).custom_flags(0x0200_0000).open(format!("\\\\.\\{}:", letter))
}

impl Volume {
    pub fn open(letter: char) -> Result<Volume, OpenError> {
        let file = open_volume_handle(letter).map_err(|e| OpenError::Other(format!("cannot open the volume: {}", e)))?;
        let mut out = [0u8; 80];
        match ioctl(&file, FSCTL_QUERY_USN_JOURNAL, &[], &mut out) {
            Ok(n) if n >= 56 => {
                let journal_id = u64_at(&out, 0).unwrap();
                let next = u64_at(&out, 16).unwrap() as i64;
                Ok(Volume { letter, file, journal_id, next, start: next })
            }
            Ok(_) => Err(OpenError::Other("short answer from the journal".into())),
            Err(ERROR_JOURNAL_NOT_ACTIVE) | Err(ERROR_JOURNAL_DELETE_IN_PROGRESS) => Err(OpenError::NotActive),
            Err(e) => Err(OpenError::Other(format!("the journal cannot be queried (error {})", e))),
        }
    }

    /// Reads every record since the last call. `Err(true)` means the journal wrapped and records were lost.
    pub fn read_new(&mut self, acc: &mut Accumulator) -> Result<usize, bool> {
        let mut total = 0;
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let mut req = Vec::with_capacity(40);
            req.extend_from_slice(&self.next.to_le_bytes());
            req.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // every reason
            req.extend_from_slice(&0u32.to_le_bytes()); // not only on close
            req.extend_from_slice(&0u64.to_le_bytes()); // no waiting
            req.extend_from_slice(&0u64.to_le_bytes());
            req.extend_from_slice(&self.journal_id.to_le_bytes());
            match ioctl(&self.file, FSCTL_READ_USN_JOURNAL, &req, &mut buf) {
                Ok(n) if n >= 8 => {
                    let (next, recs) = parse_buffer(&buf[..n]);
                    total += recs.len();
                    for r in &recs {
                        acc.feed(r);
                    }
                    if next <= self.next || n <= 8 {
                        self.next = next.max(self.next);
                        return Ok(total);
                    }
                    self.next = next;
                }
                Ok(_) => return Ok(total),
                Err(ERROR_JOURNAL_ENTRY_DELETED) => return Err(true),
                Err(_) => return Err(false),
            }
        }
    }

    /// The current full path of a file reference, or None when the file is gone.
    pub fn path_of(&self, frn: u64) -> Option<String> {
        use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::*;
        unsafe {
            let mut d: FILE_ID_DESCRIPTOR = std::mem::zeroed();
            d.dwSize = std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32;
            d.Type = FileIdType;
            d.Anonymous.FileId = frn as i64;
            let h: HANDLE = OpenFileById(self.file.as_raw_handle() as _, &d, FILE_READ_ATTRIBUTES, 7, std::ptr::null(), FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 2048];
            let n = GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) as usize;
            windows_sys::Win32::Foundation::CloseHandle(h);
            if n == 0 || n > buf.len() {
                return None;
            }
            let s = String::from_utf16_lossy(&buf[..n]);
            Some(s.strip_prefix("\\\\?\\").unwrap_or(&s).to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn fixture_record(frn: u64, parent: u64, usn: i64, reason: u32, attrs: u32, name: &str) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = units.len() * 2;
        let len = (60 + name_bytes + 7) / 8 * 8;
        let mut r = vec![0u8; len];
        r[0..4].copy_from_slice(&(len as u32).to_le_bytes());
        r[4..6].copy_from_slice(&2u16.to_le_bytes());
        r[8..16].copy_from_slice(&frn.to_le_bytes());
        r[16..24].copy_from_slice(&parent.to_le_bytes());
        r[24..32].copy_from_slice(&usn.to_le_bytes());
        r[40..44].copy_from_slice(&reason.to_le_bytes());
        r[52..56].copy_from_slice(&attrs.to_le_bytes());
        r[56..58].copy_from_slice(&(name_bytes as u16).to_le_bytes());
        r[58..60].copy_from_slice(&60u16.to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            r[60 + i * 2..62 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        r
    }

    fn buffer(next: i64, recs: &[Vec<u8>]) -> Vec<u8> {
        let mut b = next.to_le_bytes().to_vec();
        for r in recs {
            b.extend_from_slice(r);
        }
        b
    }

    #[test]
    fn parses_records_from_bytes() {
        let b = buffer(900, &[fixture_record(10, 5, 100, REASON_FILE_CREATE, 0x20, "app.exe"), fixture_record(11, 5, 200, REASON_FILE_CREATE | REASON_CLOSE, ATTR_DIRECTORY, "Sünde")]);
        let (next, r) = parse_buffer(&b);
        assert_eq!(next, 900);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0], UsnRecord { frn: 10, parent: 5, usn: 100, reason: REASON_FILE_CREATE, attrs: 0x20, name: "app.exe".into() });
        assert_eq!(r[1].name, "Sünde");
        assert_eq!(r[1].attrs & ATTR_DIRECTORY, ATTR_DIRECTORY);
    }

    #[test]
    fn damaged_buffers_stop_cleanly() {
        let mut b = buffer(1, &[fixture_record(1, 2, 3, REASON_FILE_CREATE, 0, "a")]);
        b.truncate(b.len() - 4);
        assert!(parse_buffer(&b).1.is_empty(), "a cut record is dropped");
        assert_eq!(parse_buffer(&[]).0, 0);
        let mut bad = buffer(1, &[fixture_record(1, 2, 3, REASON_FILE_CREATE, 0, "abc")]);
        bad[8] = 4; // record length below the minimum
        assert!(parse_buffer(&bad).1.is_empty());
        let mut oddname = buffer(1, &[fixture_record(1, 2, 3, REASON_FILE_CREATE, 0, "abc")]);
        oddname[8 + 58] = 250; // name offset past the record
        assert!(parse_buffer(&oddname).1.is_empty());
        let mut v3 = buffer(1, &[fixture_record(1, 2, 3, REASON_FILE_CREATE, 0, "abc")]);
        v3[8 + 4] = 3; // a version this parser does not know
        assert!(parse_buffer(&v3).1.is_empty());
    }

    #[test]
    fn accumulates_per_file() {
        let b = buffer(
            9,
            &[
                fixture_record(7, 5, 1, REASON_FILE_CREATE, 0x20, "tmp1.dat"),
                fixture_record(7, 6, 2, REASON_RENAME_NEW, 0x20, "real.dll"),
                fixture_record(7, 6, 3, REASON_DATA_EXTEND | REASON_CLOSE, 0x20, "real.dll"),
                fixture_record(8, 5, 4, REASON_FILE_CREATE | REASON_FILE_DELETE, 0x20, "gone.tmp"),
                fixture_record(9, 5, 5, REASON_DATA_OVERWRITE, 0x20, "old.ini"),
            ],
        );
        let (_, recs) = parse_buffer(&b);
        let mut acc = Accumulator::default();
        recs.iter().for_each(|r| acc.feed(r));
        let a = &acc.files[&7];
        assert_eq!((a.name.as_str(), a.parent, a.created(), a.deleted(), a.changed()), ("real.dll", 6, true, false, true));
        assert!(acc.files[&8].deleted());
        let m = &acc.files[&9];
        assert!(!m.created() && m.changed(), "a data change alone is a modification");
    }
}
