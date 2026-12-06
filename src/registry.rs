//! A thin, typed wrapper over the Win32 registry API. Values keep their exact type and raw bytes so
//! that the `.reg` exporter can round-trip every type.

use crate::util::{from_wide, wide};
use windows_sys::Win32::System::Registry::*;

pub const ERROR_SUCCESS: u32 = 0;
pub const ERROR_NO_MORE_ITEMS: u32 = 259;
pub const ERROR_MORE_DATA: u32 = 234;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hive {
    Hklm,
    Hkcu,
}

impl Hive {
    pub fn handle(self) -> HKEY {
        match self {
            Hive::Hklm => HKEY_LOCAL_MACHINE,
            Hive::Hkcu => HKEY_CURRENT_USER,
        }
    }
    pub fn short(self) -> &'static str {
        match self {
            Hive::Hklm => "HKLM",
            Hive::Hkcu => "HKCU",
        }
    }
    pub fn long(self) -> &'static str {
        match self {
            Hive::Hklm => "HKEY_LOCAL_MACHINE",
            Hive::Hkcu => "HKEY_CURRENT_USER",
        }
    }
    pub fn parse(s: &str) -> Option<Hive> {
        match s.to_ascii_uppercase().as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => Some(Hive::Hklm),
            "HKCU" | "HKEY_CURRENT_USER" => Some(Hive::Hkcu),
            _ => None,
        }
    }
}

/// Splits `HKLM\SOFTWARE\X` into the hive and the sub-path (`SOFTWARE\X`).
pub fn split_key(full: &str) -> Option<(Hive, String)> {
    let full = full.trim_matches('\\');
    let (h, rest) = match full.split_once('\\') {
        Some((h, r)) => (h, r),
        None => (full, ""),
    };
    Some((Hive::parse(h)?, rest.to_string()))
}

pub fn join_key(hive: Hive, sub: &str) -> String {
    if sub.is_empty() { hive.short().to_string() } else { format!("{}\\{}", hive.short(), sub) }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Value {
    pub ty: u32,
    pub data: Vec<u8>,
}

pub const REG_NONE_T: u32 = 0;
pub const REG_SZ_T: u32 = 1;
pub const REG_EXPAND_SZ_T: u32 = 2;
pub const REG_BINARY_T: u32 = 3;
pub const REG_DWORD_T: u32 = 4;
pub const REG_MULTI_SZ_T: u32 = 7;
pub const REG_QWORD_T: u32 = 11;

impl Value {
    pub fn sz(s: &str) -> Value {
        let mut data = Vec::new();
        for c in s.encode_utf16().chain(std::iter::once(0)) {
            data.extend_from_slice(&c.to_le_bytes());
        }
        Value { ty: REG_SZ_T, data }
    }
    pub fn expand_sz(s: &str) -> Value {
        let mut v = Value::sz(s);
        v.ty = REG_EXPAND_SZ_T;
        v
    }
    pub fn dword(n: u32) -> Value {
        Value { ty: REG_DWORD_T, data: n.to_le_bytes().to_vec() }
    }
    pub fn qword(n: u64) -> Value {
        Value { ty: REG_QWORD_T, data: n.to_le_bytes().to_vec() }
    }
    pub fn binary(b: &[u8]) -> Value {
        Value { ty: REG_BINARY_T, data: b.to_vec() }
    }
    pub fn multi_sz(items: &[&str]) -> Value {
        let mut data = Vec::new();
        for it in items {
            for c in it.encode_utf16() {
                data.extend_from_slice(&c.to_le_bytes());
            }
            data.extend_from_slice(&[0, 0]);
        }
        data.extend_from_slice(&[0, 0]);
        Value { ty: REG_MULTI_SZ_T, data }
    }
    fn utf16(&self) -> Vec<u16> {
        self.data.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect()
    }
    /// String for SZ / EXPAND_SZ (expanded for the latter is up to the caller).
    pub fn as_string(&self) -> Option<String> {
        if self.ty == REG_SZ_T || self.ty == REG_EXPAND_SZ_T {
            Some(from_wide(&self.utf16()))
        } else {
            None
        }
    }
    pub fn as_dword(&self) -> Option<u32> {
        if self.ty == REG_DWORD_T && self.data.len() >= 4 {
            Some(u32::from_le_bytes([self.data[0], self.data[1], self.data[2], self.data[3]]))
        } else {
            None
        }
    }
    pub fn as_multi(&self) -> Option<Vec<String>> {
        if self.ty != REG_MULTI_SZ_T {
            return None;
        }
        // Entries may be empty strings (PendingFileRenameOperations pairs end in one); only the trailing ones are padding.
        let w = self.utf16();
        let mut out: Vec<String> = w.split(|c| *c == 0).map(String::from_utf16_lossy).collect();
        while out.last().is_some_and(|s| s.is_empty()) {
            out.pop();
        }
        Some(out)
    }
}

pub struct Key {
    h: HKEY,
}

impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.h);
        }
    }
}

impl Key {
    pub fn open(hive: Hive, sub: &str) -> Option<Key> {
        Self::open_sam(hive, sub, KEY_READ)
    }
    pub fn open_sam(hive: Hive, sub: &str, sam: u32) -> Option<Key> {
        let mut h: HKEY = std::ptr::null_mut();
        let r = unsafe { RegOpenKeyExW(hive.handle(), wide(sub).as_ptr(), 0, sam, &mut h) };
        if r == 0 { Some(Key { h }) } else { None }
    }
    pub fn open_write(hive: Hive, sub: &str) -> Option<Key> {
        Self::open_sam(hive, sub, KEY_READ | KEY_WRITE)
    }
    pub fn create(hive: Hive, sub: &str) -> Option<Key> {
        let mut h: HKEY = std::ptr::null_mut();
        let r = unsafe {
            RegCreateKeyExW(
                hive.handle(),
                wide(sub).as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_READ | KEY_WRITE,
                std::ptr::null(),
                &mut h,
                std::ptr::null_mut(),
            )
        };
        if r == 0 { Some(Key { h }) } else { None }
    }

    pub fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0u32;
        loop {
            let mut buf = vec![0u16; 512];
            let mut len = buf.len() as u32;
            let r = unsafe {
                RegEnumKeyExW(
                    self.h,
                    i,
                    buf.as_mut_ptr(),
                    &mut len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if r == ERROR_NO_MORE_ITEMS {
                break;
            }
            if r == 0 {
                out.push(String::from_utf16_lossy(&buf[..len as usize]));
            }
            i += 1;
            if i > 200_000 {
                break;
            }
        }
        out
    }

    pub fn value_names(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0u32;
        loop {
            let mut buf = vec![0u16; 16384];
            let mut len = buf.len() as u32;
            let r = unsafe {
                RegEnumValueW(
                    self.h,
                    i,
                    buf.as_mut_ptr(),
                    &mut len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if r == ERROR_NO_MORE_ITEMS {
                break;
            }
            if r == 0 {
                out.push(String::from_utf16_lossy(&buf[..len as usize]));
            }
            i += 1;
            if i > 200_000 {
                break;
            }
        }
        out
    }

    pub fn get(&self, name: &str) -> Option<Value> {
        let n = wide(name);
        let mut ty = 0u32;
        let mut size = 0u32;
        let r = unsafe { RegQueryValueExW(self.h, n.as_ptr(), std::ptr::null(), &mut ty, std::ptr::null_mut(), &mut size) };
        if r != 0 {
            return None;
        }
        let mut data = vec![0u8; size as usize + 2];
        let mut size2 = data.len() as u32;
        let r = unsafe { RegQueryValueExW(self.h, n.as_ptr(), std::ptr::null(), &mut ty, data.as_mut_ptr(), &mut size2) };
        if r != 0 {
            return None;
        }
        data.truncate(size2 as usize);
        Some(Value { ty, data })
    }

    pub fn get_string(&self, name: &str) -> Option<String> {
        self.get(name).and_then(|v| v.as_string())
    }
    pub fn get_dword(&self, name: &str) -> Option<u32> {
        self.get(name).and_then(|v| v.as_dword())
    }

    pub fn values(&self) -> Vec<(String, Value)> {
        self.value_names().into_iter().filter_map(|n| self.get(&n).map(|v| (n, v))).collect()
    }

    pub fn set(&self, name: &str, v: &Value) -> bool {
        let r = unsafe { RegSetValueExW(self.h, wide(name).as_ptr(), 0, v.ty, v.data.as_ptr(), v.data.len() as u32) };
        r == 0
    }

    pub fn delete_value(&self, name: &str) -> bool {
        unsafe { RegDeleteValueW(self.h, wide(name).as_ptr()) == 0 }
    }

    /// `(subkey count, value count)`.
    pub fn counts(&self) -> (u32, u32) {
        let (mut sk, mut vc) = (0u32, 0u32);
        unsafe {
            RegQueryInfoKeyW(
                self.h,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                &mut sk,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut vc,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
        (sk, vc)
    }
}

pub fn key_exists(hive: Hive, sub: &str) -> bool {
    Key::open(hive, sub).is_some()
}

/// Deletes a key with all its subkeys. The caller has already validated the path.
pub fn delete_tree(hive: Hive, sub: &str) -> bool {
    if sub.is_empty() {
        return false;
    }
    unsafe {
        let w = wide(sub);
        let r = RegDeleteTreeW(hive.handle(), w.as_ptr());
        if r != 0 && r != 2 {
            return false;
        }
        let r2 = RegDeleteKeyW(hive.handle(), w.as_ptr());
        r2 == 0 || r2 == 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_join() {
        let (h, s) = split_key("HKLM\\SOFTWARE\\X").unwrap();
        assert_eq!(h, Hive::Hklm);
        assert_eq!(s, "SOFTWARE\\X");
        assert_eq!(join_key(h, &s), "HKLM\\SOFTWARE\\X");
        assert!(split_key("HKEY_USERS\\X").is_none());
        assert_eq!(split_key("hkey_current_user").unwrap().1, "");
    }

    #[test]
    fn value_helpers() {
        assert_eq!(Value::sz("abc").as_string().unwrap(), "abc");
        assert_eq!(Value::dword(7).as_dword(), Some(7));
        assert_eq!(Value::multi_sz(&["a", "bb"]).as_multi().unwrap(), vec!["a", "bb"]);
        assert_eq!(Value::expand_sz("%X%").ty, REG_EXPAND_SZ_T);
    }
}
