//! The installed-program list: Win32 uninstall entries (64-bit, 32-bit, per-user) and Store apps.
//! Also parsing of uninstall commands (quoted paths, arguments, `msiexec` forms, `DisplayIcon` with `,0`).

use crate::registry::*;
use crate::util::expand_env;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const UNINSTALL: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
pub const UNINSTALL_32: &str = "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall";

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    Win32,
    Msi,
    Store,
    Tracked,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch {
    X64,
    X86,
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Program {
    pub id: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    /// `YYYY-MM-DD` or empty.
    pub install_date: String,
    /// Size in KB from `EstimatedSize`, if the entry has it.
    pub size_kb: Option<u64>,
    pub install_location: Option<String>,
    pub display_icon: Option<String>,
    pub uninstall_string: Option<String>,
    pub quiet_uninstall_string: Option<String>,
    pub source: Source,
    pub arch: Arch,
    /// True for a per-user (HKCU) entry.
    pub per_user: bool,
    /// `HKLM\...\Uninstall\<name>` for Win32/MSI entries.
    pub key_path: Option<String>,
    pub product_code: Option<String>,
    pub system_component: bool,
    pub is_update: bool,
    pub url: Option<String>,
    pub all_values: Vec<(String, String)>,
    pub store_full_name: Option<String>,
    /// Store apps: false for packages that cannot be removed.
    pub removable: bool,
}

impl Program {
    /// An empty entry (used to build entries that do not come from the registry, and in tests).
    pub fn blank() -> Program {
        Program { id: String::new(), name: String::new(), publisher: String::new(), version: String::new(), install_date: String::new(), size_kb: None, install_location: None, display_icon: None, uninstall_string: None, quiet_uninstall_string: None, source: Source::Win32, arch: Arch::Unknown, per_user: false, key_path: None, product_code: None, system_component: false, is_update: false, url: None, all_values: vec![], store_full_name: None, removable: true }
    }
    pub fn is_win32(&self) -> bool {
        matches!(self.source, Source::Win32 | Source::Msi)
    }
}

// ───────────────────────── command parsing ─────────────────────────

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Command {
    pub exe: String,
    pub args: String,
}

/// Splits `"C:\Program Files\X\unins000.exe" /SILENT` or an unquoted command line into program and arguments.
/// For an unquoted path with spaces it takes the shortest prefix that ends in `.exe` (and exists, when possible).
pub fn parse_command(cmd: &str) -> Option<Command> {
    let c = expand_env(cmd.trim());
    let c = c.trim();
    if c.is_empty() {
        return None;
    }
    if let Some(rest) = c.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some(Command { exe: rest[..end].to_string(), args: rest[end + 1..].trim().to_string() });
    }
    // Unquoted: look for ".exe" boundaries.
    let lower = c.to_lowercase();
    let mut search_from = 0;
    let mut first: Option<usize> = None;
    while let Some(pos) = lower[search_from..].find(".exe") {
        let end = search_from + pos + 4;
        let at_boundary = end == c.len() || c.as_bytes()[end] == b' ';
        if at_boundary {
            if first.is_none() {
                first = Some(end);
            }
            if Path::new(&c[..end]).exists() {
                return Some(Command { exe: c[..end].to_string(), args: c[end..].trim().to_string() });
            }
        }
        search_from = end;
    }
    if let Some(end) = first {
        return Some(Command { exe: c[..end].to_string(), args: c[end..].trim().to_string() });
    }
    match c.split_once(' ') {
        Some((a, b)) => Some(Command { exe: a.to_string(), args: b.trim().to_string() }),
        None => Some(Command { exe: c.to_string(), args: String::new() }),
    }
}

/// The file part of a `DisplayIcon` value: quotes and the `,index` suffix removed.
pub fn icon_path(v: &str) -> Option<String> {
    let v = expand_env(v.trim());
    let v = v.trim();
    if v.is_empty() {
        return None;
    }
    let v = if let Some(r) = v.strip_prefix('"') { r.split('"').next().unwrap_or(r) } else { v };
    let v = match v.rfind(',') {
        Some(i) if v[i + 1..].trim().trim_start_matches('-').chars().all(|c| c.is_ascii_digit()) && i > 0 => &v[..i],
        _ => v,
    };
    let v = v.trim().trim_matches('"');
    if v.is_empty() { None } else { Some(v.to_string()) }
}

/// Is `s` a `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` GUID?
pub fn is_guid_braced(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    for (i, &c) in b[1..37].iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != b'-' {
                    return false;
                }
            }
            _ => {
                if !c.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

/// The MSI product code in `MsiExec.exe /X{GUID}` or `/I{GUID}` (any case, with or without a space).
pub fn msi_product_code(cmd: &str) -> Option<String> {
    let c = parse_command(cmd)?;
    let exe = c.exe.rsplit(['\\', '/']).next().unwrap_or("").to_lowercase();
    if exe != "msiexec.exe" && exe != "msiexec" {
        return None;
    }
    let bytes = c.args.as_bytes();
    let mut i = 0;
    while i + 38 <= bytes.len() {
        if bytes[i] == b'{' && c.args.is_char_boundary(i) && c.args.is_char_boundary(i + 38) && is_guid_braced(&c.args[i..i + 38]) {
            return Some(c.args[i..i + 38].to_uppercase());
        }
        i += 1;
    }
    None
}

/// MSI "packed" GUID used under `Installer\Products`: each group reversed in a fixed pattern.
pub fn pack_guid(g: &str) -> Option<String> {
    if !is_guid_braced(g) {
        return None;
    }
    let h: String = g[1..37].chars().filter(|c| *c != '-').collect();
    let rev = |s: &str| s.chars().rev().collect::<String>();
    let swap_pairs = |s: &str| -> String {
        let cs: Vec<char> = s.chars().collect();
        cs.chunks(2).map(|p| p.iter().rev().collect::<String>()).collect()
    };
    let mut out = String::new();
    out.push_str(&rev(&h[0..8]));
    out.push_str(&rev(&h[8..12]));
    out.push_str(&rev(&h[12..16]));
    out.push_str(&swap_pairs(&h[16..32]));
    Some(out.to_uppercase())
}

// ───────────────────────── Win32 list ─────────────────────────

fn fmt_date(d: &str) -> String {
    if d.len() == 8 && d.chars().all(|c| c.is_ascii_digit()) {
        format!("{}-{}-{}", &d[0..4], &d[4..6], &d[6..8])
    } else {
        String::new()
    }
}

fn nonempty(s: Option<String>) -> Option<String> {
    s.map(|x| x.trim().to_string()).filter(|x| !x.is_empty())
}

/// Reads one uninstall entry. `None` when it has no display name.
pub fn read_entry(hive: Hive, base: &str, sub: &str, arch: Arch) -> Option<Program> {
    let path = format!("{}\\{}", base, sub);
    let key = Key::open(hive, &path)?;
    let name = nonempty(key.get_string("DisplayName"))?;
    let all_values: Vec<(String, String)> = key
        .values()
        .into_iter()
        .map(|(n, v)| {
            let t = match v.ty {
                REG_SZ_T | REG_EXPAND_SZ_T => v.as_string().unwrap_or_default(),
                REG_DWORD_T => v.as_dword().map(|d| d.to_string()).unwrap_or_default(),
                REG_MULTI_SZ_T => v.as_multi().map(|m| m.join("; ")).unwrap_or_default(),
                _ => format!("<{} bytes>", v.data.len()),
            };
            (n, t)
        })
        .collect();
    let uninstall = nonempty(key.get_string("UninstallString"));
    let quiet = nonempty(key.get_string("QuietUninstallString"));
    let windows_installer = key.get_dword("WindowsInstaller") == Some(1);
    let product_code = if windows_installer && is_guid_braced(sub) {
        Some(sub.to_uppercase())
    } else {
        uninstall.as_deref().and_then(msi_product_code).or_else(|| if is_guid_braced(sub) && windows_installer { Some(sub.to_uppercase()) } else { None })
    };
    let source = if windows_installer || product_code.is_some() { Source::Msi } else { Source::Win32 };
    let size_kb = key.get_dword("EstimatedSize").map(|k| k as u64).filter(|k| *k > 0);
    let release = key.get_string("ReleaseType").unwrap_or_default().to_lowercase();
    let is_update = key.get("ParentKeyName").is_some() || matches!(release.as_str(), "update" | "hotfix" | "security update" | "update rollup" | "service pack") || (name.starts_with("KB") && name.len() > 4 && name[2..].chars().take(3).all(|c| c.is_ascii_digit()) && uninstall.is_none());
    Some(Program {
        id: format!("{}:{}", join_key(hive, &path), arch_tag(arch)),
        name,
        publisher: nonempty(key.get_string("Publisher")).unwrap_or_default(),
        version: nonempty(key.get_string("DisplayVersion")).unwrap_or_default(),
        install_date: fmt_date(&key.get_string("InstallDate").unwrap_or_default()),
        size_kb,
        install_location: nonempty(key.get_string("InstallLocation")).map(|s| expand_env(s.trim_matches('"'))),
        display_icon: nonempty(key.get_string("DisplayIcon")),
        uninstall_string: uninstall,
        quiet_uninstall_string: quiet,
        source,
        arch,
        per_user: hive == Hive::Hkcu,
        key_path: Some(join_key(hive, &path)),
        product_code,
        system_component: key.get_dword("SystemComponent") == Some(1),
        is_update,
        url: nonempty(key.get_string("URLInfoAbout")).or_else(|| nonempty(key.get_string("HelpLink"))).or_else(|| nonempty(key.get_string("URLUpdateInfo"))),
        all_values,
        store_full_name: None,
        removable: true,
    })
}

fn arch_tag(a: Arch) -> &'static str {
    match a {
        Arch::X64 => "64",
        Arch::X86 => "32",
        Arch::Unknown => "u",
    }
}

/// All Win32/MSI entries from the three uninstall locations, without duplicates.
pub fn list_win32() -> Vec<Program> {
    let mut out: Vec<Program> = Vec::new();
    let sources = [(Hive::Hklm, UNINSTALL, Arch::X64), (Hive::Hklm, UNINSTALL_32, Arch::X86), (Hive::Hkcu, UNINSTALL, Arch::Unknown), (Hive::Hkcu, UNINSTALL_32, Arch::X86)];
    for (hive, base, arch) in sources {
        let Some(k) = Key::open(hive, base) else { continue };
        for sub in k.subkeys() {
            if let Some(p) = read_entry(hive, base, &sub, arch) {
                let dup = out.iter().any(|o| o.name == p.name && o.version == p.version && o.publisher == p.publisher && o.install_location == p.install_location && o.per_user == p.per_user);
                if !dup {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// The uninstall entry of the program is broken when its uninstaller file does not exist.
pub fn is_broken(p: &Program) -> bool {
    if p.source == Source::Store || p.source == Source::Tracked {
        return false;
    }
    if p.product_code.is_some() && p.uninstall_string.as_deref().and_then(msi_product_code).is_some() {
        return false;
    }
    match p.uninstall_string.as_deref().and_then(parse_command) {
        Some(c) => !Path::new(&c.exe).exists() && !is_on_path(&c.exe),
        None => true,
    }
}

fn is_on_path(exe: &str) -> bool {
    if exe.contains(['\\', '/']) {
        return false;
    }
    let sys = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into());
    Path::new(&sys).join("System32").join(exe).exists()
}

/// Size of a folder in bytes (not following links), stopping after `limit` entries.
/// Where to take a program's icon from: `DisplayIcon`, else the uninstaller's exe, else the best exe in the install folder.
pub fn icon_spec(p: &Program) -> String {
    let exists = |spec: &str| icon_path(&crate::util::expand_env(spec.trim())).is_some_and(|f| Path::new(&f).is_file());
    if let Some(d) = p.display_icon.as_deref() {
        if exists(d) {
            return d.to_string();
        }
    }
    if let Some(c) = p.uninstall_string.as_deref().and_then(parse_command) {
        let l = c.exe.to_lowercase();
        if !l.contains("msiexec") && !l.contains("unins") && !l.contains("uninst") && Path::new(&c.exe).is_file() {
            return c.exe;
        }
    }
    let dir = p.install_location.as_deref().map(|d| d.trim().trim_matches('"').to_string()).filter(|d| !d.is_empty());
    if let Some(dir) = dir {
        let mut best: Option<(u8, String)> = None;
        if let Ok(rd) = std::fs::read_dir(crate::util::expand_env(&dir)) {
            for e in rd.flatten().take(400) {
                let path = e.path();
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_lowercase();
                if !name.ends_with(".exe") || ["unins", "uninst", "setup", "update", "crash", "helper", "vc_redist"].iter().any(|w| name.contains(w)) {
                    continue;
                }
                let score = if crate::matching::name_strength(name.trim_end_matches(".exe"), &p.name) >= crate::matching::Strength::Strong { 2 } else { 1 };
                if best.as_ref().is_none_or(|(s, _)| score > *s) {
                    best = Some((score, path.to_string_lossy().to_string()));
                }
            }
        }
        if let Some((_, f)) = best {
            return f;
        }
    }
    String::new()
}

pub fn dir_size(path: &Path, limit: usize) -> u64 {
    let mut total = 0u64;
    let mut seen = 0usize;
    let mut stack = vec![path.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            seen += 1;
            if seen > limit {
                return total;
            }
            let Ok(md) = e.metadata() else { continue };
            if md.file_type().is_symlink() {
                continue;
            }
            if md.is_dir() {
                use std::os::windows::fs::MetadataExt;
                if md.file_attributes() & 0x400 == 0 {
                    stack.push(e.path());
                }
            } else {
                total += md.len();
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_commands() {
        let c = parse_command("\"C:\\Program Files\\X Y\\unins000.exe\" /SILENT /LOG=\"a b\"").unwrap();
        assert_eq!(c.exe, "C:\\Program Files\\X Y\\unins000.exe");
        assert_eq!(c.args, "/SILENT /LOG=\"a b\"");
    }

    #[test]
    fn unquoted_commands() {
        let c = parse_command("C:\\Nope\\Some App\\uninst.exe /S").unwrap();
        assert_eq!(c.exe, "C:\\Nope\\Some App\\uninst.exe");
        assert_eq!(c.args, "/S");
        let c = parse_command("MsiExec.exe /X{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}").unwrap();
        assert_eq!(c.exe, "MsiExec.exe");
        let c = parse_command("rundll32.exe dfshim.dll,ShArpMaintain app.application").unwrap();
        assert_eq!(c.exe, "rundll32.exe");
        assert!(parse_command("").is_none());
        assert!(parse_command("   ").is_none());
    }

    #[test]
    fn msiexec_forms() {
        let g = "{1234ABCD-0000-4444-8888-ABCDEFABCDEF}";
        assert_eq!(msi_product_code(&format!("MsiExec.exe /X{}", g)).unwrap(), g);
        assert_eq!(msi_product_code(&format!("msiexec /i {} /qn", g.to_lowercase())).unwrap(), g.to_uppercase().replace("{1234ABCD", "{1234ABCD"));
        assert_eq!(msi_product_code(&format!("\"C:\\Windows\\System32\\msiexec.exe\" /x {}", g)).unwrap(), g);
        assert!(msi_product_code("C:\\x\\uninstall.exe /X{1234}").is_none());
        assert!(msi_product_code("msiexec /x notaguid").is_none());
    }

    #[test]
    fn icons() {
        assert_eq!(icon_path("\"C:\\A B\\a.exe\",0").unwrap(), "C:\\A B\\a.exe");
        assert_eq!(icon_path("C:\\A\\a.exe,-101").unwrap(), "C:\\A\\a.exe");
        assert_eq!(icon_path("C:\\A\\a.ico").unwrap(), "C:\\A\\a.ico");
        assert_eq!(icon_path("C:\\A\\a,b.exe").unwrap(), "C:\\A\\a,b.exe");
        assert!(icon_path("  ").is_none());
    }

    #[test]
    fn guid_packing() {
        // Known pair: {0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9}
        assert_eq!(pack_guid("{0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9}").unwrap(), "D3C2B1A0F5E4170628394A5B6C7D8E9F");
        assert!(pack_guid("nope").is_none());
    }

    #[test]
    fn dates() {
        assert_eq!(fmt_date("20240131"), "2024-01-31");
        assert_eq!(fmt_date("garbage"), "");
    }
}
