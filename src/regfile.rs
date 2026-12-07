//! Our own `.reg` exporter and importer with exact value types (REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ,
//! REG_BINARY, REG_DWORD, REG_QWORD, REG_NONE and anything else as `hex(n)`).
//! The files are standard "Windows Registry Editor Version 5.00" text in UTF-16 LE, so they also open in regedit.

use crate::registry::*;

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct KeyDump {
    /// Full path with the short hive name, e.g. `HKLM\SOFTWARE\Vendor\App`.
    pub path: String,
    pub values: Vec<(String, Value)>,
    pub subkeys: Vec<KeyDump>,
}

const MAX_DEPTH: usize = 64;

/// Reads a key and everything below it. Returns `None` when the key does not exist.
pub fn dump_key(hive: Hive, sub: &str) -> Option<KeyDump> {
    dump_inner(hive, sub, 0)
}

fn dump_inner(hive: Hive, sub: &str, depth: usize) -> Option<KeyDump> {
    let key = Key::open(hive, sub)?;
    // Sorted by name, so two dumps of the same key compare equal whatever order the values were created in.
    let mut values = key.values();
    values.sort_by_key(|(n, _)| n.to_lowercase());
    let mut d = KeyDump { path: join_key(hive, sub), values, subkeys: Vec::new() };
    if depth < MAX_DEPTH {
        let mut names = key.subkeys();
        names.sort_by_key(|n| n.to_lowercase());
        for name in names {
            let child = if sub.is_empty() { name } else { format!("{}\\{}", sub, name) };
            if let Some(c) = dump_inner(hive, &child, depth + 1) {
                d.subkeys.push(c);
            }
        }
    }
    Some(d)
}

/// Writes a dump back to the registry (keys are created, values are overwritten).
pub fn apply(d: &KeyDump) -> Result<(), String> {
    let (hive, sub) = split_key(&d.path).ok_or_else(|| format!("bad key path {}", d.path))?;
    let key = Key::create(hive, &sub).ok_or_else(|| format!("cannot create {}", d.path))?;
    for (n, v) in &d.values {
        if !key.set(n, v) {
            return Err(format!("cannot set value '{}' in {}", n, d.path));
        }
    }
    drop(key);
    for c in &d.subkeys {
        apply(c)?;
    }
    Ok(())
}

fn flatten<'a>(d: &'a KeyDump, out: &mut Vec<&'a KeyDump>) {
    out.push(d);
    for c in &d.subkeys {
        flatten(c, out);
    }
}

fn hive_long(path: &str) -> String {
    match path.split_once('\\') {
        Some((h, rest)) => match Hive::parse(h) {
            Some(hv) => format!("{}\\{}", hv.long(), rest),
            None => path.to_string(),
        },
        None => match Hive::parse(path) {
            Some(hv) => hv.long().to_string(),
            None => path.to_string(),
        },
    }
}

fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        if c == '\\' || c == '"' {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect::<Vec<_>>().join(",")
}

fn value_line(name: &str, v: &Value) -> String {
    let n = if name.is_empty() { "@".to_string() } else { format!("\"{}\"", escape(name)) };
    let body = match v.ty {
        REG_DWORD_T if v.data.len() == 4 => format!("dword:{:08x}", u32::from_le_bytes([v.data[0], v.data[1], v.data[2], v.data[3]])),
        REG_BINARY_T => format!("hex:{}", hex_bytes(&v.data)),
        t => format!("hex({:x}):{}", t, hex_bytes(&v.data)),
    };
    format!("{}={}", n, body)
}

/// Serialises a dump to the text of a `.reg` file.
pub fn to_text(d: &KeyDump) -> String {
    let mut keys = Vec::new();
    flatten(d, &mut keys);
    let mut s = String::from("Windows Registry Editor Version 5.00\r\n");
    for k in keys {
        s.push_str("\r\n[");
        s.push_str(&hive_long(&k.path));
        s.push_str("]\r\n");
        for (n, v) in &k.values {
            s.push_str(&value_line(n, v));
            s.push_str("\r\n");
        }
    }
    s
}

/// Several dumps in one file (for values of different keys).
pub fn to_text_many(ds: &[KeyDump]) -> String {
    let mut s = String::from("Windows Registry Editor Version 5.00\r\n");
    for d in ds {
        let t = to_text(d);
        s.push_str(t.trim_start_matches("Windows Registry Editor Version 5.00\r\n"));
    }
    s
}

pub fn to_file_bytes(text: &str) -> Vec<u8> {
    let mut b = vec![0xFF, 0xFE];
    for c in text.encode_utf16() {
        b.extend_from_slice(&c.to_le_bytes());
    }
    b
}

pub fn text_from_bytes(b: &[u8]) -> String {
    if b.len() >= 2 && b[0] == 0xFF && b[1] == 0xFE {
        let w: Vec<u16> = b[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&w)
    } else {
        String::from_utf8_lossy(b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(b)).into_owned()
    }
}

fn unescape_quoted(s: &str) -> Option<(String, &str)> {
    // `s` starts right after the opening quote. Returns the text and the remainder after the closing quote.
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '\\' => {
                let (_, n) = chars.next()?;
                out.push(n);
            }
            '"' => return Some((out, &s[i + 1..])),
            _ => out.push(c),
        }
    }
    None
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        out.push(u8::from_str_radix(p, 16).ok()?);
    }
    Some(out)
}

fn parse_value(rest: &str) -> Option<Value> {
    if let Some(r) = rest.strip_prefix('"') {
        let (s, _) = unescape_quoted(r)?;
        return Some(Value::sz(&s));
    }
    if let Some(r) = rest.strip_prefix("dword:") {
        return Some(Value::dword(u32::from_str_radix(r.trim(), 16).ok()?));
    }
    if let Some(r) = rest.strip_prefix("hex:") {
        return Some(Value { ty: REG_BINARY_T, data: parse_hex(r)? });
    }
    if let Some(r) = rest.strip_prefix("hex(") {
        let (t, d) = r.split_once("):")?;
        return Some(Value { ty: u32::from_str_radix(t, 16).ok()?, data: parse_hex(d)? });
    }
    None
}

/// Parses `.reg` text into key dumps (one flat dump per `[key]` section; subkeys are not nested).
pub fn parse(text: &str) -> Result<Vec<KeyDump>, String> {
    // Join continuation lines (`\` at the end of a hex line).
    let mut lines: Vec<String> = Vec::new();
    let mut carry = String::new();
    for raw in text.lines() {
        let l = raw.trim_end_matches('\r');
        if carry.is_empty() {
            let t = l.trim_start();
            if t.starts_with("hex") && t.ends_with('\\') || (t.contains("=hex") && t.ends_with('\\')) {
                carry = t.trim_end_matches('\\').to_string();
                continue;
            }
            lines.push(l.to_string());
        } else {
            let t = l.trim();
            if t.ends_with('\\') {
                carry.push_str(t.trim_end_matches('\\'));
            } else {
                carry.push_str(t);
                lines.push(std::mem::take(&mut carry));
            }
        }
    }
    if !carry.is_empty() {
        lines.push(carry);
    }
    let mut out: Vec<KeyDump> = Vec::new();
    for (ln, l) in lines.iter().enumerate() {
        let t = l.trim();
        if t.is_empty() || t.starts_with(';') || t.starts_with("Windows Registry Editor") || t.starts_with("REGEDIT") {
            continue;
        }
        if let Some(inner) = t.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
            if inner.starts_with('-') {
                return Err(format!("line {}: key deletion is not supported", ln + 1));
            }
            let (h, rest) = match inner.split_once('\\') {
                Some((h, r)) => (h, r),
                None => (inner, ""),
            };
            let hive = Hive::parse(h).ok_or_else(|| format!("line {}: unknown hive", ln + 1))?;
            out.push(KeyDump { path: join_key(hive, rest), ..Default::default() });
            continue;
        }
        let cur = out.last_mut().ok_or_else(|| format!("line {}: value outside a key", ln + 1))?;
        let (name, rest) = if let Some(r) = t.strip_prefix('@') {
            (String::new(), r.strip_prefix('=').ok_or_else(|| format!("line {}: bad value", ln + 1))?)
        } else if let Some(r) = t.strip_prefix('"') {
            let (n, after) = unescape_quoted(r).ok_or_else(|| format!("line {}: bad name", ln + 1))?;
            (n, after.strip_prefix('=').ok_or_else(|| format!("line {}: bad value", ln + 1))?)
        } else {
            return Err(format!("line {}: unexpected text", ln + 1));
        };
        if rest.trim() == "-" {
            continue;
        }
        let v = parse_value(rest.trim()).ok_or_else(|| format!("line {}: bad data", ln + 1))?;
        cur.values.push((name, v));
    }
    Ok(out)
}

/// Imports a `.reg` file's content. Returns the number of keys written.
pub fn import_text(text: &str) -> Result<usize, String> {
    let dumps = parse(text)?;
    for d in &dumps {
        apply(d)?;
    }
    Ok(dumps.len())
}

/// Imports a saved `.reg` text after checking it against the protection list the same way the removal did: a saved
/// key (`as_values == false`) must pass the key check for every key in it; a saved value (`as_values == true`) must
/// pass the value check for every value in it. A file that was altered, or one that came from a stricter or older
/// rule set, cannot write into a protected area.
pub fn import_text_checked(text: &str, as_values: bool) -> Result<usize, String> {
    let dumps = parse(text)?;
    for d in &dumps {
        if as_values {
            for (name, _) in &d.values {
                crate::protect::check_value(&d.path, name).map_err(|e| format!("protected: {}", e))?;
            }
        } else {
            crate::protect::check_key(&d.path).map_err(|e| format!("protected: {}", e))?;
        }
    }
    for d in &dumps {
        apply(d)?;
    }
    Ok(dumps.len())
}

/// Like `import_text`, but every key must be `prefix` or below it (a service's own key).
pub fn import_text_under(text: &str, prefix: &str) -> Result<usize, String> {
    let dumps = parse(text)?;
    let p = prefix.trim_end_matches('\\').to_lowercase();
    for d in &dumps {
        let k = d.path.to_lowercase();
        if k != p && !k.starts_with(&format!("{}\\", p)) {
            return Err("the saved file holds a key outside the service's own key".into());
        }
    }
    for d in &dumps {
        apply(d)?;
    }
    Ok(dumps.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> KeyDump {
        KeyDump {
            path: "HKCU\\Software\\Vendor\\App".into(),
            values: vec![
                ("".into(), Value::sz("default \"quoted\" C:\\Path\\x.exe")),
                ("Str".into(), Value::sz("hello")),
                ("Exp".into(), Value::expand_sz("%ProgramFiles%\\X")),
                ("Multi".into(), Value::multi_sz(&["one", "two", "three"])),
                ("Bin".into(), Value::binary(&[0, 1, 2, 254, 255])),
                ("EmptyBin".into(), Value::binary(&[])),
                ("Dw".into(), Value::dword(0xDEADBEEF)),
                ("Qw".into(), Value::qword(0x0123456789ABCDEF)),
                ("None".into(), Value { ty: REG_NONE_T, data: vec![9, 8] }),
                ("Weird\\\"Name".into(), Value { ty: 9, data: vec![1, 2, 3] }),
                ("Unicode ключ".into(), Value::sz("значення")),
            ],
            subkeys: vec![KeyDump {
                path: "HKCU\\Software\\Vendor\\App\\Sub".into(),
                values: vec![("A".into(), Value::dword(1))],
                subkeys: vec![],
            }],
        }
    }

    #[test]
    fn text_round_trip_every_type() {
        let d = sample();
        let text = to_text(&d);
        let parsed = parse(&text).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].path, d.path);
        assert_eq!(parsed[0].values, d.values);
        assert_eq!(parsed[1].values, d.subkeys[0].values);
    }

    #[test]
    fn utf16_file_round_trip() {
        let t = to_text(&sample());
        assert_eq!(text_from_bytes(&to_file_bytes(&t)), t);
    }

    #[test]
    fn continuation_lines_parse() {
        let t = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_CURRENT_USER\\Software\\X]\r\n\"B\"=hex:01,02,\\\r\n  03,04\r\n";
        let p = parse(t).unwrap();
        assert_eq!(p[0].values[0].1.data, vec![1, 2, 3, 4]);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse("[HKEY_FOO\\x]").is_err());
        assert!(parse("\"a\"=dword:1").is_err());
        assert!(parse("[HKEY_CURRENT_USER\\x]\r\n\"a\"=hex:zz").is_err());
    }

    #[test]
    fn many_dumps_in_one_file() {
        let a = KeyDump { path: "HKCU\\A".into(), values: vec![("v".into(), Value::dword(1))], subkeys: vec![] };
        let b = KeyDump { path: "HKLM\\B".into(), values: vec![("w".into(), Value::sz("x"))], subkeys: vec![] };
        let p = parse(&to_text_many(&[a.clone(), b.clone()])).unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p[1].path, "HKLM\\B");
        assert_eq!(p[0].values, a.values);
    }

    #[test]
    fn saved_files_cannot_reach_protected_or_foreign_keys() {
        // Both refuse before anything is written to the registry.
        let bad = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion]\r\n\"X\"=\"1\"\r\n";
        assert!(import_text_checked(bad, false).is_err());
        let other = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\OtherSvc]\r\n\"X\"=\"1\"\r\n";
        assert!(import_text_under(other, "HKLM\\SYSTEM\\CurrentControlSet\\Services\\MySvc").is_err());
    }
}
