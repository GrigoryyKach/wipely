//! Name matching between an installed program and folders, keys and files found on disk.
//! The goal is to avoid false positives: generic words are ignored, short names never match loosely,
//! and a publisher alone (above all `Microsoft Corporation`) is never a reason to remove anything.

/// Words that carry no identity and are dropped from names.
const GENERIC: &[&str] = &[
    "microsoft", "windows", "update", "updates", "setup", "software", "inc", "incorporated", "corporation", "corp", "ltd", "limited", "llc", "gmbh", "co", "company", "the", "and", "for", "of",
    "installer", "install", "x64", "x86", "win32", "win64", "64bit", "32bit", "bit", "amd64", "edition", "version", "ver", "release", "client", "desktop", "pro", "free", "sa", "ag", "oy", "bv", "pty", "plc", "sro", "de", "en", "ru", "uk",
];

/// Words too common to count as a shared identity on their own ("Visual Studio" vs "OBS Studio").
/// They still count inside a full-name comparison, but never make two different names a fuzzy match.
const SOFT_GENERIC: &[&str] = &[
    "studio", "launcher", "service", "services", "runtime", "redistributable", "manager", "editor", "player", "helper", "updater", "driver", "drivers", "tools", "tool", "toolkit", "platform", "engine", "visual", "suite", "plugin", "plugins", "support",
    "maintenance", "components", "component", "framework", "extension", "extensions", "library", "network", "control", "center", "centre", "monitor", "assistant", "connect", "browser", "security", "virtual", "master", "system", "package",
];

/// Names of publishers that own the system. Their programs are matched by full name only.
const SYSTEM_PUBLISHERS: &[&str] = &["microsoft", "microsoftwindows", "windows"];

fn is_version_token(t: &str) -> bool {
    if t.is_empty() {
        return true;
    }
    if t.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    // v1, v12, r2, build123
    let rest = t.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    let letters = &t[..t.len() - rest.len()];
    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()) && letters.len() <= 5 && matches!(letters, "v" | "r" | "build" | "ver" | "rev" | "b" | "x" | "")
}

/// Lower-case alphanumeric tokens of `s`, split on anything else (and on lower→Upper camel-case borders).
pub fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for ch in s.chars() {
        if ch.is_alphanumeric() {
            if ch.is_uppercase() && prev_lower && !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = ch.is_lowercase();
            for l in ch.to_lowercase() {
                cur.push(l);
            }
        } else {
            prev_lower = false;
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Significant tokens: generic words and version numbers removed.
pub fn significant(s: &str) -> Vec<String> {
    tokens(s).into_iter().filter(|t| !GENERIC.contains(&t.as_str()) && !is_version_token(t)).collect()
}

/// The identity of a name without separators, e.g. `Vendor App 2.1 (x64)` -> `vendorapp`.
pub fn key(s: &str) -> String {
    significant(s).concat()
}

/// A folder or key name is eligible for matching only when it is long enough to be meaningful.
pub const MIN_KEY_LEN: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Strength {
    None,
    /// A shared significant word of at least five letters, or a long containment.
    Fuzzy,
    /// One name contains the other and the shorter part is most of it.
    Strong,
    /// The same identity.
    Exact,
}

/// The first all-digit word of a name ("Audacity 4" -> 4, "Visual Studio 2019" -> 2019).
fn first_number(s: &str) -> Option<String> {
    tokens(s).into_iter().find(|t| t.chars().all(|c| c.is_ascii_digit()))
}

/// How well a candidate name (folder, key, task) matches the program name.
pub fn name_strength(candidate: &str, program: &str) -> Strength {
    let a = key(candidate);
    let b = key(program);
    if a.len() < MIN_KEY_LEN || b.len() < MIN_KEY_LEN {
        return Strength::None;
    }
    // "Audacity 4" and "Audacity 3.7.9" are different products with their own data.
    if let (Some(x), Some(y)) = (first_number(candidate), first_number(program)) {
        if x != y {
            return Strength::None;
        }
    }
    if a == b {
        return Strength::Exact;
    }
    let (short, long) = if a.len() <= b.len() { (&a, &b) } else { (&b, &a) };
    if short.len() >= 6 && long.contains(short.as_str()) && short.len() * 2 >= long.len() {
        return Strength::Strong;
    }
    // Fuzzy: a distinctive word (>= 6 letters) shared by both names.
    let sa = significant(candidate);
    let sb = significant(program);
    if sa.iter().any(|t| t.len() >= 6 && !SOFT_GENERIC.contains(&t.as_str()) && sb.contains(t)) {
        return Strength::Fuzzy;
    }
    Strength::None
}

/// Normalised publisher: legal suffixes removed. Empty for generic publishers.
pub fn publisher_key(p: &str) -> String {
    key(p)
}

/// True for publishers whose name alone must never trigger a match.
pub fn is_system_publisher(p: &str) -> bool {
    let k = key(p);
    let t = tokens(p).join("");
    k.is_empty() || SYSTEM_PUBLISHERS.contains(&k.as_str()) || t.starts_with("microsoft") || t.starts_with("windows")
}

/// Do two publisher strings denote the same company?
pub fn same_publisher(a: &str, b: &str) -> bool {
    let (ka, kb) = (publisher_key(a), publisher_key(b));
    ka.len() >= MIN_KEY_LEN && ka == kb
}

/// A folder name that is a plausible vendor folder of `publisher`.
pub fn is_publisher_folder(folder: &str, publisher: &str) -> bool {
    if is_system_publisher(publisher) {
        return false;
    }
    same_publisher(folder, publisher)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn different_numbered_products_do_not_match() {
        assert_eq!(name_strength("Audacity 4", "Audacity 3.7.9"), Strength::None);
        assert_eq!(name_strength("Visual Studio 2022", "Visual Studio 2019"), Strength::None);
        assert_eq!(name_strength("Audacity", "Audacity 3.7.9"), Strength::Exact);
        assert_eq!(name_strength("Audacity 3", "Audacity 3.7.9"), Strength::Exact);
    }

    #[test]
    fn keys_ignore_noise() {
        assert_eq!(key("Vendor App 2.1.3 (x64)"), "vendorapp");
        assert_eq!(key("Vendor-App_v12"), "vendorapp");
        assert_eq!(key("VendorApp"), "vendorapp");
        assert_eq!(key("Acme Software Inc."), "acme");
        assert_eq!(key("Microsoft Corporation"), "");
        assert_eq!(key("The Setup Update"), "");
    }

    #[test]
    fn camel_case_tokens() {
        assert_eq!(tokens("WipelyTestApp"), vec!["wipely", "test", "app"]);
        assert_eq!(key("WipelyTestApp"), "wipelytestapp");
        assert_eq!(key("Wipely Test App"), "wipelytestapp");
    }

    #[test]
    fn strengths() {
        assert_eq!(name_strength("Vendor App", "VendorApp 2.0"), Strength::Exact);
        assert_eq!(name_strength("vendorapp", "Vendor App"), Strength::Exact);
        assert!(name_strength("Vendor App Pro Suite", "Vendor App") >= Strength::Strong);
        assert_eq!(name_strength("Notepad", "Notepad++"), Strength::Exact);
        assert_eq!(name_strength("abc", "abc"), Strength::None, "too short");
        assert_eq!(name_strength("Chrome", "Google Chrome"), Strength::Strong);
        assert!(name_strength("Office", "Microsoft Office Professional") <= Strength::Fuzzy);
    }

    #[test]
    fn false_positive_corpus() {
        // Folder names that must never match an unrelated program.
        let cases = [
            ("Windows", "Windows Driver Package"),
            ("Microsoft", "Microsoft Edge"),
            ("Update", "Adobe Update"),
            ("Setup", "Vendor Setup"),
            ("Common", "Common Controls"),
            ("Temp", "Template Studio"),
            ("Intel", "Intel Driver Assistant"),
            ("Python", "PyCharm"),
            ("Java", "JavaFX"),
            ("Steam", "SteamVR"),
            ("Git", "GitHub Desktop"),
            ("Code", "Visual Studio Code"),
            ("Games", "Epic Games Launcher"),
        ];
        for (folder, program) in cases {
            assert!(name_strength(folder, program) < Strength::Strong, "{} vs {}", folder, program);
        }
        assert!(name_strength("Vendor Alpha", "Vendor Beta") <= Strength::Fuzzy, "siblings of one vendor are at most a weak guess");
        assert_eq!(name_strength("Acme Photo", "Acme Video"), Strength::None);
    }

    #[test]
    fn publishers() {
        assert!(is_system_publisher("Microsoft Corporation"));
        assert!(is_system_publisher("Microsoft"));
        assert!(is_system_publisher(""));
        assert!(!is_system_publisher("Acme Corp"));
        assert!(same_publisher("Acme Corp.", "ACME Inc"));
        assert!(!same_publisher("Acme", "Acmet"));
        assert!(!is_publisher_folder("Microsoft", "Microsoft Corporation"));
        assert!(is_publisher_folder("Acme", "Acme Corp"));
    }
}
