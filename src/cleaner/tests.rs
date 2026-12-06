use super::*;
use std::fs;
use std::os::windows::fs::FileTimesExt;
use std::time::{Duration, SystemTime};

static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// A throw-away "machine" under the temp folder: profile, Windows folder and ProgramData all fake.
struct Fake {
    base: PathBuf,
    env: Env,
}

impl Fake {
    fn new() -> Fake {
        crate::paths::test_init();
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("wipely-cl-{}-{}", std::process::id(), n));
        let _ = fs::remove_dir_all(&base);
        let profile = base.join("u");
        let local = profile.join("AppData\\Local");
        let env = Env::default()
            .with("USERPROFILE", &profile.to_string_lossy())
            .with("APPDATA", &profile.join("AppData\\Roaming").to_string_lossy())
            .with("LOCALAPPDATA", &local.to_string_lossy())
            .with("TEMP", &local.join("Temp").to_string_lossy())
            .with("WINDIR", &base.join("win").to_string_lossy())
            .with("PROGRAMDATA", &base.join("pd").to_string_lossy());
        for k in ["USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "WINDIR", "PROGRAMDATA"] {
            fs::create_dir_all(env.get(k)).unwrap();
        }
        Fake { base, env }
    }

    fn p(&self, key: &str, rel: &str) -> PathBuf {
        PathBuf::from(self.env.get(key)).join(rel)
    }

    /// Creates a file with `size` bytes that was last changed `age_h` hours ago.
    fn put(&self, path: &Path, size: usize, age_h: u64) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![7u8; size]).unwrap();
        let t = SystemTime::now() - Duration::from_secs(age_h * 3600);
        fs::File::options().write(true).open(path).unwrap().set_times(fs::FileTimes::new().set_modified(t).set_created(t)).unwrap();
    }

    /// A file that was created just now but carries an old modified time, like one unpacked from an archive.
    fn put_unpacked(&self, path: &Path, size: usize, mtime_age_h: u64) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![7u8; size]).unwrap();
        let t = SystemTime::now() - Duration::from_secs(mtime_age_h * 3600);
        fs::File::options().write(true).open(path).unwrap().set_times(fs::FileTimes::new().set_modified(t)).unwrap();
    }

    fn junction(&self, link: &Path, target: &Path) {
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        let out = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(target).output().unwrap();
        assert!(out.status.success(), "mklink failed: {}", String::from_utf8_lossy(&out.stdout));
    }

    fn analyze(&self, running: &[&str]) -> Vec<Category> {
        analyze(&self.env, now_secs(), &running.iter().map(|s| s.to_string()).collect())
    }

    fn clean(&self, id: &str, running: &[&str], dry: bool) -> CleanResult {
        clean(&self.env, id, None, None, now_secs(), &running.iter().map(|s| s.to_string()).collect(), dry).unwrap()
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn cat<'a>(v: &'a [Category], id: &str) -> &'a Category {
    v.iter().find(|c| c.id == id).unwrap_or_else(|| panic!("no category {}", id))
}

fn set(v: &[&str]) -> HashSet<String> {
    v.iter().map(|s| s.to_string()).collect()
}

// ───────────────────────── rules ─────────────────────────

#[test]
fn rules_parse_and_none_is_dropped() {
    let file: RuleFile = serde_json::from_str(RULES_JSON).expect("the rules file parses");
    assert!(file.categories.len() >= 25);
    assert_eq!(rules().len(), file.categories.len(), "a rule failed its safety check");
    let mut ids = HashSet::new();
    for r in &file.categories {
        assert!(ids.insert(r.id.clone()), "duplicate id {}", r.id);
        for t in [&r.en, &r.ru, &r.uk] {
            assert!(!t.name.is_empty() && !t.desc.is_empty(), "{} lacks a text", r.id);
        }
        if r.kind == Kind::Files {
            assert!(!r.paths.is_empty());
        }
    }
    for id in ["user_temp", "win_temp", "thumbnails", "wer_user", "crash_user", "win_logs", "delivery_opt", "recycle", "dx_shader", "handlers", "br_edge", "br_chrome", "br_brave", "br_opera", "br_vivaldi", "br_firefox", "dev_npm", "dev_pnpm", "dev_yarn", "dev_pip", "dev_cargo", "dev_nuget", "dev_gradle", "dev_maven", "app_discord"] {
        assert!(rule(id).is_some(), "missing {}", id);
    }
}

#[test]
fn levels_follow_the_spec() {
    for id in ["user_temp", "win_temp", "thumbnails", "wer_user", "crash_user", "crash_system", "win_logs", "delivery_opt", "recycle", "dx_shader"] {
        assert_eq!(rule(id).unwrap().level, Level::Safe, "{}", id);
    }
    for r in rules().iter().filter(|r| r.group == Group::Browser || r.group == Group::App) {
        assert_eq!(r.level, Level::Moderate, "{}", r.id);
    }
    for r in rules().iter().filter(|r| r.group == Group::Dev) {
        assert_eq!(r.level, Level::Advanced, "{}", r.id);
    }
    assert_eq!(rule("handlers").unwrap().level, Level::Moderate);
}

fn bad_rule(group: Group, path: &str) -> Rule {
    let mut r = rule("br_edge").unwrap().clone();
    r.group = group;
    r.paths = vec![path.to_string()];
    r
}

#[test]
fn a_rule_that_could_match_user_data_is_refused() {
    // Everything a browser keeps besides its cache.
    for leaf in ["Cookies", "History", "Login Data", "Web Data", "Network", "Sessions", "Local Storage", "IndexedDB", "Bookmarks", "Preferences", "Extensions", "Sync Data", "Top Sites", "Favicons"] {
        let p = format!("%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\{}", leaf);
        assert!(rule_problem(&bad_rule(Group::Browser, &p)).is_some(), "{} must be refused", leaf);
    }
    for p in [
        "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data",
        "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default",
        "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\*",
        "%APPDATA%\\Mozilla\\Firefox\\Profiles\\*",
        "%APPDATA%\\Mozilla\\Firefox\\Profiles\\*\\cookies.sqlite",
        "%APPDATA%\\Mozilla\\Firefox\\Profiles\\*\\places.sqlite",
        "%APPDATA%\\Mozilla\\Firefox\\Profiles\\*\\key4.db",
        "%APPDATA%\\Mozilla\\Firefox\\Profiles\\*\\logins.json",
        "%APPDATA%\\Mozilla\\Firefox\\Profiles\\*\\formhistory.sqlite",
        "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Cookies\\Cache",
        "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Login Data\\Cache",
        "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Network\\Cache",
        "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Sessions\\Cache",
        "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Def*\\Cache",
        "C:\\Users\\x\\Cache",
        "%LOCALAPPDATA%\\..\\Cache",
    ] {
        assert!(rule_problem(&bad_rule(Group::Browser, p)).is_some(), "{} must be refused", p);
    }
    // The same for app caches.
    assert!(rule_problem(&bad_rule(Group::App, "%APPDATA%\\discord\\Local Storage")).is_some());
    assert!(rule_problem(&bad_rule(Group::App, "%APPDATA%\\discord\\Cookies")).is_some());
    // Handlers outside the allow-list.
    let mut h = rule("handlers").unwrap().clone();
    h.handlers = vec!["Windows Defender".into()];
    assert!(rule_problem(&h).is_some());
    h.handlers = vec!["Update Cleanup".into(), "Shadow Copies".into()];
    assert!(rule_problem(&h).is_some());
}

#[test]
fn shipped_browser_rules_end_in_cache_folders_only() {
    for r in rules().iter().filter(|r| r.group == Group::Browser) {
        for p in &r.paths {
            let last = p.rsplit('\\').next().unwrap().to_lowercase();
            assert!(BROWSER_CACHE_DIRS.contains(&last.as_str()), "{}: {}", r.id, p);
            assert!(!p.to_lowercase().contains("cookie") && !p.to_lowercase().contains("history"), "{}", p);
        }
    }
}

/// A fake Edge, Chrome and Firefox profile with everything a user would hate to lose next to the caches.
#[test]
fn cookies_history_passwords_sessions_and_forms_are_never_touched() {
    let f = Fake::new();
    let local = |s: &str| f.p("LOCALAPPDATA", s);
    let mut keep: Vec<PathBuf> = vec![];
    let mut junk: Vec<PathBuf> = vec![];
    for (browser, root) in [("br_edge", "Microsoft\\Edge\\User Data"), ("br_chrome", "Google\\Chrome\\User Data"), ("br_brave", "BraveSoftware\\Brave-Browser\\User Data"), ("br_vivaldi", "Vivaldi\\User Data")] {
        let _ = browser;
        for prof in ["Default", "Profile 1"] {
            let b = local(&format!("{}\\{}", root, prof));
            for c in ["Cache\\Cache_Data\\f_000001", "Code Cache\\js\\a_0", "GPUCache\\data_0"] {
                junk.push(b.join(c));
            }
            for k in ["Cookies", "Network\\Cookies", "History", "Login Data", "Login Data For Account", "Web Data", "Sessions\\Session_1", "Local Storage\\leveldb\\000003.log", "IndexedDB\\x\\data", "Bookmarks", "Preferences", "Secure Preferences", "Favicons", "Top Sites", "Extensions\\abc\\manifest.json", "Sync Data\\LevelDB\\1", "Current Session", "Autofill\\a"] {
                keep.push(b.join(k));
            }
        }
        junk.push(local(&format!("{}\\ShaderCache\\x", root)));
        keep.push(local(&format!("{}\\Local State", root)));
    }
    // Opera keeps its profile directly in the folder.
    for c in ["Cache\\Cache_Data\\o1", "Code Cache\\js\\o2", "GPUCache\\o3"] {
        junk.push(local(&format!("Opera Software\\Opera Stable\\{}", c)));
    }
    for k in ["Cookies", "History", "Login Data", "Web Data", "Network\\Cookies", "Sessions\\s", "Bookmarks"] {
        keep.push(local(&format!("Opera Software\\Opera Stable\\{}", k)));
    }
    // Firefox: caches are under Local, the profile with the secrets is under Roaming (and an oddly built local one).
    for c in ["cache2\\entries\\e1", "cache2\\doomed\\d1"] {
        junk.push(local(&format!("Mozilla\\Firefox\\Profiles\\x.default\\{}", c)));
    }
    for k in ["cookies.sqlite", "places.sqlite", "key4.db", "logins.json", "formhistory.sqlite", "sessionstore-backups\\recovery.jsonlz4", "webappsstore.sqlite", "prefs.js", "startupCache\\s", "storage\\default\\x"] {
        keep.push(local(&format!("Mozilla\\Firefox\\Profiles\\x.default\\{}", k)));
        keep.push(f.p("APPDATA", &format!("Mozilla\\Firefox\\Profiles\\x.default\\{}", k)));
    }
    for p in junk.iter().chain(keep.iter()) {
        f.put(p, 100, 1);
    }
    // A decoy: a file called Cookies hidden inside a cache folder is protected too.
    let decoy = local("Microsoft\\Edge\\User Data\\Default\\Cache\\Cookies");
    f.put(&decoy, 100, 1);
    keep.push(decoy);

    let found = f.analyze(&[]);
    let mut counted = 0;
    for c in found.iter().filter(|c| c.group == Group::Browser) {
        counted += c.files;
    }
    assert_eq!(counted as usize, junk.len(), "only the cache files are counted");

    for c in found.iter().filter(|c| c.group == Group::Browser) {
        let r = f.clean(&c.id, &[], false);
        assert_eq!(r.errors, 0);
    }
    for p in &keep {
        assert!(p.exists(), "{} must survive", p.display());
    }
    for p in &junk {
        assert!(!p.exists(), "{} should be gone", p.display());
    }
}

// ───────────────────────── filters ─────────────────────────

#[test]
fn only_old_files_in_the_temp_folders_are_counted_and_deleted() {
    let f = Fake::new();
    f.put(&f.p("TEMP", "old.tmp"), 1000, 48);
    f.put(&f.p("TEMP", "sub\\old2.tmp"), 500, 30);
    f.put(&f.p("TEMP", "new.tmp"), 4000, 2);
    f.put(&f.p("TEMP", "sub\\new2.tmp"), 4000, 23);
    let c = f.analyze(&[]);
    let t = cat(&c, "user_temp");
    assert_eq!((t.files, t.size), (2, 1500));
    assert!(t.preselected);
    let r = f.clean("user_temp", &[], false);
    assert_eq!((r.deleted, r.freed), (2, 1500));
    assert!(f.p("TEMP", "new.tmp").exists() && f.p("TEMP", "sub\\new2.tmp").exists());
    assert!(!f.p("TEMP", "old.tmp").exists());
    assert!(f.p("TEMP", "").exists(), "the Temp folder itself stays");
}

#[test]
fn empty_old_folders_are_removed_but_not_the_root() {
    let f = Fake::new();
    f.put(&f.p("TEMP", "a\\b\\c\\x.tmp"), 10, 100);
    f.put(&f.p("TEMP", "keep\\fresh.tmp"), 10, 1);
    fs::create_dir_all(f.p("TEMP", "empty\\inner")).unwrap();
    let past = SystemTime::now() - Duration::from_secs(100 * 3600);
    for d in ["a\\b\\c", "a\\b", "a", "empty\\inner", "empty"] {
        fs::File::options().write(true).custom_flags(0x0200_0000).open(f.p("TEMP", d)).unwrap().set_times(fs::FileTimes::new().set_modified(past).set_created(past)).unwrap();
    }
    f.clean("user_temp", &[], false);
    assert!(!f.p("TEMP", "a").exists());
    assert!(!f.p("TEMP", "empty").exists());
    assert!(f.p("TEMP", "keep\\fresh.tmp").exists());
    assert!(f.p("TEMP", "").exists());
}

#[test]
fn files_in_use_are_skipped() {
    let f = Fake::new();
    let busy = f.p("TEMP", "busy.tmp");
    f.put(&busy, 100, 72);
    f.put(&f.p("TEMP", "free.tmp"), 100, 72);
    // Another program holds the file without sharing.
    let _hold = fs::OpenOptions::new().read(true).share_mode(0).open(&busy).unwrap();
    let r = f.clean("user_temp", &[], false);
    assert_eq!(r.deleted, 1);
    assert_eq!(r.skipped, 1);
    assert!(busy.exists());
    assert!(!f.p("TEMP", "free.tmp").exists());
}

#[test]
fn a_running_browser_is_skipped_and_said_so() {
    let f = Fake::new();
    let file = f.p("LOCALAPPDATA", "Microsoft\\Edge\\User Data\\Default\\Cache\\Cache_Data\\f_1");
    f.put(&file, 2000, 1);
    let c = f.analyze(&["msedge.exe"]);
    let e = cat(&c, "br_edge");
    assert_eq!(e.blocked.as_deref(), Some("msedge.exe"));
    assert!(!e.preselected);
    assert_eq!(e.size, 2000, "the size is still shown");
    let r = f.clean("br_edge", &["msedge.exe"], false);
    assert_eq!(r.deleted, 0);
    assert!(r.notes.iter().any(|n| n.contains("msedge.exe")));
    assert!(file.exists());
    // Closed: cleaned.
    assert_eq!(f.clean("br_edge", &[], false).deleted, 1);
    assert!(!file.exists());
}

#[test]
fn nothing_above_safe_is_preselected() {
    let f = Fake::new();
    f.put(&f.p("LOCALAPPDATA", "npm-cache\\x"), 10, 1);
    f.put(&f.p("LOCALAPPDATA", "Microsoft\\Edge\\User Data\\Default\\Cache\\a"), 10, 1);
    f.put(&f.p("APPDATA", "discord\\Cache\\a"), 10, 1);
    f.put(&f.p("TEMP", "t.tmp"), 10, 48);
    for c in f.analyze(&[]) {
        if c.level != Level::Safe {
            assert!(!c.preselected, "{} must not be preselected", c.id);
        }
    }
    let c = f.analyze(&[]);
    assert!(cat(&c, "user_temp").preselected);
    assert!(!cat(&c, "dev_npm").preselected);
    assert!(!cat(&c, "br_edge").preselected);
}

#[test]
fn secret_files_and_user_folders_are_never_taken() {
    let f = Fake::new();
    f.put(&f.p("TEMP", "vault.kdbx"), 10, 500);
    f.put(&f.p("TEMP", "mail.pst"), 10, 500);
    f.put(&f.p("TEMP", "id.pem"), 10, 500);
    f.put(&f.p("TEMP", "plain.tmp"), 10, 500);
    f.put(&f.p("USERPROFILE", "Documents\\report.docx"), 10, 500);
    f.put(&f.p("USERPROFILE", "Downloads\\setup.exe"), 10, 500);
    let r = f.clean("user_temp", &[], false);
    assert_eq!(r.deleted, 1);
    assert!(f.p("TEMP", "vault.kdbx").exists() && f.p("TEMP", "mail.pst").exists() && f.p("TEMP", "id.pem").exists());
    assert!(f.p("USERPROFILE", "Documents\\report.docx").exists() && f.p("USERPROFILE", "Downloads\\setup.exe").exists());
}

#[test]
fn dry_run_changes_nothing() {
    let f = Fake::new();
    f.put(&f.p("TEMP", "a.tmp"), 300, 100);
    let r = f.clean("user_temp", &[], true);
    assert_eq!((r.deleted, r.freed), (1, 300));
    assert!(r.dry_run);
    assert!(f.p("TEMP", "a.tmp").exists());
}

#[test]
fn windows_folders_logs_and_dumps() {
    let f = Fake::new();
    f.put(&f.p("WINDIR", "Temp\\old.tmp"), 100, 48);
    f.put(&f.p("WINDIR", "Temp\\new.tmp"), 100, 1);
    f.put(&f.p("WINDIR", "Logs\\CBS\\CBS.log"), 200, 24 * 60);
    f.put(&f.p("WINDIR", "Logs\\DISM\\dism.log"), 200, 24 * 60);
    f.put(&f.p("WINDIR", "Logs\\Other\\x.log"), 200, 24 * 60);
    f.put(&f.p("WINDIR", "Logs\\Other\\recent.log"), 200, 24 * 5);
    f.put(&f.p("WINDIR", "Minidump\\a.dmp"), 300, 1);
    f.put(&f.p("WINDIR", "MEMORY.DMP"), 4000, 1);
    f.put(&f.p("WINDIR", "System32\\keep.dll"), 100, 9999);
    let c = f.analyze(&["tiworker.exe"]);
    let logs = cat(&c, "win_logs");
    assert_eq!(logs.files, 1, "CBS and DISM logs are excluded while servicing runs, and young logs stay");
    assert_eq!(cat(&c, "crash_system").files, 2);
    assert!(cat(&c, "win_temp").needs_admin);
    f.clean("win_logs", &["tiworker.exe"], false);
    assert!(f.p("WINDIR", "Logs\\CBS\\CBS.log").exists() && f.p("WINDIR", "Logs\\DISM\\dism.log").exists());
    assert!(!f.p("WINDIR", "Logs\\Other\\x.log").exists());
    assert!(f.p("WINDIR", "Logs\\Other\\recent.log").exists());
    // Servicing finished: the old CBS log may go.
    f.clean("win_logs", &[], false);
    assert!(!f.p("WINDIR", "Logs\\CBS\\CBS.log").exists());
    f.clean("crash_system", &[], false);
    f.clean("win_temp", &[], false);
    assert!(!f.p("WINDIR", "MEMORY.DMP").exists() && !f.p("WINDIR", "Minidump\\a.dmp").exists());
    assert!(f.p("WINDIR", "Temp\\new.tmp").exists() && !f.p("WINDIR", "Temp\\old.tmp").exists());
    assert!(f.p("WINDIR", "System32\\keep.dll").exists());
}

#[test]
fn thumbnail_rule_takes_only_cache_databases() {
    let f = Fake::new();
    let ex = f.p("LOCALAPPDATA", "Microsoft\\Windows\\Explorer");
    f.put(&ex.join("thumbcache_256.db"), 100, 1);
    f.put(&ex.join("iconcache_48.db"), 100, 1);
    f.put(&ex.join("settings.dat"), 100, 1);
    f.put(&f.p("LOCALAPPDATA", "IconCache.db"), 50, 1);
    f.put(&ex.join("sub\\thumbcache_x.db"), 100, 1);
    let r = f.clean("thumbnails", &[], false);
    assert_eq!(r.deleted, 3);
    assert!(ex.join("settings.dat").exists() && ex.join("sub\\thumbcache_x.db").exists());
}

// ───────────────────────── links and junctions ─────────────────────────

#[test]
fn a_junction_inside_a_category_is_never_followed() {
    let f = Fake::new();
    let victim = f.base.join("victim");
    f.put(&victim.join("precious.txt"), 100, 999);
    f.put(&victim.join("deep\\also.txt"), 100, 999);
    f.junction(&f.p("TEMP", "link"), &victim);
    f.put(&f.p("TEMP", "plain.tmp"), 10, 100);
    let c = f.analyze(&[]);
    let t = cat(&c, "user_temp");
    assert_eq!(t.files, 1, "files behind the junction are not counted");
    assert_eq!(t.roots[0].links, 1);
    let r = f.clean("user_temp", &[], false);
    assert_eq!(r.deleted, 1);
    assert!(victim.join("precious.txt").exists() && victim.join("deep\\also.txt").exists());
    assert!(f.p("TEMP", "link").exists(), "the link itself is left alone too");
}

#[test]
fn a_category_root_that_is_a_junction_is_refused() {
    let f = Fake::new();
    let victim = f.base.join("victim2");
    f.put(&victim.join("precious.txt"), 100, 999);
    // Replace the Temp folder with a junction to somewhere else.
    fs::remove_dir_all(f.env.get("TEMP")).unwrap();
    f.junction(&f.p("TEMP", ""), &victim);
    assert!(check_root(Path::new(f.env.get("TEMP")), &f.env).is_err());
    let c = f.analyze(&[]);
    assert!(cat(&c, "user_temp").roots[0].refused.is_some());
    assert_eq!(cat(&c, "user_temp").files, 0);
    let r = f.clean("user_temp", &[], false);
    assert_eq!(r.deleted, 0);
    assert!(victim.join("precious.txt").exists());
}

#[test]
fn a_junction_in_the_parents_cannot_lead_into_a_protected_place() {
    let f = Fake::new();
    // %LOCALAPPDATA%\npm-cache is really the user's Documents folder.
    f.put(&f.p("USERPROFILE", "Documents\\thesis.docx"), 100, 999);
    f.junction(&f.p("LOCALAPPDATA", "npm-cache"), &f.p("USERPROFILE", "Documents"));
    let c = f.analyze(&[]);
    assert_eq!(cat(&c, "dev_npm").files, 0);
    f.clean("dev_npm", &[], false);
    assert!(f.p("USERPROFILE", "Documents\\thesis.docx").exists());
    // A junction that points at a folder which is not protected is a link too: refused as a root.
    let other = f.base.join("elsewhere");
    f.put(&other.join("x.bin"), 10, 999);
    fs::create_dir_all(f.p("LOCALAPPDATA", "pip")).unwrap();
    f.junction(&f.p("LOCALAPPDATA", "pip\\Cache"), &other);
    f.clean("dev_pip", &[], false);
    assert!(other.join("x.bin").exists());
}

#[test]
fn a_relative_path_through_a_junction_is_refused() {
    let f = Fake::new();
    let victim = f.base.join("victim3");
    f.put(&victim.join("precious.txt"), 100, 999);
    f.junction(&f.p("TEMP", "j"), &victim);
    let r = rule("user_temp").unwrap();
    let root = PathBuf::from(f.env.get("TEMP"));
    let out = delete_one(&root, &Trusted::of(&root), "j\\precious.txt", r, now_secs(), &HashSet::new(), false);
    assert!(matches!(out, Outcome::Skipped(_)), "{:?}", out);
    assert!(victim.join("precious.txt").exists());
    for bad in ["..\\x", "a\\..\\..\\x", "C:\\Windows\\x", "\\\\server\\s\\x", "/x", "a//b", "a/b"] {
        assert!(!rel_ok(bad), "{}", bad);
        assert!(matches!(delete_one(&root, &Trusted::of(&root), bad, r, now_secs(), &HashSet::new(), false), Outcome::Failed(_)), "{}", bad);
    }
    assert!(rel_ok("a\\b.txt") && rel_ok("") && rel_ok("name with spaces\\x"));
}

#[test]
fn a_file_swapped_for_a_junction_after_the_scan_is_not_deleted() {
    let f = Fake::new();
    let victim = f.base.join("victim4");
    f.put(&victim.join("x.txt"), 100, 999);
    f.put(&f.p("TEMP", "d\\x.txt"), 100, 100);
    let root = PathBuf::from(f.env.get("TEMP"));
    let r = rule("user_temp").unwrap();
    let tr = Trusted::of(&root);
    let w = walk_root(&root, r, now_secs(), &HashSet::new());
    assert_eq!(w.files.len(), 1);
    // Between the listing and the deletion the folder becomes a link.
    fs::remove_dir_all(f.p("TEMP", "d")).unwrap();
    f.junction(&f.p("TEMP", "d"), &victim);
    let out = delete_one(&root, &tr, &w.files[0].rel, r, now_secs(), &HashSet::new(), false);
    assert!(matches!(out, Outcome::Skipped(_)));
    assert!(victim.join("x.txt").exists());
}

#[test]
fn a_file_that_became_young_again_is_not_deleted() {
    let f = Fake::new();
    f.put(&f.p("TEMP", "x.tmp"), 100, 100);
    let root = PathBuf::from(f.env.get("TEMP"));
    let r = rule("user_temp").unwrap();
    let tr = Trusted::of(&root);
    let w = walk_root(&root, r, now_secs(), &HashSet::new());
    // Touched after the listing.
    f.put(&f.p("TEMP", "x.tmp"), 100, 0);
    assert!(matches!(delete_one(&root, &tr, &w.files[0].rel, r, now_secs(), &HashSet::new(), false), Outcome::Skipped(_)));
    assert!(f.p("TEMP", "x.tmp").exists());
}

// ───────────────────────── roots ─────────────────────────

#[test]
fn protected_places_are_never_roots() {
    let f = Fake::new();
    let bad = |p: PathBuf| assert!(check_root(&p, &f.env).is_err(), "{} must be refused", p.display());
    bad(PathBuf::from("C:\\"));
    bad(PathBuf::from("C:"));
    bad(PathBuf::from("C:\\Users"));
    bad(PathBuf::from("\\\\server\\share\\x"));
    bad(PathBuf::from("relative\\path"));
    bad(f.p("USERPROFILE", ""));
    bad(f.p("USERPROFILE", "Documents"));
    bad(f.p("USERPROFILE", "Desktop"));
    bad(f.p("USERPROFILE", "Downloads"));
    bad(f.p("USERPROFILE", "Pictures\\x"));
    bad(f.p("USERPROFILE", "OneDrive"));
    bad(f.p("USERPROFILE", "OneDrive - Contoso\\x"));
    bad(f.p("USERPROFILE", "AppData"));
    bad(f.p("LOCALAPPDATA", ""));
    bad(f.p("APPDATA", ""));
    bad(f.p("LOCALAPPDATA", "Microsoft"));
    bad(f.p("PROGRAMDATA", ""));
    bad(f.p("PROGRAMDATA", "Microsoft"));
    bad(f.p("WINDIR", ""));
    bad(f.p("WINDIR", "System32"));
    bad(f.p("WINDIR", "Temp\\sub"));
    bad(f.p("WINDIR", "WinSxS"));
    bad(f.p("WINDIR", "Installer"));
    bad(f.p("WINDIR", "SoftwareDistribution"));
    bad(PathBuf::from("C:\\Program Files"));
    bad(PathBuf::from("C:\\Program Files\\Some App"));
    bad(crate::paths::data_dir());
    bad(crate::paths::config_dir());
    // Allowed.
    fs::create_dir_all(f.p("WINDIR", "Temp")).unwrap();
    for p in [f.p("WINDIR", "Temp"), f.p("TEMP", ""), f.p("LOCALAPPDATA", "npm-cache"), f.p("USERPROFILE", ".cargo\\registry\\cache"), f.p("PROGRAMDATA", "Microsoft\\Windows\\WER\\ReportQueue")] {
        fs::create_dir_all(&p).unwrap();
        check_root(&p, &f.env).unwrap_or_else(|e| panic!("{}: {}", p.display(), e));
    }
}

#[test]
fn the_environment_must_be_sane() {
    let f = Fake::new();
    check_env(&f.env).unwrap();
    assert!(check_env(&f.env.clone().with("USERPROFILE", "C:\\")).is_err());
    assert!(check_env(&f.env.clone().with("TEMP", "C:\\Windows")).is_err());
    assert!(check_env(&f.env.clone().with("LOCALAPPDATA", "D:\\elsewhere")).is_err());
    assert!(check_env(&f.env.clone().with("APPDATA", "relative")).is_err());
    assert!(clean(&f.env.clone().with("USERPROFILE", "C:\\"), "user_temp", None, None, now_secs(), &HashSet::new(), true).is_err());
}

#[test]
fn clean_refuses_unknown_categories_roots_and_kinds() {
    let f = Fake::new();
    let n = now_secs();
    let none = HashSet::new();
    assert!(clean(&f.env, "nope", None, None, n, &none, true).is_err());
    assert!(clean(&f.env, "recycle", None, None, n, &none, true).is_err());
    assert!(clean(&f.env, "handlers", None, None, n, &none, true).is_err());
    assert!(clean(&f.env, "user_temp", Some("C:\\Windows"), None, n, &none, true).is_err());
    assert!(clean(&f.env, "user_temp", None, Some(&["a".to_string()]), n, &none, true).is_err());
    let t = f.env.get("TEMP").to_string();
    assert!(clean(&f.env, "user_temp", Some(&t), Some(&["..\\x".to_string()]), n, &none, true).unwrap().errors == 1);
}

#[test]
fn listing_returns_the_biggest_files_first() {
    let f = Fake::new();
    f.put(&f.p("TEMP", "a.tmp"), 10, 100);
    f.put(&f.p("TEMP", "b.tmp"), 5000, 100);
    f.put(&f.p("TEMP", "c.tmp"), 300, 100);
    let t = f.env.get("TEMP").to_string();
    let (list, total) = list_files(&f.env, "user_temp", &t, now_secs(), &set(&[]), 2).unwrap();
    assert_eq!(total, 3);
    assert_eq!(list.iter().map(|h| h.rel.as_str()).collect::<Vec<_>>(), ["b.tmp", "c.tmp"]);
    assert!(list_files(&f.env, "user_temp", "C:\\Windows", now_secs(), &set(&[]), 2).is_err());
}

#[test]
fn glob_matching() {
    assert!(glob("thumbcache_*.db", "ThumbCache_256.db"));
    assert!(!glob("thumbcache_*.db", "thumbcache_256.dat"));
    assert!(glob("IconCache.db", "iconcache.db"));
    assert!(glob("*", "x"));
}

#[test]
fn running_process_list_includes_this_test() {
    let r = running_processes();
    assert!(r.iter().any(|p| p.starts_with("wipely") || p.contains("test") || p.ends_with(".exe")));
}

#[test]
fn a_file_unpacked_a_minute_ago_is_not_old_whatever_its_modified_time_says() {
    let f = Fake::new();
    // Created now, modified a year ago: what an archive or an installer leaves in Temp.
    f.put_unpacked(&f.p("TEMP", "installer\\payload.bin"), 500, 24 * 365);
    // Both times old: genuinely old.
    f.put(&f.p("TEMP", "old.tmp"), 700, 24 * 365);
    let c = f.analyze(&[]);
    let t = cat(&c, "user_temp");
    assert_eq!((t.files, t.size), (1, 700), "only the really old file counts");
    let r = f.clean("user_temp", &[], false);
    assert_eq!((r.deleted, r.freed), (1, 700));
    assert!(f.p("TEMP", "installer\\payload.bin").exists());
    assert!(!f.p("TEMP", "old.tmp").exists());
    // The same re-check right before deleting.
    let root = PathBuf::from(f.env.get("TEMP"));
    let r = rule("user_temp").unwrap();
    let out = delete_one(&root, &Trusted::of(&root), "installer\\payload.bin", r, now_secs(), &HashSet::new(), false);
    assert!(matches!(out, Outcome::Skipped(_)), "{:?}", out);
}

#[test]
fn a_parent_swapped_for_a_junction_between_the_check_and_the_delete_is_not_followed() {
    let f = Fake::new();
    let victim = f.base.join("victim5");
    f.put(&victim.join("x.txt"), 100, 24 * 400);
    f.put(&f.p("TEMP", "d\\x.txt"), 100, 24 * 400);
    let root = PathBuf::from(f.env.get("TEMP"));
    let tr = Trusted::of(&root);
    let r = rule("user_temp").unwrap();
    let (d, v) = (f.p("TEMP", "d"), victim.clone());
    // The swap happens after delete_one has looked at the path and before it opens the file.
    set_gap_hook(Some(Box::new(move || {
        fs::remove_dir_all(&d).unwrap();
        let out = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(&d).arg(&v).output().unwrap();
        assert!(out.status.success());
    })));
    let out = delete_one(&root, &tr, "d\\x.txt", r, now_secs(), &HashSet::new(), false);
    set_gap_hook(None);
    assert!(matches!(out, Outcome::Skipped(ref s) if s.contains("outside")), "{:?}", out);
    assert!(victim.join("x.txt").exists(), "the file outside the category must survive");
}

#[test]
fn read_only_files_are_deleted_through_the_handle() {
    let f = Fake::new();
    let p = f.p("TEMP", "ro.tmp");
    f.put(&p, 100, 100);
    let mut perm = fs::metadata(&p).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&p, perm).unwrap();
    let r = f.clean("user_temp", &[], false);
    assert_eq!(r.deleted, 1);
    assert!(!p.exists());
}

#[test]
fn a_folder_swapped_for_a_junction_is_not_pruned_through() {
    let f = Fake::new();
    let victim = f.base.join("victim6");
    fs::create_dir_all(&victim).unwrap();
    fs::create_dir_all(f.p("TEMP", "e")).unwrap();
    let root = PathBuf::from(f.env.get("TEMP"));
    let tr = Trusted::of(&root);
    let r = rule("user_temp").unwrap();
    let w = walk_root(&root, r, now_secs(), &HashSet::new());
    fs::remove_dir(f.p("TEMP", "e")).unwrap();
    f.junction(&f.p("TEMP", "e"), &victim);
    let dirs: Vec<(String, u64)> = w.dirs.iter().map(|(d, _)| (d.clone(), 0)).collect();
    prune_empty_dirs(&root, &tr, &dirs, r, now_secs(), &HashSet::new());
    assert!(victim.exists(), "the junction target must survive");
}

#[test]
fn a_file_open_elsewhere_is_skipped_even_when_the_other_program_shares_delete() {
    let f = Fake::new();
    let p = f.p("TEMP", "held.tmp");
    f.put(&p, 100, 100);
    // Read handle that allows read, write and delete sharing (what Rust, Go, git and Chromium do).
    let held = fs::OpenOptions::new().read(true).share_mode(7).open(&p).unwrap();
    let r = f.clean("user_temp", &[], false);
    assert_eq!((r.deleted, r.skipped), (0, 1));
    assert!(p.exists());
    // A write handle too.
    drop(held);
    let held = fs::OpenOptions::new().write(true).share_mode(7).open(&p).unwrap();
    let r = f.clean("user_temp", &[], false);
    assert_eq!(r.deleted, 0);
    assert!(p.exists());
    // Closed: cleaned.
    drop(held);
    let r = f.clean("user_temp", &[], false);
    assert_eq!(r.deleted, 1);
    assert!(!p.exists());
}
