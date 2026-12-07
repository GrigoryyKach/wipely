//! Sandbox scenarios of the junk cleaner. They create junk in every category, analyse, clean and verify.
//! Like the other scenarios they run only inside Windows Sandbox (`run_scenario` checks the user name),
//! so the real Recycle Bin and the real Disk Cleanup handlers are only ever driven there.

use super::*;
use crate::cleaner::{self, Env};
use crate::diskclean;
use crate::util::{now_secs, wide_path};
use std::os::windows::fs::{FileTimesExt, OpenOptionsExt};
use std::time::{Duration, SystemTime};

fn put(path: &Path, size: usize, age_h: u64) -> bool {
    if let Some(d) = path.parent() {
        if std::fs::create_dir_all(d).is_err() {
            return false;
        }
    }
    if std::fs::write(path, vec![9u8; size]).is_err() {
        return false;
    }
    let t = SystemTime::now() - Duration::from_secs(age_h * 3600);
    std::fs::File::options().write(true).open(path).and_then(|f| f.set_times(std::fs::FileTimes::new().set_modified(t).set_created(t))).is_ok()
}

/// (category, file, size, age in hours, should be deleted)
type Plan = Vec<(&'static str, PathBuf, usize, u64, bool)>;

fn plan(env: &Env) -> (Plan, Vec<PathBuf>) {
    let at = |k: &str, rel: &str| PathBuf::from(env.get(k)).join(rel);
    let l = |rel: &str| at("LOCALAPPDATA", rel);
    let ro = |rel: &str| at("APPDATA", rel);
    let w = |rel: &str| at("WINDIR", rel);
    let u = |rel: &str| at("USERPROFILE", rel);
    let t = |rel: &str| at("TEMP", rel);
    let chromium = |base: &str, cat: &'static str| (cat, l(&format!("{}\\Default\\Cache\\Cache_Data\\wipely_f1", base)), 5000usize, 1u64, true);
    let plan: Plan = vec![
        ("user_temp", t("wipely-old\\a.tmp"), 4000, 72, true),
        ("user_temp", t("wipely-new.tmp"), 4000, 1, false),
        ("user_temp", t("wipely-secret.kdbx"), 100, 72, false),
        ("user_temp", t("wipely-unpacked\\payload.bin"), 100, 0, false),
        ("thumbnails", l("Microsoft\\Windows\\Explorer\\thumbcache_wipelytest.db"), 3000, 1, true),
        ("wer_user", l("Microsoft\\Windows\\WER\\ReportArchive\\WipelyTest\\Report.wer"), 2000, 1, true),
        ("wer_system", at("PROGRAMDATA", "Microsoft\\Windows\\WER\\ReportArchive\\WipelyTest\\Report.wer"), 2000, 1, true),
        ("crash_user", l("CrashDumps\\wipelytest.dmp"), 6000, 1, true),
        ("crash_system", w("Minidump\\wipelytest.dmp"), 6000, 1, true),
        ("win_temp", w("Temp\\wipely-old.tmp"), 4000, 72, true),
        ("win_temp", w("Temp\\wipely-new.tmp"), 4000, 1, false),
        ("win_logs", w("Logs\\WipelyTest\\old.log"), 3000, 24 * 40, true),
        ("win_logs", w("Logs\\WipelyTest\\recent.log"), 3000, 24, false),
        ("delivery_opt", w("ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache\\wipelytest.bin"), 8000, 1, true),
        ("dx_shader", l("D3DSCache\\wipelytest.bin"), 2500, 1, true),
        chromium("Microsoft\\Edge\\User Data", "br_edge"),
        chromium("Google\\Chrome\\User Data", "br_chrome"),
        chromium("BraveSoftware\\Brave-Browser\\User Data", "br_brave"),
        chromium("Vivaldi\\User Data", "br_vivaldi"),
        ("br_opera", l("Opera Software\\Opera Stable\\Cache\\Cache_Data\\wipely_f1"), 5000, 1, true),
        ("br_firefox", l("Mozilla\\Firefox\\Profiles\\wipely.default\\cache2\\entries\\wipely_e1"), 5000, 1, true),
        ("app_discord", ro("discord\\Cache\\Cache_Data\\wipely_f1"), 1500, 1, true),
        ("app_teams", ro("Microsoft\\Teams\\Cache\\wipely_f1"), 1500, 1, true),
        ("app_spotify", l("Spotify\\Storage\\wipely_f1"), 1500, 1, true),
        ("app_slack", ro("Slack\\Cache\\wipely_f1"), 1500, 1, true),
        ("dev_npm", l("npm-cache\\_cacache\\wipely_f1"), 1500, 1, true),
        ("dev_pnpm", l("pnpm\\store\\v3\\wipely_f1"), 1500, 1, true),
        ("dev_yarn", l("Yarn\\Cache\\wipely_f1"), 1500, 1, true),
        ("dev_pip", l("pip\\Cache\\wipely_f1"), 1500, 1, true),
        ("dev_cargo", u(".cargo\\registry\\cache\\wipely_f1.crate"), 1500, 1, true),
        ("dev_nuget", l("NuGet\\http-cache\\wipely_f1"), 1500, 1, true),
        ("dev_gradle", u(".gradle\\caches\\wipely_f1"), 1500, 1, true),
        ("dev_maven", u(".m2\\repository\\wipely\\x.jar"), 1500, 1, true),
    ];
    // Everything a user would hate to lose, next to the caches. None of it may change.
    let mut keep: Vec<PathBuf> = vec![u("Documents\\wipely-keep.docx"), u("Downloads\\wipely-keep.zip"), u("Desktop\\wipely-keep.txt")];
    for base in ["Microsoft\\Edge\\User Data", "Google\\Chrome\\User Data", "BraveSoftware\\Brave-Browser\\User Data", "Vivaldi\\User Data"] {
        for k in ["Cookies", "History", "Login Data", "Web Data", "Network\\Cookies", "Sessions\\wipely_s", "Local Storage\\leveldb\\000003.log", "Bookmarks", "Preferences"] {
            keep.push(l(&format!("{}\\Default\\{}", base, k)));
        }
    }
    for k in ["Cookies", "History", "Login Data", "Web Data", "Bookmarks"] {
        keep.push(l(&format!("Opera Software\\Opera Stable\\{}", k)));
    }
    for k in ["cookies.sqlite", "places.sqlite", "key4.db", "logins.json", "formhistory.sqlite", "sessionstore-backups\\recovery.jsonlz4"] {
        keep.push(l(&format!("Mozilla\\Firefox\\Profiles\\wipely.default\\{}", k)));
    }
    // A decoy that carries a sensitive name inside a cache folder.
    keep.push(l("Microsoft\\Edge\\User Data\\Default\\Cache\\Cookies"));
    keep.push(t("wipely-secret.kdbx"));
    (plan, keep)
}

fn clean_via(client: &Client, cat: &str, dry: bool) -> Result<cleaner::CleanResult, String> {
    match client.call(Request::Clean { category: cat.to_string(), root: None, rels: None, dry_run: dry }) {
        Ok(Response::Cleaned { result }) => Ok(result),
        Ok(Response::Err { message }) => Err(message),
        Ok(_) => Err("unexpected answer".into()),
        Err(e) => Err(e),
    }
}

/// Puts a file into the Recycle Bin the way Explorer does.
fn recycle_file(path: &Path) -> bool {
    use windows_sys::Win32::UI::Shell::{FO_DELETE, SHFILEOPSTRUCTW, SHFileOperationW};
    let mut from: Vec<u16> = wide_path(path);
    from.push(0);
    unsafe {
        let mut op: SHFILEOPSTRUCTW = std::mem::zeroed();
        op.wFunc = FO_DELETE;
        op.pFrom = from.as_ptr();
        // FOF_SILENT | FOF_NOCONFIRMATION | FOF_ALLOWUNDO | FOF_NOERRORUI
        op.fFlags = 0x0004 | 0x0010 | 0x0040 | 0x0400;
        SHFileOperationW(&mut op) == 0 && op.fAnyOperationsAborted == 0
    }
}

pub(super) fn sc_cleaner_all() -> Report {
    let mut r = Report::new("cleaner_all");
    let env = Env::current();
    let (plan, keep) = plan(&env);
    // 1. Junk in every category, and things that must survive.
    let mut made = 0;
    for (_, p, size, age, _) in &plan {
        if put(p, *size, *age) {
            made += 1;
        }
    }
    r.check("junk files created in every category", made == plan.len(), format!("{} of {}", made, plan.len()));
    for k in &keep {
        put(k, 300, 24 * 90);
    }
    // Created just now but carrying a modified time from a year ago, like a file unpacked by an installer: must stay.
    {
        let p = PathBuf::from(env.get("TEMP")).join("wipely-unpacked\\payload.bin");
        let year_ago = SystemTime::now() - Duration::from_secs(365 * 86400);
        let ok = std::fs::File::options().write(true).open(&p).and_then(|f| f.set_times(std::fs::FileTimes::new().set_modified(year_ago))).is_ok();
        r.check("an unpacked-looking file was prepared (new creation time, old modified time)", ok, "");
    }
    // A browser that is running keeps its cache: a copy of ping.exe called chrome.exe stands in for it.
    let fake_dir = PathBuf::from(env.get("TEMP")).join("wipely-fake-browser");
    let _ = std::fs::create_dir_all(&fake_dir);
    let fake_exe = fake_dir.join("chrome.exe");
    let ping = PathBuf::from(env.get("WINDIR")).join("System32\\PING.EXE");
    let mut child = std::fs::copy(&ping, &fake_exe).ok().and_then(|_| std::process::Command::new(&fake_exe).args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().ok());
    std::thread::sleep(Duration::from_millis(800));
    let now = now_secs();
    let running = cleaner::running_processes();
    r.check("the stand-in browser process is visible", running.contains("chrome.exe"), "");
    // 2. Analysis.
    let t0 = std::time::Instant::now();
    let found = cleaner::analyze(&env, now, &running);
    let bins = diskclean::recycle_query();
    let handlers = diskclean::handlers_list(40);
    r.note(format!("analysis (files, bin, handlers) took {:.1} s", t0.elapsed().as_secs_f32()));
    for c in &found {
        let want: u64 = plan.iter().filter(|(cat, _, _, _, del)| *cat == c.id && *del).map(|(_, _, s, _, _)| *s as u64).sum();
        if want > 0 {
            r.check(&format!("analysis finds {}", c.id), c.size >= want, format!("size {} wanted at least {}", c.size, want));
        }
        if c.level != cleaner::Level::Safe {
            r.check(&format!("{} is not preselected", c.id), !c.preselected, "");
        }
    }
    let chrome = found.iter().find(|c| c.id == "br_chrome");
    r.check("a running browser blocks its category", chrome.is_some_and(|c| c.blocked.as_deref() == Some("chrome.exe") && !c.preselected), "");
    r.check("the analysis changed nothing", plan.iter().all(|(_, p, ..)| p.exists()), "");
    r.note(format!("Recycle Bin drives: {}; handlers listed: {:?}", bins.len(), handlers.iter().map(|h| (h.key.as_str(), h.ok, h.size)).collect::<Vec<_>>()));
    r.check("handlers are only from the allow-list", handlers.iter().all(|h| cleaner::HANDLER_ALLOWLIST.contains(&h.key.as_str())), "");
    // 3. Dry run through the helper: counts, but nothing is deleted.
    let local = Client::local();
    let helper = ipc::connect_helper();
    let Ok(helper) = helper else {
        r.check("connect_helper works", false, helper.err().unwrap_or_default());
        return r.finish();
    };
    for c in found.iter().filter(|c| c.blocked.is_none() && c.size > 0) {
        let client = if c.needs_admin { &helper } else { &local };
        match clean_via(client, &c.id, true) {
            Ok(res) => r.check(&format!("dry run {}", c.id), res.dry_run && res.deleted >= 1, format!("{} files", res.deleted)),
            Err(e) => r.check(&format!("dry run {}", c.id), false, e),
        }
    }
    r.check("the dry run deleted nothing", plan.iter().all(|(_, p, ..)| p.exists()), "");
    // A file another program holds open (sharing everything, including delete) must be skipped, then cleaned once closed.
    let held_path = PathBuf::from(env.get("TEMP")).join("wipely-held.tmp");
    put(&held_path, 200, 72);
    let held = std::fs::OpenOptions::new().read(true).share_mode(7).open(&held_path);
    let held_res = clean_via(&local, "user_temp", false);
    r.check("a file held open with FILE_SHARE_DELETE is skipped", held.is_ok() && held_path.exists() && held_res.is_ok(), format!("{:?}", held_res.map(|x| (x.deleted, x.skipped))));
    drop(held);
    // 4. The real cleaning. The running browser first: it must be skipped.
    let skipped = cleaner::clean(&env, "br_chrome", None, None, now, &running, false);
    r.check("cleaning a running browser is refused politely", skipped.as_ref().is_ok_and(|x| x.deleted == 0 && !x.notes.is_empty()), format!("{:?}", skipped.map(|x| x.notes)));
    let chrome_file = plan.iter().find(|(c, ..)| *c == "br_chrome").map(|(_, p, ..)| p.clone()).unwrap();
    r.check("its cache file is still there", chrome_file.exists(), "");
    if let Some(c) = child.as_mut() {
        let _ = c.kill();
        let _ = c.wait();
    }
    std::thread::sleep(Duration::from_millis(500));
    let mut total_freed = 0;
    for c in &found {
        if c.size == 0 {
            continue;
        }
        let client = if c.needs_admin { &helper } else { &local };
        match clean_via(client, &c.id, false) {
            Ok(res) => {
                total_freed += res.freed;
                r.check(&format!("cleaned {}", c.id), res.deleted >= 1 && res.errors == 0, format!("{} files, {} B, {} skipped, {} errors {:?}", res.deleted, res.freed, res.skipped, res.errors, res.notes));
            }
            Err(e) => r.check(&format!("cleaned {}", c.id), false, e),
        }
    }
    r.note(format!("freed {} bytes in the sandbox", total_freed));
    r.check("the released file is cleaned afterwards", !held_path.exists(), "");
    for (cat, p, _, _, del) in &plan {
        if *del {
            r.check(&format!("{}: junk is gone", cat), !p.exists(), p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default());
        } else {
            r.check(&format!("{}: young or secret file stays", cat), p.exists(), p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default());
        }
    }
    let lost: Vec<String> = keep.iter().filter(|p| !p.exists()).map(|p| p.display().to_string().replace(&env.get("USERPROFILE").to_string(), "%USERPROFILE%")).collect();
    r.check("cookies, history, logins, sessions, forms and the user's documents are untouched", lost.is_empty(), format!("{:?}", lost));
    // 5. The Recycle Bin, through the helper's request.
    let bin_file = PathBuf::from(env.get("USERPROFILE")).join("Documents\\wipely-bin-test.txt");
    put(&bin_file, 5000, 1);
    let moved = recycle_file(&bin_file);
    let before: u64 = diskclean::recycle_query().iter().map(|b| b.items).sum();
    r.check("a file was put in the Recycle Bin", moved && before >= 1 && !bin_file.exists(), format!("{} items", before));
    match local.call(Request::CleanRecycle { dry_run: false }) {
        Ok(Response::Cleaned { result }) => r.check("the Recycle Bin was emptied", result.errors == 0 && result.deleted >= 1, format!("{:?}", result)),
        other => r.check("the Recycle Bin was emptied", false, format!("{:?}", other.map(|_| ()))),
    }
    let after: u64 = diskclean::recycle_query().iter().map(|b| b.items).sum();
    r.check("the Recycle Bin is empty afterwards", after == 0, format!("{} items", after));
    // 6. Windows' own cleanup handlers, driven for real in the Sandbox.
    let keys: Vec<String> = handlers.iter().map(|h| h.key.clone()).collect();
    if keys.is_empty() {
        r.note("this Sandbox image has none of the allow-listed Disk Cleanup handlers");
    } else {
        match helper.call(Request::CleanHandlers { keys: keys.clone(), dry_run: false }) {
            Ok(Response::Cleaned { result }) => {
                r.note(format!("handlers: {:?}", result.notes));
                r.check("the Windows handlers ran", result.deleted + result.errors == keys.len() as u64, format!("{} ran, {} failed", result.deleted, result.errors));
            }
            other => r.check("the Windows handlers ran", false, format!("{:?}", other.map(|_| ()))),
        }
    }
    // 7. Strangers are refused by the helper.
    r.check("the helper refuses a free path as a root", matches!(helper.call(Request::Clean { category: "user_temp".into(), root: Some("C:\\Windows\\System32".into()), rels: None, dry_run: true }), Ok(Response::Err { .. })), "");
    r.check("the helper refuses unknown categories", matches!(helper.call(Request::Clean { category: "everything".into(), root: None, rels: None, dry_run: true }), Ok(Response::Err { .. })), "");
    r.check("the helper refuses relative paths that climb out", matches!(helper.call(Request::Clean { category: "user_temp".into(), root: Some(env.get("TEMP").to_string()), rels: Some(vec!["..\\..\\Documents\\wipely-keep.docx".into()]), dry_run: false }), Ok(Response::Err { .. })), "");
    r.check("and the user's document is still there", PathBuf::from(env.get("USERPROFILE")).join("Documents\\wipely-keep.docx").exists(), "");
    let _ = helper.call(Request::Shutdown);
    let _ = std::fs::remove_dir_all(&fake_dir);
    r.finish()
}

pub(super) fn mklink(link: &Path, target: &Path) -> bool {
    if let Some(d) = link.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(link).arg(target).output().map(|o| o.status.success()).unwrap_or(false)
}

pub(super) fn sc_cleaner_links() -> Report {
    let mut r = Report::new("cleaner_links");
    let env = Env::current();
    let victim = PathBuf::from("C:\\wipely-victim");
    let victim_file = victim.join("precious\\do-not-touch.txt");
    r.check("victim files created", put(&victim_file, 100, 24 * 400) && put(&victim.join("also.txt"), 100, 24 * 400), "");
    let docs = PathBuf::from(env.get("USERPROFILE")).join("Documents");
    let doc = docs.join("wipely-thesis.docx");
    put(&doc, 100, 24 * 400);
    let local = Client::local();
    let helper = ipc::connect_helper();
    // 1. A junction inside the user's Temp pointing at the victim.
    let link1 = PathBuf::from(env.get("TEMP")).join("wipely-link");
    r.check("junction made in Temp", mklink(&link1, &victim), "");
    put(&PathBuf::from(env.get("TEMP")).join("wipely-plain.tmp"), 100, 72);
    match clean_via(&local, "user_temp", false) {
        Ok(res) => r.check("user_temp cleaned and counted the link as skipped", res.errors == 0, format!("{:?}", res)),
        Err(e) => r.check("user_temp cleaned", false, e),
    }
    r.check("files behind the Temp junction survive", victim_file.exists() && victim.join("also.txt").exists(), "");
    r.check("the plain file went", !PathBuf::from(env.get("TEMP")).join("wipely-plain.tmp").exists(), "");
    // 2. The npm cache folder replaced by a junction to Documents.
    let npm = PathBuf::from(env.get("LOCALAPPDATA")).join("npm-cache");
    let _ = std::fs::remove_dir_all(&npm);
    r.check("junction made for npm-cache", mklink(&npm, &docs), "");
    let res = clean_via(&local, "dev_npm", false);
    r.check("a category root that is a junction is not cleaned", res.as_ref().map(|x| x.deleted == 0).unwrap_or(true), format!("{:?}", res.map(|x| (x.deleted, x.skipped, x.notes))));
    r.check("the user's document survives the junction root", doc.exists(), "");
    // 3. A junction inside Windows\Temp, cleaned by the helper.
    if let Ok(h) = &helper {
        let link3 = PathBuf::from(env.get("WINDIR")).join("Temp\\wipely-link");
        r.check("junction made in Windows Temp", mklink(&link3, &victim), "");
        put(&PathBuf::from(env.get("WINDIR")).join("Temp\\wipely-plain.tmp"), 100, 72);
        let res = clean_via(h, "win_temp", false);
        r.check("win_temp cleaned through the helper", res.as_ref().map(|x| x.errors == 0).unwrap_or(false), format!("{:?}", res.map(|x| (x.deleted, x.skipped, x.notes))));
        r.check("files behind the Windows Temp junction survive", victim_file.exists() && victim.join("also.txt").exists(), "");
        let _ = h.call(Request::Shutdown);
    } else {
        r.check("connect_helper works", false, helper.err().unwrap_or_default());
    }
    // Remove the links first (never the targets through them), then the rest.
    for l in [&link1, &npm, &PathBuf::from(env.get("WINDIR")).join("Temp\\wipely-link")] {
        let _ = std::fs::remove_dir(l);
    }
    r.check("the victim folder is complete at the end", victim_file.exists() && doc.exists(), "");
    r.finish()
}

/// Host mode: analysis only. Writes sizes and counts (no paths) to a file under %TEMP%.
pub(super) fn host_cleaner_report(path: &Path) -> i32 {
    let temp = env("TEMP");
    if !crate::protect::is_inside(&path.to_string_lossy(), &temp) {
        eprintln!("The report must be written under the temp folder.");
        return 2;
    }
    let t0 = std::time::Instant::now();
    let e = Env::current();
    let running = cleaner::running_processes();
    let mut cats = cleaner::analyze(&e, now_secs(), &running);
    let files_secs = t0.elapsed().as_secs_f32();
    let t1 = std::time::Instant::now();
    let bins = diskclean::recycle_query();
    let bin_secs = t1.elapsed().as_secs_f32();
    let t2 = std::time::Instant::now();
    let handlers = diskclean::handlers_list(30);
    let handler_secs = t2.elapsed().as_secs_f32();
    #[derive(Serialize)]
    struct Row {
        id: String,
        level: String,
        admin: bool,
        roots: usize,
        files: u64,
        mb: f64,
        blocked: Option<String>,
        unreadable_folders: bool,
        refused_roots: usize,
        links_skipped: u64,
        preselected: bool,
    }
    cats.sort_by(|a, b| b.size.cmp(&a.size));
    let rows: Vec<Row> = cats
        .iter()
        .map(|c| Row {
            id: c.id.clone(),
            level: format!("{:?}", c.level),
            admin: c.needs_admin,
            roots: c.roots.len(),
            files: c.files,
            mb: c.size as f64 / 1048576.0,
            blocked: c.blocked.clone(),
            unreadable_folders: c.roots.iter().any(|r| r.denied),
            refused_roots: c.roots.iter().filter(|r| r.refused.is_some()).count(),
            links_skipped: c.roots.iter().map(|r| r.links).sum(),
            preselected: c.preselected && c.size > 0,
        })
        .collect();
    #[derive(Serialize)]
    struct H {
        key: String,
        answered: bool,
        mb: f64,
        note: String,
    }
    #[derive(Serialize)]
    struct Out {
        analysis_seconds_files: f32,
        analysis_seconds_recycle: f32,
        analysis_seconds_handlers: f32,
        total_mb_files: f64,
        categories: Vec<Row>,
        recycle_drives: Vec<(String, f64, u64)>,
        handlers: Vec<H>,
    }
    let out = Out {
        analysis_seconds_files: files_secs,
        analysis_seconds_recycle: bin_secs,
        analysis_seconds_handlers: handler_secs,
        total_mb_files: cats.iter().map(|c| c.size).sum::<u64>() as f64 / 1048576.0,
        categories: rows,
        recycle_drives: bins.iter().map(|b| (b.drive.clone(), b.size as f64 / 1048576.0, b.items)).collect(),
        handlers: handlers.iter().map(|h| H { key: h.key.clone(), answered: h.ok, mb: h.size as f64 / 1048576.0, note: h.note.clone() }).collect(),
    };
    let json = serde_json::to_string_pretty(&out).unwrap_or_default();
    match std::fs::write(path, json) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("cannot write the report: {}", e);
            1
        }
    }
}
