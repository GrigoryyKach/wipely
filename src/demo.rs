//! `--demo`: invented programs, leftovers and quarantine sessions for screenshots.
//! No real registry, file or helper is touched in this mode, so no user data can reach an image.

use wipely::programs::{Arch, Program, Source};
use wipely::quarantine::{FileEntry, Manifest, QItem, Status};
use wipely::scan::{Confidence, Item, Kind};

fn p(id: u32, name: &str, publisher: &str, version: &str, date: &str, size_mb: u64, source: Source, arch: Arch, per_user: bool) -> Program {
    let root = if per_user { format!("C:\\Users\\demo\\AppData\\Local\\Programs\\{}", name) } else { format!("C:\\Program Files\\{}\\{}", publisher.split(' ').next().unwrap_or(""), name) };
    Program {
        id: format!("demo:{}", id),
        name: name.into(),
        publisher: publisher.into(),
        version: version.into(),
        install_date: date.into(),
        size_kb: Some(size_mb * 1024),
        install_location: if source == Source::Store { None } else { Some(root.clone()) },
        display_icon: None,
        uninstall_string: if source == Source::Store { None } else { Some(format!("\"{}\\uninstall.exe\" /S", root)) },
        quiet_uninstall_string: None,
        source,
        arch,
        per_user,
        key_path: if source == Source::Store { None } else { Some(format!("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{}", name.replace(' ', ""))) },
        product_code: None,
        system_component: false,
        is_update: false,
        url: Some("https://example.com".into()),
        all_values: vec![("DisplayName".into(), name.into()), ("Publisher".into(), publisher.into()), ("DisplayVersion".into(), version.into()), ("InstallLocation".into(), root)],
        store_full_name: if source == Source::Store { Some(format!("{}_{}_x64__demo", name.replace(' ', ""), version)) } else { None },
        removable: true,
    }
}

pub fn programs() -> Vec<Program> {
    vec![
        p(1, "Quartz Player", "Nordlight Software", "4.12.0", "2026-11-02", 312, Source::Win32, Arch::X64, false),
        p(2, "Orbit Notes", "Orbit Labs", "2.8.1", "2026-10-21", 148, Source::Win32, Arch::X64, true),
        p(3, "Lumen Studio", "Lumen Creative", "11.0.3", "2026-09-14", 2410, Source::Msi, Arch::X64, false),
        p(4, "Harbor VPN", "Harbor Networks", "7.3.9", "2026-12-01", 96, Source::Win32, Arch::X64, false),
        p(5, "Pixelforge", "Forge Interactive", "1.24.5", "2026-08-30", 880, Source::Win32, Arch::X86, false),
        p(6, "Nimbus Sync", "Nimbus Cloud", "5.1.0", "2026-11-25", 204, Source::Win32, Arch::X64, true),
        p(7, "Marble Editor", "Quarry Tools", "0.19.2", "2026-07-08", 410, Source::Win32, Arch::X64, true),
        p(8, "Tidal Mixer", "Tidal Audio", "3.6.0", "2026-06-17", 1230, Source::Msi, Arch::X64, false),
        p(9, "Copperbox Archive", "Copperbox", "9.2", "2026-05-03", 18, Source::Win32, Arch::X86, false),
        p(10, "Skylark Reader", "Skylark Media", "2.0.4", "2026-11-18", 62, Source::Win32, Arch::X64, true),
        p(11, "Cobalt Weather", "Cobalt Apps", "1.9.0.0", "", 0, Source::Store, Arch::Unknown, true),
        p(12, "Mosaic Calendar", "Mosaic Studio", "3.4.1.0", "", 0, Source::Store, Arch::Unknown, true),
        p(13, "Ember Terminal", "Ember Dev", "1.7.2", "2026-10-02", 74, Source::Win32, Arch::X64, true),
        p(14, "Juniper Draw", "Juniper Graphics", "8.5.0", "2026-04-12", 640, Source::Win32, Arch::X64, false),
    ]
}

fn it(id: u32, kind: Kind, target: &str, value: Option<&str>, size: u64, conf: Confidence, reason: &str) -> Item {
    let user_data = kind == Kind::File && wipely::protect::is_user_data(target);
    Item { id, kind, target: target.into(), value: value.map(|s| s.into()), size, confidence: conf, reason: reason.into(), shared_kept: false, user_data, shared_with: String::new(), shared_similar: false, listed_only: false }
}

pub fn review_items() -> Vec<Item> {
    use Confidence::*;
    let mut v = vec![
        it(1, Kind::Dir, "C:\\Program Files\\Nordlight\\Quartz Player", None, 312 << 20, High, "the program's install folder"),
        it(2, Kind::Dir, "C:\\ProgramData\\Nordlight\\Quartz Player", None, 41 << 20, High, "Nordlight\\Quartz Player matches the publisher and the program name in ProgramData"),
        it(3, Kind::Dir, "C:\\Users\\demo\\AppData\\Roaming\\Nordlight\\Quartz Player", None, 8 << 20, High, "Nordlight\\Quartz Player matches the publisher and the program name in AppData\\Roaming"),
        it(4, Kind::Dir, "C:\\Users\\demo\\AppData\\Local\\QuartzPlayer", None, 120 << 20, Medium, "the folder name matches the program name, in AppData\\Local"),
        it(5, Kind::Dir, "C:\\Users\\demo\\AppData\\Local\\Temp\\QuartzPlayer_update", None, 3 << 20, Medium, "a temporary file or folder named like the program"),
        it(6, Kind::Dir, "C:\\Program Files\\Nordlight", None, 0, Low, "the publisher's folder (shared with \"Nordlight Notes\", kept)"),
        it(7, Kind::Dir, "C:\\Users\\demo\\AppData\\Local\\Quartz", None, 5 << 20, Low, "the folder name resembles the program name, in AppData\\Local"),
        it(8, Kind::File, "C:\\Users\\demo\\AppData\\Roaming\\Nordlight\\Quartz Player\\playlist-export.zip", None, 2 << 20, Medium, "a file in the program's AppData folder"),
        it(9, Kind::RegKey, "HKLM\\SOFTWARE\\Nordlight\\Quartz Player", None, 0, High, "registry key Nordlight\\Quartz Player matches the publisher and the program name"),
        it(10, Kind::RegKey, "HKCU\\SOFTWARE\\Nordlight\\Quartz Player", None, 0, High, "registry key Nordlight\\Quartz Player matches the publisher and the program name"),
        it(11, Kind::RegKey, "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\quartz.exe", None, 0, High, "the App Paths entry points to C:\\Program Files\\Nordlight\\Quartz Player\\quartz.exe"),
        it(12, Kind::RegKey, "HKLM\\SOFTWARE\\Classes\\QuartzPlayer.Media", None, 0, High, "the ProgID's command points to C:\\Program Files\\Nordlight\\Quartz Player\\quartz.exe"),
        it(13, Kind::RegKey, "HKLM\\SOFTWARE\\Classes\\.qzm", None, 0, High, "the file type .qzm opens with the removed ProgID QuartzPlayer.Media"),
        it(14, Kind::RegValue, "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", Some("QuartzPlayerTray"), 0, High, "the autostart value points to C:\\Program Files\\Nordlight\\Quartz Player\\tray.exe"),
        it(15, Kind::RegValue, "HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules", Some("{5B1D}"), 0, High, "a firewall rule for C:\\Program Files\\Nordlight\\Quartz Player\\quartz.exe"),
        it(16, Kind::RegKey, "HKCU\\SOFTWARE\\Quartz", None, 0, Low, "the key name resembles the program name"),
        it(17, Kind::Service, "QuartzUpdateSvc", None, 0, High, "the service runs C:\\Program Files\\Nordlight\\Quartz Player\\update.exe"),
        it(18, Kind::Task, "\\Nordlight\\Quartz Player Updater", None, 0, High, "a scheduled task runs a program from the install folder"),
        it(19, Kind::Driver, "qzvirtaudio", None, 0, High, "a driver was found (C:\\Program Files\\Nordlight\\Quartz Player\\drv\\qz.sys)"),
        it(20, Kind::Shortcut, "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Quartz Player\\Quartz Player.lnk", None, 2048, High, "the shortcut points to C:\\Program Files\\Nordlight\\Quartz Player\\quartz.exe"),
        it(21, Kind::Shortcut, "C:\\Users\\demo\\Desktop\\Quartz Player.lnk", None, 2048, High, "the shortcut points to C:\\Program Files\\Nordlight\\Quartz Player\\quartz.exe"),
        it(22, Kind::Shortcut, "C:\\Users\\demo\\AppData\\Roaming\\Microsoft\\Internet Explorer\\Quick Launch\\User Pinned\\TaskBar\\Quartz Player.lnk", None, 2048, Medium, "the shortcut's target no longer exists"),
    ];
    v[5].shared_kept = true;
    v.push(Item { id: 23, kind: Kind::File, target: "C:\\Users\\demo\\AppData\\Roaming\\Nordlight\\Quartz Player\\my-songs.xlsx".into(), value: None, size: 90 << 10, confidence: Confidence::Medium, reason: "a file in the program's AppData folder".into(), shared_kept: false, user_data: true, shared_with: String::new(), shared_similar: false, listed_only: false });
    v
}

pub fn sessions() -> Vec<Manifest> {
    let q = |id: u32, kind: Kind, orig: &str, size: u64, status: Status| QItem { id, kind, original: orig.into(), value: None, payload: Some(format!("files\\{}", id)), size, sha256: "0".into(), attributes: 16, sddl: None, files: vec![FileEntry { rel: "a".into(), size, sha256: "0".into() }], status, note: String::new(), locked_by: vec![], extra: None, resolved: None };
    vec![
        Manifest {
            version: 1,
            id: "20261205-181233-4f2a".into(),
            created: 1_796_494_353,
            program: "Skylark Reader".into(),
            restore_point: "created (#412)".into(),
            reboot_needed: false,
            items: vec![
                q(1, Kind::Dir, "C:\\Program Files\\Skylark\\Reader", 62 << 20, Status::Quarantined),
                q(2, Kind::Dir, "C:\\Users\\demo\\AppData\\Roaming\\Skylark\\Reader", 9 << 20, Status::Quarantined),
                q(3, Kind::RegKey, "HKCU\\SOFTWARE\\Skylark\\Reader", 0, Status::Quarantined),
                q(4, Kind::Task, "\\Skylark\\Reader Updater", 0, Status::Quarantined),
            ],
        },
        Manifest {
            version: 1,
            id: "20261202-094501-91c0".into(),
            created: 1_796_204_701,
            program: "Copperbox Archive".into(),
            restore_point: "skipped: Windows did not create a new point".into(),
            reboot_needed: true,
            items: vec![q(1, Kind::Dir, "C:\\Program Files (x86)\\Copperbox", 18 << 20, Status::PendingReboot), q(2, Kind::RegKey, "HKLM\\SOFTWARE\\Copperbox", 0, Status::Quarantined)],
        },
        Manifest {
            version: 1,
            id: "20261120-201010-77ab".into(),
            created: 1_795_291_810,
            program: "Ember Terminal".into(),
            restore_point: "not requested".into(),
            reboot_needed: false,
            items: vec![q(1, Kind::Dir, "C:\\Users\\demo\\AppData\\Local\\Programs\\Ember", 74 << 20, Status::Restored)],
        },
    ]
}

pub fn log_lines() -> Vec<String> {
    vec![
        "2026-12-05 18:12:33 [INFO] helper started".into(),
        "2026-12-05 18:12:34 [INFO] running uninstaller: \"C:\\Program Files\\Skylark\\Reader\\unins000.exe\" /SILENT".into(),
        "2026-12-05 18:13:01 [INFO] quarantined C:\\Program Files\\Skylark\\Reader -> ...\\files\\1\\Reader".into(),
        "2026-12-05 18:13:01 [INFO] remove RegKey HKCU\\SOFTWARE\\Skylark\\Reader -> exported and deleted".into(),
        "2026-12-05 18:13:02 [INFO] remove Task \\Skylark\\Reader Updater -> exported and deleted".into(),
        "2026-12-05 18:13:02 [INFO] helper finished".into(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use wipely::scan::Mode;

    #[test]
    fn user_data_files_are_flagged_and_never_preselected() {
        let items = review_items();
        let zip = items.iter().find(|i| i.target.ends_with("playlist-export.zip")).unwrap();
        assert!(zip.user_data);
        for m in Mode::ALL {
            for i in items.iter().filter(|i| i.user_data) {
                assert!(!i.preselected(m));
            }
        }
    }
}


// ───────────────────────── cleaner ─────────────────────────

use wipely::cleaner::{self, Category, FileHit, RootInfo};
use wipely::diskclean::HandlerInfo;

fn root(path: &str, mb: u64, files: u64) -> RootInfo {
    RootInfo { path: path.into(), size: mb << 20, files, ..Default::default() }
}

fn cat(id: &str, roots: Vec<RootInfo>, blocked: Option<&str>) -> Category {
    let r = cleaner::rule(id).expect("demo category exists");
    let mut c = Category::from_rule(r);
    c.roots = roots;
    c.blocked = blocked.map(|s| s.to_string());
    c.finish();
    c
}

/// Invented analysis for screenshots: no real folder is read.
pub fn cleaner_analysis() -> (Vec<Category>, Vec<HandlerInfo>) {
    let l = "C:\\Users\\demo\\AppData\\Local";
    let mut recycle = Category::from_rule(cleaner::rule("recycle").unwrap());
    recycle.roots = vec![RootInfo { path: "C:\\".into(), size: 1_240 << 20, files: 86, ..Default::default() }, RootInfo { path: "D:\\".into(), size: 310 << 20, files: 12, ..Default::default() }];
    recycle.finish();
    let mut cats = vec![
        cat("user_temp", vec![root(&format!("{}\\Temp", l), 842, 3_112)], None),
        cat("win_temp", vec![root("C:\\Windows\\Temp", 215, 640)], None),
        cat("thumbnails", vec![root(&format!("{}\\Microsoft\\Windows\\Explorer", l), 168, 14)], None),
        cat("wer_user", vec![root(&format!("{}\\Microsoft\\Windows\\WER\\ReportArchive", l), 36, 22)], None),
        cat("crash_user", vec![root(&format!("{}\\CrashDumps", l), 640, 5)], None),
        cat("crash_system", vec![root("C:\\Windows\\Minidump", 92, 3), root("C:\\Windows\\MEMORY.DMP", 2_048, 1)], None),
        cat("win_logs", vec![root("C:\\Windows\\Logs", 124, 380)], None),
        cat("delivery_opt", vec![root("C:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache", 1_870, 212)], None),
        recycle,
        cat("dx_shader", vec![root(&format!("{}\\D3DSCache", l), 410, 96)], None),
        cat("br_edge", vec![root(&format!("{}\\Microsoft\\Edge\\User Data\\Default\\Cache", l), 890, 2_410), root(&format!("{}\\Microsoft\\Edge\\User Data\\Default\\Code Cache", l), 74, 310)], None),
        cat("br_chrome", vec![root(&format!("{}\\Google\\Chrome\\User Data\\Default\\Cache", l), 1_320, 4_020)], Some("chrome.exe")),
        cat("br_firefox", vec![root(&format!("{}\\Mozilla\\Firefox\\Profiles\\k3x9.default\\cache2", l), 436, 1_870)], None),
        cat("app_discord", vec![root("C:\\Users\\demo\\AppData\\Roaming\\discord\\Cache", 260, 780)], None),
        cat("app_spotify", vec![root(&format!("{}\\Spotify\\Storage", l), 1_024, 430)], None),
        cat("dev_npm", vec![root(&format!("{}\\npm-cache", l), 1_650, 18_400)], None),
        cat("dev_cargo", vec![root("C:\\Users\\demo\\.cargo\\registry\\cache", 2_380, 960)], None),
        cat("dev_gradle", vec![root("C:\\Users\\demo\\.gradle\\caches", 3_900, 24_000)], None),
    ];
    let h = |key: &str, name: &str, desc: &str, mb: u64| HandlerInfo { key: key.into(), name: name.into(), desc: desc.into(), size: mb << 20, ok: true, note: String::new() };
    let handlers = vec![
        h("Update Cleanup", "Windows Update Cleanup", "Windows keeps copies of all installed updates from Windows Update, even after installing newer versions of updates. Windows Update Cleanup deletes or compresses older versions of updates that are no longer needed.", 3_400),
        h("Previous Installations", "Previous Windows installation(s)", "Files from a previous Windows installation. Files and folders that may conflict with the installation of Windows have been moved to folders named Windows.old.", 11_200),
        h("Temporary Setup Files", "Setup Log Files", "Windows setup created log files. These files can help identify and troubleshoot problems that occurred during installation.", 18),
    ];
    let mut hc = Category::from_rule(cleaner::rule("handlers").unwrap());
    hc.roots = handlers.iter().map(|h| RootInfo { path: h.name.clone(), size: h.size, files: 0, ..Default::default() }).collect();
    hc.finish();
    cats.insert(10, hc);
    (cats, handlers)
}

/// A few invented file rows for the expanded view.
pub fn cleaner_files() -> Vec<FileHit> {
    [("etilqs_4f19b2c3.tmp", 212u64 << 20), ("Setup Log 2026-11-20 #001.txt", 96 << 20), ("chrome_installer.exe", 74 << 20), ("MSI3f2a1.tmp", 41 << 20), ("dotnet-install-cache.zip", 22 << 20)]
        .iter()
        .map(|(n, s)| FileHit { rel: (*n).into(), size: *s, modified: 0 })
        .collect()
}

pub fn big_found() -> wipely::bigfiles::Found {
    use wipely::bigfiles::{Entry, Found};
    let e = |p: &str, mb: u64| Entry { path: p.into(), size: mb << 20 };
    Found {
        files: vec![
            e("C:\\Users\\demo\\Videos\\holiday-2025-raw.mkv", 8_420),
            e("C:\\Games\\Starfall\\data\\assets.pak", 6_120),
            e("C:\\hiberfil.sys", 6_000),
            e("C:\\Users\\demo\\Downloads\\Win11_ISO.iso", 5_300),
            e("C:\\pagefile.sys", 4_096),
            e("C:\\Backups\\laptop-2026-10.vhdx", 3_900),
            e("C:\\Users\\demo\\AppData\\Local\\Docker\\wsl\\data\\ext4.vhdx", 3_650),
        ],
        folders: vec![e("C:\\Users\\demo", 61_300), e("C:\\Games", 38_200), e("C:\\Windows", 24_500), e("C:\\Program Files", 19_800), e("C:\\Users\\demo\\AppData", 15_400), e("C:\\ProgramData", 4_100)],
        scanned_files: 612_340,
        scanned_bytes: 214 << 30,
        cancelled: false,
    }
}

pub fn tracked_records() -> Vec<wipely::tracking::TrackedSummary> {
    vec![
        wipely::tracking::TrackedSummary { id: "t1-demo".into(), name: "Quartz Studio".into(), installer: "quartz-studio-setup.exe".into(), finished: 1_796_000_000, method: "usn".into(), files: 214, registry: 38, other: 2, link_keys: vec![], install_dir: Some("C:\\Program Files\\Nordlight\\Quartz Studio".into()), size: 412 << 20 },
        wipely::tracking::TrackedSummary { id: "t2-demo".into(), name: "Flint Notes (portable)".into(), installer: String::new(), finished: 1_795_000_000, method: "snapshot".into(), files: 41, registry: 6, other: 0, link_keys: vec![], install_dir: Some("D:\\Tools\\Flint Notes".into()), size: 58 << 20 },
    ]
}

pub fn tracked_draft() -> (String, Vec<Item>) {
    use Confidence::*;
    let items = vec![
        it(1, Kind::Dir, "C:\\Program Files\\Nordlight\\Quartz Studio", None, 412 << 20, High, "created by the installer; inside a folder the installer registered"),
        it(2, Kind::Dir, "C:\\ProgramData\\Nordlight", None, 3 << 20, Medium, "created by the installer; a new folder in a program location"),
        it(3, Kind::Shortcut, "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Quartz Studio.lnk", None, 1200, Medium, "created by the installer; a shortcut created during the install"),
        it(4, Kind::File, "C:\\Users\\demo\\AppData\\Roaming\\notes-sync.cache", None, 220 << 10, Low, "created by the installer; could not be tied to the installer"),
        it(5, Kind::RegKey, "HKLM\\SOFTWARE\\Nordlight\\Quartz Studio", None, 0, High, "created by the installer; refers to a folder the installer registered"),
        it(6, Kind::RegKey, "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\QuartzStudio", None, 0, High, "created by the installer; the program's own uninstall entry"),
        it(7, Kind::RegValue, "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", Some("QuartzStudioTray"), 0, High, "created by the installer; refers to a folder the installer registered"),
        it(8, Kind::RegValue, "HKCU\\Software\\Classes\\.qsp", Some(""), 0, Low, "changed by the installer; could not be tied to the installer"),
        it(9, Kind::Service, "QuartzUpdater", None, 0, High, "created by the installer; service; refers to a folder the installer registered"),
        it(10, Kind::Task, "\\Nordlight\\Quartz Update Check", None, 0, High, "created by the installer; runs a program in a folder the installer registered"),
    ];
    ("Quartz Studio".into(), items)
}
