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
    Item { id, kind, target: target.into(), value: value.map(|s| s.into()), size, confidence: conf, reason: reason.into(), shared_kept: false, user_data }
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
    v.push(Item { id: 23, kind: Kind::File, target: "C:\\Users\\demo\\AppData\\Roaming\\Nordlight\\Quartz Player\\my-songs.xlsx".into(), value: None, size: 90 << 10, confidence: Confidence::Medium, reason: "a file in the program's AppData folder".into(), shared_kept: false, user_data: true });
    v
}

pub fn sessions() -> Vec<Manifest> {
    let q = |id: u32, kind: Kind, orig: &str, size: u64, status: Status| QItem { id, kind, original: orig.into(), value: None, payload: Some(format!("files\\{}", id)), size, sha256: "0".into(), attributes: 16, sddl: None, files: vec![FileEntry { rel: "a".into(), size, sha256: "0".into() }], status, note: String::new(), locked_by: vec![], extra: None };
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
