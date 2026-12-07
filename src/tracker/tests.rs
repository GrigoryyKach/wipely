use super::*;

fn ctx() -> NoiseCtx {
    NoiseCtx {
        own_dirs: vec!["c:\\programdata\\wipely".into(), "c:\\tools\\wipely".into()],
        temp_dirs: vec!["c:\\users\\bob\\appdata\\local\\temp".into()],
        program_roots: vec!["c:\\program files".into(), "c:\\program files (x86)".into(), "c:\\programdata".into(), "c:\\users\\bob\\appdata\\local".into(), "c:\\users\\bob\\appdata\\roaming".into()],
        user_data_roots: vec!["c:\\users\\bob\\documents".into(), "c:\\users\\bob\\downloads".into()],
        start_roots: vec!["c:\\programdata\\microsoft\\windows\\start menu".into(), "c:\\users\\bob\\desktop".into()],
        no_noise: false,
    }
}

#[test]
fn background_activity_is_noise() {
    let c = ctx();
    for p in [
        "C:\\Windows\\Prefetch\\NOTEPAD.EXE-1234.pf",
        "C:\\Windows\\SoftwareDistribution\\Download\\x",
        "C:\\ProgramData\\Microsoft\\Windows Defender\\Scans\\a.db",
        "C:\\ProgramData\\Microsoft\\Search\\Data\\Applications\\Windows\\Windows.edb",
        "C:\\$Recycle.Bin\\S-1-5\\$R1",
        "C:\\System Volume Information\\x",
        "C:\\pagefile.sys",
        "C:\\$MFT",
        "C:\\Users\\bob\\AppData\\Local\\Temp\\setup123.tmp",
        "C:\\Users\\bob\\AppData\\Local\\Microsoft\\Windows\\INetCache\\a.js",
        "C:\\Users\\bob\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\f_1",
        "C:\\Users\\bob\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\x",
        "C:\\Users\\bob\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\a\\places.sqlite",
        "C:\\Users\\bob\\NTUSER.DAT.LOG1",
        "C:\\ProgramData\\Wipely\\Tracked\\a.json",
        "C:\\Tools\\Wipely\\Wipely.exe",
        "D:",
    ] {
        assert!(fs_noise(p, &c), "{} should be noise", p);
    }
    for p in ["C:\\Program Files\\Bluefin\\bluefin.exe", "C:\\Users\\bob\\AppData\\Roaming\\Bluefin\\settings.ini", "C:\\ProgramData\\Bluefin", "C:\\Users\\bob\\Desktop\\Bluefin.lnk", "D:\\Games\\Bluefin\\a.dat"] {
        assert!(!fs_noise(p, &c), "{} should be kept", p);
    }
}

#[test]
fn volatile_registry_subtrees_are_noise() {
    for k in ["HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\bam\\State", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Search"] {
        assert!(reg_noise(k), "{}", k);
    }
    for k in ["HKLM\\SOFTWARE\\Bluefin", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Bluefin", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM\\SOFTWARE\\WOW6432Node\\Bluefin\\x", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\BluefinSvc", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy"] {
        assert!(!reg_noise(k), "{}", k);
    }
}

#[test]
fn folders_are_found_in_command_lines() {
    assert_eq!(dirs_in_text("\"C:\\Program Files\\Bluefin\\unins000.exe\" /SILENT"), vec!["C:\\Program Files\\Bluefin"]);
    assert_eq!(dirs_in_text("C:\\Program Files\\Bluefin"), vec!["C:\\Program Files\\Bluefin"]);
    assert_eq!(dirs_in_text("C:\\Program Files\\Bluefin\\bluefin.exe,0"), vec!["C:\\Program Files\\Bluefin"]);
    assert_eq!(dirs_in_text("C:\\Tools\\a.exe /x"), vec!["C:\\Tools"]);
    assert!(dirs_in_text("no path here").is_empty());
}

fn private_root() -> (Hive, String) {
    (Hive::Hkcu, format!("Software\\WipelyTrackTest-{}-{}", std::process::id(), crate::util::random_hex(3)))
}

#[test]
fn registry_diff_covers_create_modify_delete_for_every_value_type() {
    let (h, root) = private_root();
    let k = Key::create(h, &root).unwrap();
    let all: Vec<(&str, Value)> = vec![
        ("sz", Value::sz("a")),
        ("exp", Value::expand_sz("%X%\\a")),
        ("dw", Value::dword(7)),
        ("qw", Value::qword(1 << 40)),
        ("bin", Value::binary(&[1, 2, 3])),
        ("multi", Value::multi_sz(&["a", "b"])),
        ("none", Value { ty: REG_NONE_T, data: vec![9] }),
    ];
    for (n, v) in &all {
        k.set(&format!("keep-{}", n), v);
        k.set(&format!("mod-{}", n), v);
        k.set(&format!("del-{}", n), v);
    }
    let roots: Roots = vec![(h, root.clone())];
    let before = snapshot_registry(&roots);
    for (n, _) in &all {
        k.set(&format!("mod-{}", n), &Value::sz("changed"));
        k.delete_value(&format!("del-{}", n));
        k.set(&format!("new-{}", n), &all.iter().find(|x| x.0 == *n).unwrap().1);
    }
    // A created subtree is reported once, at its top.
    let sub = Key::create(h, &format!("{}\\Created\\Deeper", root)).unwrap();
    sub.set("x", &Value::dword(1));
    let after = snapshot_registry(&roots);
    let d = diff_registry(&before, &after);
    let count = |f: &dyn Fn(&RegChange) -> bool| d.iter().filter(|c| f(c)).count();
    assert_eq!(count(&|c| matches!(c, RegChange::ValueCreated { name, .. } if name.starts_with("new-"))), 7);
    assert_eq!(count(&|c| matches!(c, RegChange::ValueModified { name, .. } if name.starts_with("mod-"))), 7);
    assert_eq!(count(&|c| matches!(c, RegChange::ValueDeleted { name, .. } if name.starts_with("del-"))), 7);
    assert_eq!(count(&|c| matches!(c, RegChange::KeyCreated(k) if k.ends_with("\\Created"))), 1, "only the top key of a created subtree");
    assert_eq!(count(&|c| matches!(c, RegChange::KeyCreated(_))), 1);
    assert_eq!(d.len(), 22, "nothing else: the untouched values are not reported");
    // Modified values keep the old data so that it can be restored.
    let m = d.iter().find_map(|c| match c {
        RegChange::ValueModified { name, old, .. } if name == "mod-bin" => Some(old.clone()),
        _ => None,
    });
    assert_eq!(m.unwrap().data.unwrap(), vec![1, 2, 3]);
    // Deleted keys are reported once as well.
    delete_tree(h, &format!("{}\\Created", root));
    let after2 = snapshot_registry(&roots);
    let d2 = diff_registry(&after, &after2);
    assert_eq!(d2.iter().filter(|c| matches!(c, RegChange::KeyDeleted(_))).count(), 1);
    delete_tree(h, &root);
}

#[test]
fn large_values_keep_only_a_hash() {
    let (h, root) = private_root();
    let k = Key::create(h, &root).unwrap();
    k.set("big", &Value::binary(&vec![5u8; 40_000]));
    let roots: Roots = vec![(h, root.clone())];
    let a = snapshot_registry(&roots);
    k.set("big", &Value::binary(&vec![6u8; 40_000]));
    let b = snapshot_registry(&roots);
    let d = diff_registry(&a, &b);
    match &d[0] {
        RegChange::ValueModified { old, new, .. } => assert!(old.data.is_none() && new.data.is_none()),
        x => panic!("{:?}", x),
    }
    let (items, notes, _, _) = build_items(&Inputs { fs: vec![], reg: d, new_tasks: vec![], ctx: &ctx(), tasks_dir: None });
    assert!(items.is_empty(), "a value that cannot be restored is not recorded");
    assert!(notes.iter().any(|n| n.contains("large registry values")));
    delete_tree(h, &root);
}

fn tdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("wipely-tracker-{}-{}-{}", tag, std::process::id(), crate::util::random_hex(3)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn open_ctx() -> NoiseCtx {
    NoiseCtx { no_noise: true, ..Default::default() }
}

#[test]
fn snapshot_diff_finds_created_and_changed_files() {
    let root = tdir("snap");
    std::fs::write(root.join("old.ini"), "a").unwrap();
    std::fs::write(root.join("same.txt"), "s").unwrap();
    let c = open_ctx();
    let before = snapshot_fs(&[root.clone()], &c);
    std::fs::create_dir_all(root.join("App\\bin")).unwrap();
    std::fs::write(root.join("App\\bin\\a.exe"), "x").unwrap();
    std::fs::write(root.join("old.ini"), "longer now").unwrap();
    let after = snapshot_fs(&[root.clone()], &c);
    let d = diff_fs(&before, &after);
    assert!(d.iter().any(|f| f.path.ends_with("App") && f.dir && f.created));
    assert!(d.iter().any(|f| f.path.ends_with("a.exe") && f.created));
    assert!(d.iter().any(|f| f.path.ends_with("old.ini") && !f.created));
    assert!(!d.iter().any(|f| f.path.ends_with("same.txt")));
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn unrelated_background_activity_is_low_and_not_selected() {
    let root = tdir("attr");
    let app = root.join("Bluefin");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("bluefin.exe"), "x").unwrap();
    let other = root.join("Docs\\mine.xlsx");
    std::fs::create_dir_all(other.parent().unwrap()).unwrap();
    std::fs::write(&other, "y").unwrap();
    let stray = root.join("stray.log");
    std::fs::write(&stray, "z").unwrap();
    let c = NoiseCtx { no_noise: true, user_data_roots: vec![low(&root.join("Docs").to_string_lossy())], ..Default::default() };
    // The installer registered a folder (an Inno-style uninstall value); the stray files are not tied to it.
    let (h, rkey) = private_root();
    let k = Key::create(h, &format!("{}\\Bluefin", rkey)).unwrap();
    k.set("UninstallString", &Value::sz(&format!("\"{}\\unins000.exe\" /SILENT", app.display())));
    let reg = vec![RegChange::KeyCreated(join_key(h, &format!("{}\\Bluefin", rkey)))];
    let fs = vec![
        RawFs { path: app.to_string_lossy().to_string(), dir: true, created: true },
        RawFs { path: app.join("bluefin.exe").to_string_lossy().to_string(), dir: false, created: true },
        RawFs { path: other.parent().unwrap().to_string_lossy().to_string(), dir: true, created: true },
        RawFs { path: other.to_string_lossy().to_string(), dir: false, created: true },
        RawFs { path: stray.to_string_lossy().to_string(), dir: false, created: true },
    ];
    let (items, _notes, _, _) = build_items(&Inputs { fs, reg, new_tasks: vec![], ctx: &c, tasks_dir: None });
    let get = |end: &str| items.iter().find(|i| i.target.ends_with(end)).unwrap_or_else(|| panic!("no item {}", end));
    assert_eq!(get("Bluefin").conf, Confidence::High, "the registered folder is tied to the installer");
    assert!(items.iter().all(|i| !i.target.ends_with("bluefin.exe")), "files inside a created folder are covered by it");
    assert_eq!(get("stray.log").conf, Confidence::Low);
    assert_eq!(get("Docs").conf, Confidence::Low, "a new folder among the user's documents is not tied to the installer");
    assert!(items.iter().all(|i| !i.target.ends_with("mine.xlsx")));
    assert_eq!(get("Bluefin").kind, Kind::Dir);
    // Low items are never pre-selected in any mode.
    let d = Draft { items: items.clone(), ..Default::default() };
    for it in d.ui_items().iter().filter(|i| i.confidence == Confidence::Low) {
        for m in crate::scan::Mode::ALL {
            assert!(!it.preselected(m), "{} must not be pre-selected", it.target);
        }
    }
    delete_tree(h, &rkey);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_new_folder_without_any_registry_trace_is_medium() {
    let root = tdir("portable");
    let p = root.join("Flint");
    std::fs::create_dir_all(&p).unwrap();
    std::fs::write(p.join("flint.exe"), "x").unwrap();
    let c = open_ctx();
    let fs = vec![RawFs { path: p.to_string_lossy().to_string(), dir: true, created: true }];
    let (items, _, _, _) = build_items(&Inputs { fs, reg: vec![], new_tasks: vec![], ctx: &c, tasks_dir: None });
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].conf, Confidence::Medium);
    let _ = std::fs::remove_dir_all(&root);
}
