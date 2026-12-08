use super::*;
use crate::ipc::{Client, Request, Response};
use crate::tracker::{NoiseCtx, TrackOpts};

fn tdir(tag: &str) -> PathBuf {
    crate::paths::test_init();
    let d = std::env::temp_dir().join(format!("wipely-tracking-{}-{}-{}", tag, std::process::id(), random_hex(3)));
    std::fs::create_dir_all(&d).unwrap();
    // CI temp folders come as 8.3 short names (RUNNER~1); the handle check compares with the long final path.
    let long = std::fs::canonicalize(&d).unwrap();
    let long = long.to_string_lossy();
    PathBuf::from(long.strip_prefix(r"\\?\").unwrap_or(&long).to_string())
}

fn item(id: u32, kind: Kind, target: &str) -> TItem {
    TItem { id, kind, change: Change::Created, target: target.into(), value: None, size: 0, mtime: 0, conf: Confidence::High, confirmed: false, why: "t".into(), old: None, new: None, members: None }
}

fn record(items: Vec<TItem>) -> TrackedRecord {
    TrackedRecord { version: 1, id: "t1-abcd".into(), name: "Bluefin".into(), installer: "setup.exe".into(), started: 1, finished: 2, method: "usn".into(), notes: vec![], link_keys: vec![], items }
}

#[test]
fn permissions_text_is_judged_strictly() {
    // What Windows prints for a folder this code created, and for a file inside it.
    assert!(acl_sddl_ok("O:BAG:SYD:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)", true).is_ok());
    assert!(acl_sddl_ok("O:SYG:SYD:PAI(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;0x1200a9;;;BU)", true).is_ok());
    assert!(acl_sddl_ok("O:BAG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)", true).is_ok());
    // Wrong owner: a normal user owns it.
    assert!(acl_sddl_ok("O:S-1-5-21-1-2-3-1001G:S-1-5-21-1-2-3-513D:P(A;;FA;;;BA)(A;;FA;;;SY)", true).is_err());
    assert!(acl_sddl_ok("O:BUG:BUD:P(A;;FA;;;BA)", true).is_err());
    // Anyone else with write access.
    assert!(acl_sddl_ok("O:BAG:SYD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;BU)", true).is_err());
    assert!(acl_sddl_ok("O:BAG:SYD:P(A;;FA;;;BA)(A;;0x1301bf;;;AU)", true).is_err());
    assert!(acl_sddl_ok("O:BAG:SYD:P(A;;FA;;;BA)(A;;FA;;;WD)", true).is_err());
    assert!(acl_sddl_ok("O:BAG:SYD:P(A;;FA;;;BA)(A;;GRGW;;;BU)", true).is_err());
    assert!(acl_sddl_ok("O:BAG:SYD:P(A;;FA;;;BA)(A;;FA;;;S-1-5-21-1-2-3-1001)", true).is_err());
    // An unprotected list that is not inherited, no list at all, deny and object entries.
    assert!(acl_sddl_ok("O:BAG:SYD:(A;;FA;;;BA)(A;;FA;;;SY)", true).is_err());
    assert!(acl_sddl_ok("O:BAG:SY", true).is_err());
    assert!(acl_sddl_ok("O:BAG:SYD:P(D;;FA;;;BU)(A;;FA;;;BA)", true).is_err());
    assert!(acl_sddl_ok("O:BAG:SYD:P(OA;;FA;;;BA)", true).is_err());
    assert!(acl_sddl_ok("O:BAG:SYD:P", true).is_err());
    // A file inherits from its folder: an unprotected list of the allowed entries is fine, a foreign entry is not.
    assert!(acl_sddl_ok("O:BAG:SYD:(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;0x1200a9;;;BU)", false).is_ok());
    assert!(acl_sddl_ok("O:BAG:SYD:(A;ID;FA;;;BA)(A;ID;FA;;;SY)(A;ID;FA;;;BU)", false).is_err());
}

#[test]
fn a_record_survives_a_round_trip_and_lists() {
    let dir = tdir("rt");
    let store = Store::test(dir.join("Tracked"));
    let mut r = record(vec![item(1, Kind::Dir, "C:\\Program Files\\Bluefin"), item(2, Kind::RegKey, "HKLM\\SOFTWARE\\Bluefin")]);
    r.items.push(TItem { kind: Kind::RegValue, target: "HKCU\\Software\\X".into(), value: Some("v".into()), change: Change::Modified, old: Some(RegData { ty: 4, hex: "07000000".into() }), new: Some(RegData { ty: 4, hex: "08000000".into() }), ..item(3, Kind::RegValue, "") });
    r.link_keys = vec!["HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Bluefin".into()];
    store.save(&r).unwrap();
    assert_eq!(store.load("t1-abcd").unwrap(), r);
    let (list, bad) = store.list();
    assert!(bad.is_empty());
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].files, list[0].registry), (1, 1), "only created items are counted");
    assert_eq!(list[0].install_dir.as_deref(), Some("C:\\Program Files\\Bluefin"));
    store.delete("t1-abcd").unwrap();
    assert!(store.load("t1-abcd").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tampered_records_are_refused() {
    let dir = tdir("tamper");
    let store = Store::test(dir.join("Tracked"));
    let good = record(vec![item(1, Kind::Dir, "C:\\Program Files\\Bluefin")]);
    store.save(&good).unwrap();
    let put = |name: &str, text: &str| std::fs::write(store.dir.join(name), text).unwrap();
    let json = serde_json::to_string(&good).unwrap();
    // Not JSON, unknown fields, wrong version, id that does not match the file name.
    put("bad1.json", "{ nope");
    put("bad2.json", &json.replace("\"version\":1", "\"version\":1,\"extra\":true"));
    put("bad3.json", &json.replace("\"version\":1", "\"version\":9"));
    put("bad4.json", &json);
    for id in ["bad1", "bad2", "bad3", "bad4"] {
        assert!(store.load(id).is_err(), "{}", id);
    }
    // Ids that try to leave the folder.
    for id in ["..\\x", "../x", "a.b", "", "a b", "C:\\x"] {
        assert!(store.load(id).is_err(), "{:?}", id);
    }
    let bad_items: Vec<(&str, TItem)> = vec![
        ("relative path", item(1, Kind::Dir, "Program Files\\x")),
        ("dot-dot", item(1, Kind::File, "C:\\Program Files\\x\\..\\..\\Windows\\a.dll")),
        ("hive", item(1, Kind::RegKey, "HKEY_USERS\\S-1\\x")),
        ("empty key", item(1, Kind::RegKey, "HKLM")),
        ("value without a name", item(1, Kind::RegValue, "HKLM\\SOFTWARE\\X")),
        ("service with a slash", item(1, Kind::Service, "a\\b")),
        ("task without a root", item(1, Kind::Task, "Microsoft\\x")),
        ("task with ..", item(1, Kind::Task, "\\a\\..\\b")),
        ("control character", item(1, Kind::File, "C:\\x\\a\u{0}b")),
        ("odd hex", TItem { value: Some("v".into()), new: Some(RegData { ty: 1, hex: "abc".into() }), ..item(1, Kind::RegValue, "HKLM\\SOFTWARE\\X") }),
        ("not hex", TItem { value: Some("v".into()), new: Some(RegData { ty: 1, hex: "zz".into() }), ..item(1, Kind::RegValue, "HKLM\\SOFTWARE\\X") }),
        ("huge data", TItem { value: Some("v".into()), new: Some(RegData { ty: 3, hex: "00".repeat(70_000) }), ..item(1, Kind::RegValue, "HKLM\\SOFTWARE\\X") }),
        ("bad type", TItem { value: Some("v".into()), new: Some(RegData { ty: 99, hex: "00".into() }), ..item(1, Kind::RegValue, "HKLM\\SOFTWARE\\X") }),
        ("modified without old", TItem { value: Some("v".into()), change: Change::Modified, new: Some(RegData { ty: 1, hex: "00".into() }), ..item(1, Kind::RegValue, "HKLM\\SOFTWARE\\X") }),
        ("registry data on a file", TItem { new: Some(RegData { ty: 1, hex: "00".into() }), ..item(1, Kind::File, "C:\\x\\a") }),
        ("modified folder", TItem { change: Change::Modified, ..item(1, Kind::Dir, "C:\\x") }),
        ("modified service", TItem { change: Change::Modified, ..item(1, Kind::Service, "x") }),
    ];
    for (what, it) in bad_items {
        let r = record(vec![it]);
        assert!(validate_record(&r, "t1-abcd").is_err(), "{} should be refused", what);
    }
    let mut dup = record(vec![item(1, Kind::Dir, "C:\\a\\b"), item(1, Kind::Dir, "C:\\a\\c")]);
    assert!(validate_record(&dup, "t1-abcd").is_err(), "duplicate ids");
    dup.items.pop();
    dup.link_keys = vec!["HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run".into()];
    assert!(validate_record(&dup, "t1-abcd").is_err(), "a link key that is not an uninstall entry");
    dup.link_keys.clear();
    dup.installer = "..\\setup.exe".into();
    assert!(validate_record(&dup, "t1-abcd").is_err(), "an installer path instead of a name");
    // A refused record never reaches the list as a record.
    let (list, bad) = store.list();
    assert_eq!(list.len(), 1);
    assert!(bad.len() >= 4);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_linked_records_folder_is_refused() {
    let dir = tdir("link");
    let real = dir.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir.join("Tracked");
    let st = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(&link).arg(&real).output().unwrap();
    assert!(st.status.success());
    let store = Store::test(link.clone());
    assert!(store.check_dir().is_err(), "the folder is a junction");
    assert!(store.save(&record(vec![])).is_err());
    assert!(store.load("t1-abcd").is_err());
    let _ = std::process::Command::new("cmd").args(["/C", "rmdir"]).arg(&link).output();
    let _ = std::fs::remove_dir_all(&dir);
}

fn others() -> Vec<Other> {
    vec![]
}

fn priv_key() -> (Hive, String) {
    (Hive::Hkcu, format!("Software\\WipelyTrackingTest-{}-{}", std::process::id(), random_hex(3)))
}

#[test]
fn old_values_come_back_only_while_the_value_is_still_the_one_the_installer_wrote() {
    let dir = tdir("restore");
    let (h, root) = priv_key();
    let key = Key::create(h, &root).unwrap();
    let kname = join_key(h, &root);
    key.set("Path", &Value::sz("new"));
    key.set("Other", &Value::sz("new"));
    let mk = |name: &str| TItem { value: Some(name.into()), change: Change::Modified, old: Some(RegData::of(&Value::sz("old"))), new: Some(RegData::of(&Value::sz("new"))), ..item(if name == "Path" { 1 } else { 2 }, Kind::RegValue, &kname) };
    let r = record(vec![mk("Path"), mk("Other")]);
    // Somebody changed "Other" after the install.
    key.set("Other", &Value::sz("mine"));
    let ev = evaluate(&r, &others());
    assert_eq!(ev.len(), 2);
    assert!(matches!(ev[0].action, Action::Restore { .. }));
    assert!(ev[0].item.selectable());
    assert!(matches!(&ev[1].action, Action::Keep(w) if w.contains("changed since")));
    assert!(!ev[1].item.selectable() && ev[1].item.listed_only);
    let mut s = Session::create("Bluefin").unwrap();
    let res = apply(&mut s, &r, &[1, 2], &others(), false);
    assert_eq!(key.get_string("Path").unwrap(), "old", "restored");
    assert_eq!(key.get_string("Other").unwrap(), "mine", "kept: it changed since the install");
    assert!(res.iter().any(|x| x.status == "set back"));
    assert!(res.iter().any(|x| x.status == "kept" && x.note.contains("changed since")));
    // The value that was replaced is in the undo copy.
    assert!(s.manifest.items.iter().any(|i| i.value.as_deref() == Some("Path")));
    // Created values go only while unchanged.
    key.set("Made", &Value::dword(5));
    let made = TItem { value: Some("Made".into()), new: Some(RegData::of(&Value::dword(5))), ..item(1, Kind::RegValue, &kname) };
    let r2 = record(vec![made.clone()]);
    key.set("Made", &Value::dword(6));
    assert!(matches!(evaluate(&r2, &others())[0].action, Action::Keep(_)));
    key.set("Made", &Value::dword(5));
    assert!(matches!(evaluate(&r2, &others())[0].action, Action::Remove(_)));
    delete_tree(h, &root);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn created_files_changed_later_and_shared_folders_are_not_selected() {
    let dir = tdir("eval");
    let app = dir.join("Bluefin");
    std::fs::create_dir_all(&app).unwrap();
    let ini = app.join("settings.ini");
    let doc = app.join("notes.docx");
    std::fs::write(&ini, "a").unwrap();
    std::fs::write(&doc, "mine").unwrap();
    let size = |p: &Path| std::fs::metadata(p).unwrap().len();
    let mt = |p: &Path| file_mtime(p);
    let mut d = item(1, Kind::Dir, &app.to_string_lossy());
    d.size = 1;
    let mut f_ini = item(2, Kind::File, &ini.to_string_lossy());
    f_ini.size = size(&ini);
    f_ini.mtime = mt(&ini);
    let mut f_doc = item(3, Kind::File, &doc.to_string_lossy());
    f_doc.size = size(&doc);
    f_doc.mtime = mt(&doc);
    let mut r = record(vec![d, f_ini, f_doc]);
    r.finished = mt(&doc);
    let ev = evaluate(&r, &others());
    assert!(ev.iter().all(|e| e.item.preselected(crate::scan::Mode::Safe) || e.item.id == 1 || e.item.id == 2), "unchanged files are selected");
    assert!(ev.iter().find(|e| e.item.id == 3).unwrap().item.preselected(crate::scan::Mode::Safe), "unchanged user file of the install is selected");
    // The user edits the document and the program adds a new one later: those are not auto-selected.
    std::fs::write(&doc, "mine, edited a lot").unwrap();
    std::fs::write(app.join("later.xlsx"), "new").unwrap();
    let t = r.finished + 100;
    let ft = std::fs::OpenOptions::new().write(true).open(app.join("later.xlsx")).unwrap();
    ft.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(t)).unwrap();
    let ev = evaluate(&r, &others());
    let by = |id: u32| ev.iter().find(|e| e.item.id == id).unwrap();
    assert!(by(3).item.user_data && !by(3).item.preselected(crate::scan::Mode::Advanced), "a changed user file is not auto-selected");
    assert!(by(1).item.user_data && !by(1).item.preselected(crate::scan::Mode::Advanced), "a folder with newer user files is not auto-selected");
    assert!(by(2).item.preselected(crate::scan::Mode::Safe), "an unchanged settings file still is");
    // Another installed program lives there: shared, kept.
    let o = vec![Other { name: "Neighbour".into(), publisher: String::new(), install_location: Some(app.to_string_lossy().to_string()), id: "n".into() }];
    let ev = evaluate(&r, &o);
    assert!(ev.iter().all(|e| e.item.shared_kept && e.item.shared_with == "Neighbour" && !e.item.selectable()));
    let mut s = Session::dry("x");
    let res = apply(&mut s, &r, &[1, 2, 3], &o, true);
    assert!(res.iter().all(|x| x.status == "kept"));
    assert!(app.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn modified_pre_existing_files_and_protected_items_are_listed_not_removed() {
    let dir = tdir("listed");
    let f = dir.join("hosts.conf");
    std::fs::write(&f, "a").unwrap();
    let mut m = item(1, Kind::File, &f.to_string_lossy());
    m.change = Change::Modified;
    let prot = item(2, Kind::File, "C:\\Windows\\System32\\kernel32.dll");
    let prot_key = item(3, Kind::RegKey, "HKLM\\SYSTEM\\CurrentControlSet\\Control");
    let r = record(vec![m, prot, prot_key]);
    let ev = evaluate(&r, &others());
    for e in &ev {
        assert!(matches!(e.action, Action::Keep(_)), "{:?}", e.item.target);
        assert!(e.item.listed_only && !e.item.selectable());
    }
    let mut s = Session::create("x").unwrap();
    let res = apply(&mut s, &r, &[1, 2, 3], &others(), false);
    assert!(res.iter().all(|x| x.status == "kept"));
    assert!(f.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_link_swapped_into_the_path_is_refused_by_the_handle_check() {
    let dir = tdir("swap");
    let victim = dir.join("victim");
    std::fs::create_dir_all(&victim).unwrap();
    std::fs::write(victim.join("keep.txt"), "x").unwrap();
    let app = dir.join("App");
    let st = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(&app).arg(&victim).output().unwrap();
    assert!(st.status.success());
    assert!(verify_target_by_handle(&app.to_string_lossy()).is_err(), "a junction in place of the folder");
    assert!(verify_target_by_handle(&app.join("keep.txt").to_string_lossy()).is_err(), "a path through a junction");
    assert!(verify_target_by_handle(&victim.to_string_lossy()).is_ok());
    let _ = std::process::Command::new("cmd").args(["/C", "rmdir"]).arg(&app).output();
    let _ = std::fs::remove_dir_all(&dir);
}

/// The whole path in the helper's own code with a private folder and a private registry key:
/// start, an install happens, finish, review, save, scan the record, uninstall from it.
#[test]
fn a_tracked_install_is_recorded_and_removed_exactly() {
    let dir = tdir("e2e");
    let area = dir.join("area");
    std::fs::create_dir_all(&area).unwrap();
    std::fs::write(area.join("neighbour.dat"), "n").unwrap();
    let (h, root) = priv_key();
    let base = Key::create(h, &root).unwrap();
    base.set("Setting", &Value::sz("before"));
    base.set("Untouched", &Value::dword(1));
    let opts = TrackOpts { reg_roots: vec![(h, root.clone())], fs_roots: vec![area.clone()], use_usn: false, tasks_dir: None, ctx: NoiseCtx { no_noise: true, ..Default::default() } };
    let c = Client::local();
    let Client::Local(st) = &c else { unreachable!() };
    {
        let mut g = st.lock().unwrap();
        g.test_opts = Some(opts);
        g.test_store = Some(Store::test(dir.join("Tracked")));
    }
    let id = match c.call(Request::TrackStart { name: "Bluefin".into(), installer: "setup.exe".into() }).unwrap() {
        Response::TrackStarted { id, method, notes, stats } => {
            assert_eq!(method, "snapshot");
            assert!(stats.reg_values >= 2 && stats.reg_keys >= 1);
            let _ = notes;
            id
        }
        r => panic!("{:?}", r),
    };
    // The "installer" runs: files, a registry key that names the folder, a modified value, and background noise elsewhere.
    let app = area.join("Bluefin");
    std::fs::create_dir_all(app.join("bin")).unwrap();
    std::fs::write(app.join("bin\\bluefin.exe"), "exe").unwrap();
    std::fs::write(app.join("data.docx"), "shipped sample").unwrap();
    let k = Key::create(h, &format!("{}\\Bluefin", root)).unwrap();
    k.set("InstallLocation", &Value::sz(&app.to_string_lossy()));
    Key::open_write(h, &root).unwrap().set("Setting", &Value::sz("after"));
    std::fs::write(area.join("background.log"), "noise").unwrap();
    let draft = match c.call(Request::TrackFinish { id: id.clone() }).unwrap() {
        Response::TrackDraft { items, notes, .. } => {
            assert!(notes.iter().any(|n| n.contains("do not say which program")), "the result is honest about attribution");
            items
        }
        r => panic!("{:?}", r),
    };
    let find = |end: &str| draft.iter().find(|i| i.target.ends_with(end)).unwrap_or_else(|| panic!("missing {}", end));
    assert_eq!(find("Bluefin").confidence, Confidence::High);
    assert_eq!(find("background.log").confidence, Confidence::Low, "unrelated activity is Low");
    assert!(!find("background.log").preselected(crate::scan::Mode::Advanced));
    let setting = draft.iter().find(|i| i.value.as_deref() == Some("Setting")).unwrap();
    assert!(setting.reason.contains("changed"));
    // The user unticks the stray log and keeps the rest.
    let keep: Vec<u32> = draft.iter().filter(|i| !i.target.ends_with("background.log")).map(|i| i.id).collect();
    let rid = match c.call(Request::TrackSave { id: id.clone(), keep, name: "Bluefin 2.0".into() }).unwrap() {
        Response::TrackSaved { record_id } => record_id,
        r => panic!("{:?}", r),
    };
    let Response::TrackedList { records, .. } = c.call(Request::TrackList).unwrap() else { panic!() };
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].name, "Bluefin 2.0");
    let Response::Scan { result } = c.call(Request::TrackedScan { record_id: rid.clone(), others: vec![] }).unwrap() else { panic!() };
    assert!(result.items.iter().all(|i| i.confidence == Confidence::High));
    assert!(result.items.iter().any(|i| i.selectable() && i.target.ends_with("Bluefin") && i.kind == Kind::Dir));
    let ids: Vec<u32> = result.items.iter().filter(|i| i.selectable()).map(|i| i.id).collect();
    let q = c.call(Request::Quarantine { program: "Bluefin".into(), restore_point: String::new(), items: vec![], dry_run: false, tracked: Some(crate::track_ipc::TrackedSel { record_id: rid.clone(), item_ids: ids, others: vec![] }) }).unwrap();
    let Response::Quarantine { results, .. } = q else { panic!("{:?}", q) };
    assert!(results.iter().all(|r| r.ok), "{:?}", results);
    assert!(!app.exists(), "the created folder is gone");
    assert!(area.join("neighbour.dat").exists() && area.join("background.log").exists(), "everything else stays");
    assert!(!key_exists(h, &format!("{}\\Bluefin", root)), "the created key is gone");
    assert_eq!(base.get_string("Setting").unwrap(), "before", "the modified value is back");
    assert_eq!(base.get_dword("Untouched"), Some(1));
    let Response::TrackedList { records, .. } = c.call(Request::TrackList).unwrap() else { panic!() };
    assert!(records.is_empty(), "a record with nothing left to do is dropped");
    delete_tree(h, &root);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cancel_changes_nothing_and_a_second_session_is_refused() {
    let dir = tdir("cancel");
    let area = dir.join("area");
    std::fs::create_dir_all(&area).unwrap();
    let opts = TrackOpts { reg_roots: vec![], fs_roots: vec![area.clone()], use_usn: false, tasks_dir: None, ctx: NoiseCtx { no_noise: true, ..Default::default() } };
    let c = Client::local();
    let Client::Local(st) = &c else { unreachable!() };
    {
        let mut g = st.lock().unwrap();
        g.test_opts = Some(opts);
        g.test_store = Some(Store::test(dir.join("Tracked")));
    }
    let Response::TrackStarted { id, .. } = c.call(Request::TrackStart { name: "X".into(), installer: "a.exe".into() }).unwrap() else { panic!() };
    assert!(matches!(c.call(Request::TrackStart { name: "Y".into(), installer: "b.exe".into() }).unwrap(), Response::Err { .. }));
    std::fs::write(area.join("made-by-installer.txt"), "x").unwrap();
    assert!(matches!(c.call(Request::TrackCancel { id }).unwrap(), Response::Ok));
    assert!(area.join("made-by-installer.txt").exists(), "cancel never touches the PC");
    let Response::TrackedList { records, .. } = c.call(Request::TrackList).unwrap() else { panic!() };
    assert!(records.is_empty());
    assert!(std::fs::read_dir(dir.join("Tracked")).unwrap().next().is_none(), "no session file is left behind");
    // The window can only name sessions by safe ids and installers by file names.
    for bad in [Request::TrackFinish { id: "..\\x".into() }, Request::TrackStart { name: "X".into(), installer: "C:\\x\\setup.exe".into() }, Request::TrackedScan { record_id: "a/b".into(), others: vec![] }] {
        assert!(matches!(c.call(bad).unwrap(), Response::Err { .. }));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn programs_list_links_records_to_entries() {
    let s = TrackedSummary { id: "t1-a".into(), name: "Bluefin".into(), installer: "s.exe".into(), finished: 1, method: "usn".into(), files: 1, registry: 1, other: 0, link_keys: vec!["HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Bluefin".into()], install_dir: Some("C:\\Program Files\\Bluefin".into()), size: 5 };
    let t = TrackedSummary { id: "t2-b".into(), link_keys: vec![], name: "Flint".into(), ..s.clone() };
    let mut progs = vec![crate::programs::Program { id: "w1".into(), name: "Bluefin".into(), key_path: Some("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Bluefin".into()), ..crate::programs::Program::blank() }];
    merge_tracked(&mut progs, &[s, t]);
    assert_eq!(progs.len(), 2);
    assert_eq!(tracked_marker(&progs[0]).as_deref(), Some("t1-a"), "the entry is linked to its record");
    assert_eq!(progs[1].source, crate::programs::Source::Tracked);
    assert_eq!(tracked_marker(&progs[1]).as_deref(), Some("t2-b"));
}

#[test]
fn the_folder_gets_admin_only_permissions_and_a_foreign_folder_is_refused() {
    let dir = tdir("acl");
    // A folder made by this code: the access list is the strict one; the owner is whoever created it.
    let mine = Store { dir: dir.join("Tracked"), enforce: true };
    let made = mine.ensure();
    let sddl = get_sddl(&mine.dir).expect("permissions readable");
    let owner_fixed = format!("O:BA{}", &sddl[sddl.find("G:").or(sddl.find("D:")).unwrap()..]);
    assert!(acl_sddl_ok(&owner_fixed, true).is_ok(), "the access list written by the helper passes the check: {}", sddl);
    if crate::ipc::is_elevated() {
        assert!(made.is_ok(), "{:?}", made);
    } else {
        assert!(made.unwrap_err().contains("owner"), "created by a normal user: the owner is wrong, so it is refused");
        assert!(mine.save(&record(vec![])).is_err() && mine.load("t1-abcd").is_err());
    }
    // A folder somebody else prepared (normal inherited permissions, the user can write): refused.
    let foreign = dir.join("Foreign");
    std::fs::create_dir_all(&foreign).unwrap();
    let st = Store { dir: foreign.clone(), enforce: true };
    assert!(st.check_dir().is_err());
    assert!(st.save(&record(vec![])).is_err());
    assert!(st.list().1.len() == 1 && st.list().0.is_empty());
    std::fs::write(foreign.join("t1-abcd.json"), serde_json::to_string(&record(vec![])).unwrap()).unwrap();
    assert!(st.load("t1-abcd").is_err(), "a record in a folder with the wrong permissions is never read");
    let _ = std::fs::remove_dir_all(&dir);
}

fn with_members(mut t: TItem, m: Members) -> TItem {
    t.members = Some(m);
    t
}

#[test]
fn a_shared_vendor_folder_keeps_what_another_program_added_later() {
    let dir = tdir("vendor");
    let vendor = dir.join("Vendor");
    std::fs::create_dir_all(vendor.join("AppA\\data")).unwrap();
    std::fs::write(vendor.join("AppA\\app.exe"), "a").unwrap();
    std::fs::write(vendor.join("AppA\\data\\a.dat"), "a").unwrap();
    std::fs::write(vendor.join("common.dll"), "c").unwrap();
    let t = with_members(item(1, Kind::Dir, &vendor.to_string_lossy()), dir_members(&vendor));
    let r = record(vec![t]);
    // Nothing else there: the whole folder goes, as before, and it is a normal pre-selected item.
    let ev = evaluate(&r, &others());
    assert!(matches!(ev[0].action, Action::Remove(_)) && !ev[0].item.user_data);
    // Another program of the vendor installs later, and puts a file into a recorded sub folder too.
    std::fs::create_dir_all(vendor.join("AppB")).unwrap();
    std::fs::write(vendor.join("AppB\\b.exe"), "b").unwrap();
    std::fs::write(vendor.join("AppA\\data\\b-plugin.dat"), "b").unwrap();
    let ev = evaluate(&r, &others());
    let Action::Parts(parts) = &ev[0].action else { panic!("expected parts, got {:?}", ev[0].action) };
    let root = vendor.to_string_lossy().to_string();
    let names: Vec<String> = parts.iter().map(|p| p.target.replace(&root, "")).collect();
    assert!(names.contains(&"\\common.dll".to_string()) && names.contains(&"\\AppA\\app.exe".to_string()) && names.contains(&"\\AppA\\data\\a.dat".to_string()), "{:?}", names);
    assert!(!names.iter().any(|n| n.contains("AppB") || n.contains("b-plugin")), "{:?}", names);
    assert!(!names.contains(&"\\AppA".to_string()) && !names.contains(&"\\AppA\\data".to_string()), "folders that hold foreign files are entered, not removed");
    assert!(ev[0].item.reason.contains("only the recorded parts") && ev[0].item.preselected(crate::scan::Mode::Safe));
    let mut s = Session::create("Bluefin").unwrap();
    let res = apply(&mut s, &r, &[1], &others(), false);
    assert!(res.iter().all(|x| x.ok), "{:?}", res);
    assert!(vendor.exists() && vendor.join("AppB\\b.exe").exists() && vendor.join("AppA\\data\\b-plugin.dat").exists(), "the neighbour survives");
    assert!(!vendor.join("common.dll").exists() && !vendor.join("AppA\\app.exe").exists() && !vendor.join("AppA\\data\\a.dat").exists());
    // Only the neighbour is left: the folder is listed and kept.
    let ev = evaluate(&r, &others());
    assert!(matches!(&ev[0].action, Action::Keep(w) if w.contains("did not create")), "{:?}", ev[0].action);
    // A record without a list, or with a cut-short list, cannot prove anything: not pre-selected.
    for m in [None, Some(Members { truncated: true, ..Default::default() })] {
        let mut t = item(1, Kind::Dir, &vendor.to_string_lossy());
        t.members = m;
        let ev = evaluate(&record(vec![t]), &others());
        assert!(!ev[0].item.preselected(crate::scan::Mode::Advanced) && ev[0].item.reason.contains("cannot show"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_shared_vendor_key_keeps_what_another_program_added_later() {
    let dir = tdir("vkey");
    let (h, root) = priv_key();
    let vendor = Key::create(h, &root).unwrap();
    Key::create(h, &format!("{}\\AppA", root)).unwrap().set("Path", &Value::sz("a"));
    Key::create(h, &format!("{}\\AppA\\Sub", root)).unwrap().set("x", &Value::dword(1));
    vendor.set("Version", &Value::sz("1"));
    let kname = join_key(h, &root);
    let r = record(vec![with_members(item(1, Kind::RegKey, &kname), key_members(&kname))]);
    assert!(matches!(evaluate(&r, &others())[0].action, Action::Remove(_)));
    // The neighbour adds its own sub key and a value, and a key inside the recorded one.
    Key::create(h, &format!("{}\\AppB", root)).unwrap().set("Path", &Value::sz("b"));
    vendor.set("Telemetry", &Value::sz("on"));
    Key::create(h, &format!("{}\\AppA\\Sub\\Mine", root)).unwrap().set("y", &Value::dword(2));
    let ev = evaluate(&r, &others());
    let Action::Parts(parts) = &ev[0].action else { panic!("expected parts, got {:?}", ev[0].action) };
    assert!(parts.iter().any(|p| p.kind == Kind::RegValue && p.value.as_deref() == Some("Version")));
    assert!(parts.iter().any(|p| p.kind == Kind::RegValue && p.value.as_deref() == Some("Path") && p.target.ends_with("AppA")));
    assert!(!parts.iter().any(|p| p.target.contains("AppB") || p.value.as_deref() == Some("Telemetry") || p.target.ends_with("Mine")), "{:?}", parts);
    assert!(!parts.iter().any(|p| p.kind == Kind::RegKey && (p.target.ends_with("AppA") || p.target.ends_with("Sub"))), "keys that hold foreign data are entered");
    let mut s = Session::create("Bluefin").unwrap();
    let res = apply(&mut s, &r, &[1], &others(), false);
    assert!(res.iter().all(|x| x.ok), "{:?}", res);
    assert!(key_exists(h, &root) && key_exists(h, &format!("{}\\AppB", root)) && key_exists(h, &format!("{}\\AppA\\Sub\\Mine", root)));
    assert_eq!(vendor.get_string("Telemetry").unwrap(), "on", "the neighbour's value stays");
    assert!(vendor.get("Version").is_none() && Key::open(h, &format!("{}\\AppA", root)).unwrap().get("Path").is_none());
    delete_tree(h, &root);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn members_are_validated_strictly() {
    let mut f = item(1, Kind::File, "C:\\Program Files\\Bluefin\\a.exe");
    f.members = Some(Members::default());
    assert!(validate_item(&f).is_err(), "a file has no members");
    let mut d = item(1, Kind::Dir, "C:\\Program Files\\Bluefin");
    d.members = Some(Members { list: vec!["..\\Windows".into()], ..Default::default() });
    assert!(validate_item(&d).is_err());
    d.members = Some(Members { vals: vec![("".into(), "v".into())], ..Default::default() });
    assert!(validate_item(&d).is_err(), "a folder has no registry values");
    d.members = Some(Members { list: vec!["a\\b.txt".into()], ..Default::default() });
    assert!(validate_item(&d).is_ok());
    let mut big = Members::default();
    big.list = vec!["x".into(); MAX_MEMBERS + 1];
    d.members = Some(big);
    assert!(validate_item(&d).is_err());
}

/// The window (not elevated) lists the records although the folders cannot be secured by it. Before 1.0.2 every
/// request for the list first ran `secure::ensure_roots`, which an ordinary user cannot do (error 5, then 1307), so the
/// list came back as an error that the window threw away.
#[test]
fn an_unelevated_window_reads_the_list_when_the_folders_cannot_be_secured() {
    let dir = tdir("window-read");
    let store = Store::test(dir.join("Tracked"));
    store.save(&record(vec![item(1, Kind::Dir, r"D:\Games\Bluefin")])).unwrap();
    crate::secure::ROOTS_REFUSED.with(|r| *r.borrow_mut() = Some(crate::secure::refusal(&dir, "it cannot be opened (error 5)")));
    let mut st = crate::ipc::HelperState { test_store: Some(store), ..Default::default() };
    // The window: reads without repairing anything.
    match crate::ipc::handle_as(&mut st, Request::TrackList, false) {
        Response::TrackedList { records, problems } => {
            assert_eq!(records.len(), 1);
            assert!(problems.is_empty());
        }
        other => panic!("the window got {:?} instead of the list", other),
    }
    assert!(matches!(crate::ipc::handle_as(&mut st, Request::TrackedScan { record_id: "t1-abcd".into(), others: vec![] }, false), Response::Scan { .. }));
    // The elevated helper still secures the folders first, and refuses when it cannot.
    assert!(matches!(crate::ipc::handle_as(&mut st, Request::TrackList, true), Response::Err { .. }));
    crate::secure::ROOTS_REFUSED.with(|r| *r.borrow_mut() = None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_missing_records_folder_is_an_empty_list() {
    let dir = tdir("window-none");
    let mut st = crate::ipc::HelperState { test_store: Some(Store::test(dir.join("Tracked"))), ..Default::default() };
    match crate::ipc::handle_as(&mut st, Request::TrackList, false) {
        Response::TrackedList { records, problems } => assert!(records.is_empty() && problems.is_empty()),
        other => panic!("{:?}", other),
    }
    let _ = std::fs::remove_dir_all(&dir);
}
