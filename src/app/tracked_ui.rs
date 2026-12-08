//! The Tracked installs page: start a tracked install, follow it, review the result, keep the records.
//! The window never touches the registry or files for tracking: the elevated helper takes the baseline and the diff.
//! The installer is started here, without extra rights, like a double click.

use super::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use wipely::ipc::{Request, Response};
use wipely::procwatch;
use wipely::scan::Kind as SKind;
use wipely::tracker::Stats;
use wipely::tracking::TrackedSummary;

pub(super) struct DraftData {
    pub id: String,
    pub name: String,
    pub method: String,
    pub notes: Vec<String>,
    pub items: Vec<Item>,
    pub stats: Stats,
}

pub(super) enum TrackMsg {
    Records(Vec<TrackedSummary>, Vec<String>),
    /// The list could not be read: the text of the reason. The list already shown stays.
    RecordsFailed(String),
    Picked(PathBuf),
    Started(Result<String, String>),
    Tick { files: u64, wrapped: bool, alive: usize },
    Finishing,
    Draft(Result<DraftData, String>),
    Saved(Result<String, String>),
    /// The session was cancelled or discarded: back to the start.
    Gone(Option<String>),
}

pub(super) struct ReviewState {
    pub d: DraftData,
    pub name: String,
    pub sel: HashSet<u32>,
}

pub(super) enum Stage {
    Idle,
    Preparing(String),
    Running { name: String, with_installer: bool, files: u64, alive: usize, wrapped: bool, since: std::time::Instant },
    Finishing,
    Review(ReviewState),
    Failed(String),
}

impl Default for Stage {
    fn default() -> Self {
        Stage::Idle
    }
}

#[derive(Default)]
pub(super) struct TrackUi {
    pub stage: Stage,
    pub records: Vec<TrackedSummary>,
    pub problems: Vec<String>,
    pub load_error: Option<String>,
    pub loaded: bool,
    pub stop: Arc<AtomicBool>,
    pub cancel: Arc<AtomicBool>,
    pub forget: Option<String>,
    /// An unfinished session of an earlier run: (id, name).
    pub recover: Option<(String, String)>,
    pub saved: bool,
}

fn marker_path() -> PathBuf {
    wipely::paths::config_dir().join("tracking-pending.json")
}

fn marker_write(id: &str, name: &str) {
    let _ = std::fs::create_dir_all(wipely::paths::config_dir());
    let _ = std::fs::write(marker_path(), serde_json::json!({ "id": id, "name": name }).to_string());
}

fn marker_remove() {
    let _ = std::fs::remove_file(marker_path());
}

pub(super) fn marker_read() -> Option<(String, String)> {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(marker_path()).ok()?).ok()?;
    let id = v.get("id")?.as_str()?.to_string();
    let name = v.get("name")?.as_str()?.chars().take(200).collect::<String>();
    // Only a well-formed id is ever sent to the helper.
    (!id.is_empty() && id.len() < 80 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')).then_some((id, name))
}

fn pick_installer(title: &str, setup: &str, all: &str) -> Option<PathBuf> {
    use windows_sys::Win32::UI::Controls::Dialogs::*;
    let mut file = [0u16; 1024];
    let filter: Vec<u16> = format!("{}\0*.exe;*.msi\0{}\0*.*\0\0", setup, all).encode_utf16().collect();
    let t = wipely::util::wide(title);
    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file.as_mut_ptr();
    ofn.nMaxFile = file.len() as u32;
    ofn.lpstrTitle = t.as_ptr();
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER;
    if unsafe { GetOpenFileNameW(&mut ofn) } != 0 { Some(wipely::util::from_wide_path(&file)) } else { None }
}

fn bad(r: Response) -> String {
    match r {
        Response::Err { message } => message,
        _ => "unexpected answer from the helper".into(),
    }
}

/// Reads the tracked records. They are readable without elevation. A failure is a message, never an empty list.
pub(super) fn read_records() -> TrackMsg {
    match Client::local().call(Request::TrackList) {
        Ok(Response::TrackedList { records, problems }) => TrackMsg::Records(records, problems),
        Ok(r) => TrackMsg::RecordsFailed(bad(r)),
        Err(e) => TrackMsg::RecordsFailed(e),
    }
}

impl App {
    pub(super) fn load_records(&mut self, ctx: &egui::Context) {
        if self.demo() {
            self.track.records = demo::tracked_records();
            self.track.load_error = None;
            self.track.loaded = true;
            return;
        }
        self.track.loaded = true;
        let (tx, ctx) = (self.tx.clone(), ctx.clone());
        std::thread::spawn(move || {
            let _ = tx.send(Msg::Track(read_records()));
            ctx.request_repaint();
        });
    }

    /// Starts a session. `installer` is None when the user runs the installer by hand.
    pub(super) fn start_track(&mut self, ctx: &egui::Context, installer: Option<PathBuf>) {
        let name = installer.as_ref().and_then(|p| p.file_stem()).map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| self.s().t_btn_manual.to_string());
        self.track.stop = Arc::new(AtomicBool::new(false));
        self.track.cancel = Arc::new(AtomicBool::new(false));
        self.track.saved = false;
        self.track.stage = Stage::Preparing(name.clone());
        if self.demo() {
            self.track.stage = Stage::Running { name, with_installer: installer.is_some(), files: 1840, alive: 2, wrapped: false, since: std::time::Instant::now() };
            return;
        }
        let (tx, ctx, slot) = (self.tx.clone(), ctx.clone(), self.client.clone());
        let (stop, cancel) = (self.track.stop.clone(), self.track.cancel.clone());
        let connecting = self.s().st_connecting.to_string();
        std::thread::spawn(move || {
            let send = |m: TrackMsg| {
                let _ = tx.send(Msg::Track(m));
                ctx.request_repaint();
            };
            let client = match App::get_client(&slot, false, &tx, &connecting) {
                Ok(c) => c,
                Err(e) => return send(TrackMsg::Started(Err(e))),
            };
            let file_name = installer.as_ref().and_then(|p| p.file_name()).map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            let id = match client.call(Request::TrackStart { name: name.clone(), installer: file_name }) {
                Ok(Response::TrackStarted { id, .. }) => id,
                Ok(r) => return send(TrackMsg::Started(Err(bad(r)))),
                Err(e) => return send(TrackMsg::Started(Err(e))),
            };
            marker_write(&id, &name);
            send(TrackMsg::Started(Ok(id.clone())));
            let mut watcher = None;
            if let Some(path) = &installer {
                if let Err(e) = procwatch::shell_open(path) {
                    let _ = client.call(Request::TrackCancel { id: id.clone() });
                    marker_remove();
                    return send(TrackMsg::Gone(Some(e)));
                }
                watcher = Some(procwatch::Watcher::new(std::process::id()));
            }
            let (mut quiet, mut n, mut files, mut wrapped) = (None::<std::time::Instant>, 0u32, 0u64, false);
            loop {
                if cancel.load(Ordering::SeqCst) {
                    let _ = client.call(Request::TrackCancel { id: id.clone() });
                    marker_remove();
                    return send(TrackMsg::Gone(None));
                }
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let mut alive = 0;
                if let Some(w) = watcher.as_mut() {
                    let p = w.poll();
                    alive = p.alive;
                    if p.seen && p.alive == 0 {
                        // A short quiet period: a setup may start its next step a moment after the last one ends.
                        let q = quiet.get_or_insert_with(std::time::Instant::now);
                        if q.elapsed().as_secs() >= 4 {
                            break;
                        }
                    } else {
                        quiet = None;
                    }
                }
                if n % 4 == 0 {
                    if let Ok(Response::TrackStatus { files: f, wrapped: w }) = client.call(Request::TrackStatus { id: id.clone() }) {
                        files = f;
                        wrapped = w;
                    }
                }
                n += 1;
                send(TrackMsg::Tick { files, wrapped, alive });
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            send(TrackMsg::Finishing);
            let res = match client.call(Request::TrackFinish { id: id.clone() }) {
                Ok(Response::TrackDraft { id, name, method, notes, items, stats }) => Ok(DraftData { id, name, method, notes, items, stats }),
                Ok(r) => Err(bad(r)),
                Err(e) => Err(e),
            };
            send(TrackMsg::Draft(res));
        });
    }

    /// Finishes a session that an earlier run left behind (only the file changes can be recovered).
    pub(super) fn resume_track(&mut self, ctx: &egui::Context) {
        let Some((id, name)) = self.track.recover.take() else { return };
        self.page = Page::Tracked;
        self.track.stage = Stage::Finishing;
        let (tx, ctx, slot) = (self.tx.clone(), ctx.clone(), self.client.clone());
        let connecting = self.s().st_connecting.to_string();
        std::thread::spawn(move || {
            let res = App::get_client(&slot, false, &tx, &connecting).and_then(|c| match c.call(Request::TrackResume { id })? {
                Response::TrackDraft { id, method, notes, items, stats, .. } => Ok(DraftData { id, name, method, notes, items, stats }),
                r => Err(bad(r)),
            });
            let _ = tx.send(Msg::Track(TrackMsg::Draft(res)));
            ctx.request_repaint();
        });
    }

    pub(super) fn discard_recovered(&mut self) {
        // The leftover session file is tiny and is removed by the helper after a week; no elevation just for that.
        marker_remove();
        self.track.recover = None;
    }

    fn save_track(&mut self, ctx: &egui::Context) {
        let Stage::Review(r) = &self.track.stage else { return };
        let keep: Vec<u32> = r.d.items.iter().filter(|i| r.sel.contains(&i.id)).map(|i| i.id).collect();
        let (id, name) = (r.d.id.clone(), r.name.trim().to_string());
        if self.demo() {
            self.track.stage = Stage::Idle;
            self.track.saved = true;
            return;
        }
        let (tx, ctx, slot) = (self.tx.clone(), ctx.clone(), self.client.clone());
        let connecting = self.s().st_connecting.to_string();
        std::thread::spawn(move || {
            let res = App::get_client(&slot, false, &tx, &connecting).and_then(|c| match c.call(Request::TrackSave { id, keep, name })? {
                Response::TrackSaved { record_id } => Ok(record_id),
                r => Err(bad(r)),
            });
            let _ = tx.send(Msg::Track(TrackMsg::Saved(res)));
            ctx.request_repaint();
        });
    }

    fn drop_draft(&mut self, ctx: &egui::Context) {
        let Stage::Review(r) = &self.track.stage else { return };
        let id = r.d.id.clone();
        self.track.stage = Stage::Idle;
        marker_remove();
        if self.demo() {
            return;
        }
        let (tx, slot, ctx) = (self.tx.clone(), self.client.clone(), ctx.clone());
        std::thread::spawn(move || {
            if let Ok(c) = App::get_client(&slot, false, &tx, "") {
                let _ = c.call(Request::TrackCancel { id });
            }
            ctx.request_repaint();
        });
    }

    fn forget_record(&mut self, ctx: &egui::Context, id: String) {
        if self.demo() {
            self.track.records.retain(|r| r.id != id);
            return;
        }
        let (tx, slot, ctx) = (self.tx.clone(), self.client.clone(), ctx.clone());
        let connecting = self.s().st_connecting.to_string();
        std::thread::spawn(move || {
            let _ = App::get_client(&slot, false, &tx, &connecting).and_then(|c| c.call(Request::TrackedForget { record_id: id }));
            let _ = tx.send(Msg::Track(read_records()));
            ctx.request_repaint();
        });
    }

    pub(super) fn on_track_msg(&mut self, ctx: &egui::Context, m: TrackMsg) {
        match m {
            TrackMsg::Records(r, bad) => {
                self.track.records = r;
                self.track.problems = bad;
                self.track.load_error = None;
                self.track.loaded = true;
            }
            TrackMsg::RecordsFailed(e) => {
                self.track.load_error = Some(e);
                self.track.loaded = true;
            }
            TrackMsg::Picked(p) => self.start_track(ctx, Some(p)),
            TrackMsg::Started(Ok(_)) => {
                if let Stage::Preparing(name) = &self.track.stage {
                    self.track.stage = Stage::Running { name: name.clone(), with_installer: false, files: 0, alive: 0, wrapped: false, since: std::time::Instant::now() };
                }
            }
            TrackMsg::Started(Err(e)) => self.track.stage = Stage::Failed(e),
            TrackMsg::Tick { files: f, wrapped: w, alive: a } => {
                if let Stage::Running { files, wrapped, alive, with_installer, .. } = &mut self.track.stage {
                    (*files, *wrapped, *alive) = (f, w, a);
                    *with_installer = *with_installer || a > 0;
                }
            }
            TrackMsg::Finishing => self.track.stage = Stage::Finishing,
            TrackMsg::Draft(Ok(d)) => {
                let sel = d.items.iter().filter(|i| i.preselected(Mode::Moderate)).map(|i| i.id).collect();
                let name = d.name.clone();
                self.track.stage = Stage::Review(ReviewState { d, name, sel });
            }
            TrackMsg::Draft(Err(e)) => {
                marker_remove();
                self.track.stage = Stage::Failed(e);
            }
            TrackMsg::Saved(Ok(_)) => {
                marker_remove();
                self.track.stage = Stage::Idle;
                self.track.saved = true;
                self.load_records(ctx);
                self.reload(ctx);
            }
            TrackMsg::Saved(Err(e)) => self.track.stage = Stage::Failed(e),
            TrackMsg::Gone(e) => self.track.stage = e.map(Stage::Failed).unwrap_or(Stage::Idle),
        }
    }

    pub(super) fn tracked_page(&mut self, ui: &mut Ui, p: &Pal, ctx: &egui::Context) {
        let s = self.s();
        if !self.track.loaded {
            self.load_records(ctx);
        }
        ui.label(RichText::new(s.nav_tracked).font(theme::medium(22.0)).color(p.text));
        ui.add_space(8.0);
        match &self.track.stage {
            Stage::Idle => self.track_idle(ui, p, ctx),
            Stage::Preparing(_) => {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.add(egui::Spinner::new().size(16.0).color(p.accent));
                    body(ui, s.t_preparing, p);
                });
                ui.add_space(12.0);
                if theme::button(ui, s.cancel, Btn::Secondary, p).clicked() {
                    self.track.cancel.store(true, Ordering::SeqCst);
                }
            }
            Stage::Running { .. } => self.track_running(ui, p, ctx),
            Stage::Finishing => {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.add(egui::Spinner::new().size(16.0).color(p.accent));
                    body(ui, s.t_finishing, p);
                });
            }
            Stage::Review(_) => self.track_review(ui, p, ctx),
            Stage::Failed(e) => {
                let e = e.clone();
                ui.add(egui::Label::new(RichText::new(wipely::msg::tr(&e, self.lang.code())).font(theme::reg(13.5)).color(p.negative)).wrap());
                ui.add_space(10.0);
                if theme::button(ui, s.close, Btn::Secondary, p).clicked() {
                    self.track.stage = Stage::Idle;
                }
            }
        }
    }

    fn track_idle(&mut self, ui: &mut Ui, p: &Pal, ctx: &egui::Context) {
        let s = self.s();
        ui.set_max_width(760.0);
        body(ui, s.t_intro, p);
        ui.add_space(12.0);
        if !self.cfg.track_installs {
            theme::hint(ui, s.t_off, p);
        } else {
            let (mut pick, mut manual) = (false, false);
            ui.horizontal(|ui| {
                pick = theme::button(ui, s.t_btn_install, Btn::Primary, p).clicked();
                manual = theme::button(ui, s.t_btn_manual, Btn::Secondary, p).clicked();
            });
            ui.add_space(4.0);
            theme::hint(ui, s.t_drop, p);
            if pick {
                let (tx, ctx, title, setup, all) = (self.tx.clone(), ctx.clone(), s.t_pick.to_string(), s.t_pick_setup.to_string(), s.t_pick_all.to_string());
                std::thread::spawn(move || {
                    if let Some(f) = pick_installer(&title, &setup, &all) {
                        let _ = tx.send(Msg::Track(TrackMsg::Picked(f)));
                        ctx.request_repaint();
                    }
                });
            }
            if manual {
                self.start_track(ctx, None);
            }
            let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect());
            if let Some(f) = dropped.into_iter().find(|f| f.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("msi"))) {
                self.start_track(ctx, Some(f));
            }
        }
        if self.track.saved {
            ui.add_space(8.0);
            ui.label(RichText::new(s.t_saved).font(theme::reg(13.5)).color(p.positive));
        }
        if !self.track.problems.is_empty() {
            ui.add_space(8.0);
            ui.add(egui::Label::new(RichText::new(s.t_problems.replace("{n}", &self.track.problems.len().to_string())).font(theme::reg(13.0)).color(p.warning)).wrap());
        }
        if let Some(e) = self.track.load_error.clone() {
            ui.add_space(8.0);
            let text = s.t_load_failed.replace("{reason}", &wipely::msg::tr(&e, self.lang.code()));
            ui.add(egui::Label::new(RichText::new(text).font(theme::reg(13.5)).color(p.negative)).wrap());
            ui.add_space(6.0);
            if theme::button(ui, s.t_retry, Btn::Secondary, p).clicked() {
                self.track.load_error = None;
                self.load_records(ctx);
            }
        }
        ui.add_space(16.0);
        if self.track.records.is_empty() {
            if self.track.load_error.is_none() {
                theme::hint(ui, s.t_none, p);
            }
            return;
        }
        let mut uninstall: Option<String> = None;
        let mut forget: Option<String> = None;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for r in &self.track.records {
                ui.push_id(&r.id, |ui| theme::card(p).inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.label(RichText::new(&r.name).font(theme::medium(15.0)).color(p.text));
                            theme::meta(ui, &if r.installer.is_empty() { wipely::util::format_local(r.finished) } else { format!("{}  ·  {}", wipely::util::format_local(r.finished), r.installer) }, p);
                            theme::hint(ui, &s.t_summary.replace("{files}", &r.files.to_string()).replace("{reg}", &r.registry.to_string()).replace("{other}", &r.other.to_string()), p);
                            theme::hint(ui, if r.method == "usn" { s.t_method_usn } else { s.t_method_snap }, p);
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if theme::button(ui, s.t_uninstall, Btn::Primary, p).clicked() {
                                uninstall = Some(r.id.clone());
                            }
                            if theme::button(ui, s.t_forget, Btn::Secondary, p).on_hover_text(s.t_forget_hint).clicked() {
                                forget = Some(r.id.clone());
                            }
                        });
                    });
                }));
                ui.add_space(8.0);
            }
        });
        if let Some(id) = uninstall {
            let progs: Vec<Program> = self.programs.iter().filter(|x| wipely::tracking::tracked_marker(x).as_deref() == Some(id.as_str())).cloned().collect();
            // A record without a list entry (the list has not loaded yet) is built from its summary.
            let progs = if progs.is_empty() {
                let mut v = Vec::new();
                wipely::tracking::merge_tracked(&mut v, &self.track.records.iter().filter(|r| r.id == id).cloned().collect::<Vec<_>>());
                v
            } else {
                progs
            };
            self.open_setup(progs);
        }
        if let Some(id) = forget {
            self.track.forget = Some(id);
        }
    }

    fn track_running(&mut self, ui: &mut Ui, p: &Pal, ctx: &egui::Context) {
        let s = self.s();
        let Stage::Running { name, with_installer, files, alive, wrapped, since, .. } = &self.track.stage else { return };
        ctx.request_repaint_after(std::time::Duration::from_millis(500));
        let (name, with_installer, files, alive, wrapped, secs) = (name.clone(), *with_installer, *files, *alive, *wrapped, since.elapsed().as_secs());
        ui.set_max_width(760.0);
        theme::card(p).inner_margin(Margin::symmetric(20, 16)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                ui.add(egui::Spinner::new().size(16.0).color(p.accent));
                ui.label(RichText::new(s.t_running_title.replace("{name}", &name)).font(theme::medium(17.0)).color(p.text));
            });
            ui.add_space(8.0);
            body(ui, if with_installer { s.t_running_installer } else { s.t_running_manual }, p);
            ui.add_space(8.0);
            let mut parts = vec![s.t_seen.replace("{n}", &files.to_string()), s.t_elapsed.replace("{time}", &format!("{}:{:02}", secs / 60, secs % 60))];
            if alive > 0 {
                parts.push(s.t_procs.replace("{n}", &alive.to_string()));
            }
            theme::meta(ui, &parts.join("  ·  "), p);
            if wrapped {
                ui.add_space(4.0);
                ui.label(RichText::new(s.t_wrapped).font(theme::reg(13.0)).color(p.warning));
            }
        });
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            if theme::button(ui, s.t_stop, Btn::Primary, p).clicked() {
                self.track.stop.store(true, Ordering::SeqCst);
            }
            if theme::button(ui, s.cancel, Btn::Secondary, p).clicked() {
                self.track.cancel.store(true, Ordering::SeqCst);
            }
        });
        ui.add_space(6.0);
        theme::hint(ui, s.t_cancel_hint, p);
    }

    fn track_review(&mut self, ui: &mut Ui, p: &Pal, ctx: &egui::Context) {
        let s = self.s();
        let lang_code = self.lang.code();
        let Stage::Review(r) = &mut self.track.stage else { return };
        let (mut save, mut discard) = (false, false);
        ui.label(RichText::new(s.t_review_title).font(theme::medium(17.0)).color(p.text));
        ui.add_space(4.0);
        ui.add(egui::Label::new(RichText::new(s.t_review_hint).font(theme::reg(13.0)).color(p.text2)).wrap());
        let method = if r.d.method == "usn" { s.t_method_usn } else { s.t_method_snap };
        let mut mc = method.chars();
        let method = mc.next().map(|f| f.to_uppercase().collect::<String>() + mc.as_str()).unwrap_or_default();
        theme::meta(ui, &s.t_stats.replace("{method}", &method).replace("{sec}", &(r.d.stats.baseline_ms / 1000).to_string()).replace("{keys}", &r.d.stats.reg_keys.to_string()).replace("{values}", &r.d.stats.reg_values.to_string()), p);
        for n in r.d.notes.iter().filter(|n| !n.contains("do not say which program")) {
            ui.add(egui::Label::new(RichText::new(wipely::msg::tr(n, lang_code)).font(theme::reg(12.5)).color(p.muted)).wrap());
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(s.t_name).font(theme::reg(13.5)).color(p.text2));
            theme::field_frame(p).inner_margin(Margin::symmetric(10, 0)).show(ui, |ui| {
                ui.add(egui::TextEdit::singleline(&mut r.name).font(theme::reg(14.0)).desired_width(300.0).min_size(vec2(300.0, 30.0)).align(egui::Align2::LEFT_CENTER).frame(egui::Frame::NONE));
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                theme::meta(ui, &s.t_sel_count.replace("{n}", &r.sel.len().to_string()).replace("{total}", &r.d.items.len().to_string()), p);
            });
        });
        ui.add_space(8.0);
        // Rows: a heading per group, then the items of the group.
        let groups = [(s.t_kind_files, wipely::scan::Group::Files), (s.t_kind_files, wipely::scan::Group::Shortcuts), (s.t_kind_reg, wipely::scan::Group::Registry), (s.t_kind_other, wipely::scan::Group::Services)];
        let mut rows: Vec<Option<usize>> = Vec::new();
        let mut heads: Vec<(usize, &str)> = Vec::new();
        let mut seen_files = false;
        for (label, g) in groups {
            let idx: Vec<usize> = r.d.items.iter().enumerate().filter(|(_, i)| i.group() == g).map(|(n, _)| n).collect();
            if idx.is_empty() {
                continue;
            }
            if !(seen_files && label == s.t_kind_files) {
                heads.push((rows.len(), label));
                rows.push(None);
            }
            seen_files |= label == s.t_kind_files;
            rows.extend(idx.into_iter().map(Some));
        }
        let h = 26.0;
        let avail = (ui.available_height() - 56.0).max(120.0);
        egui::ScrollArea::vertical().max_height(avail).auto_shrink([false, false]).show_rows(ui, h, rows.len(), |ui, range| {
            for ri in range {
                match rows[ri] {
                    None => {
                        let label = heads.iter().find(|(r, _)| *r == ri).map(|(_, l)| *l).unwrap_or("");
                        ui.add_space(4.0);
                        theme::section(ui, label, p);
                    }
                    Some(n) => {
                        let it = r.d.items[n].clone();
                        ui.horizontal(|ui| {
                            ui.set_height(h);
                            let on = r.sel.contains(&it.id);
                            if checkbox(ui, on, !it.listed_only, p).clicked() {
                                if on { r.sel.remove(&it.id); } else { r.sel.insert(it.id); }
                            }
                            ui.add_sized([62.0, 18.0], egui::Label::new(RichText::new(conf_name(it.confidence, s)).font(theme::reg(12.5)).color(conf_color(it.confidence, p))));
                            let name = match (&it.kind, &it.value) {
                                (SKind::RegValue, Some(v)) => if v.is_empty() { format!("{} {}", it.target, s.t_default_value) } else { format!("{} [{}]", it.target, v) },
                                _ => it.target.clone(),
                            };
                            ui.label(RichText::new(truncate_mid(&name, 92)).font(theme::mono(12.5)).color(p.text)).on_hover_text(format!("{}\n{}", name, wipely::msg::tr(&it.reason, lang_code)));
                            if it.listed_only {
                                theme::meta(ui, s.t_listed, p);
                            }
                        });
                    }
                }
            }
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            save = theme::button(ui, s.t_save, Btn::Primary, p).clicked();
            discard = theme::button(ui, s.t_discard, Btn::Secondary, p).clicked();
        });
        if save && !r.name.trim().is_empty() {
            self.save_track(ctx);
        } else if discard {
            self.drop_draft(ctx);
        }
    }

    pub(super) fn tracked_dialogs(&mut self, ctx: &egui::Context, p: &Pal) {
        let s = self.s();
        if let Some((_, name)) = self.track.recover.clone() {
            dim_layer(ctx);
            let (mut finish, mut discard) = (false, false);
            dialog(ctx, p, "recover", 460.0, |ui| {
                title(ui, s.t_recover_title, p);
                ui.add_space(8.0);
                body(ui, &s.t_recover_text.replace("{name}", &name), p);
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    finish = theme::button(ui, s.t_recover_finish, Btn::Primary, p).clicked();
                    discard = theme::button(ui, s.t_discard, Btn::Secondary, p).clicked();
                });
            });
            if finish {
                self.resume_track(ctx);
            } else if discard {
                self.discard_recovered();
            }
        }
        if let Some(id) = self.track.forget.clone() {
            dim_layer(ctx);
            let (mut yes, mut no) = (false, false);
            dialog(ctx, p, "forget", 420.0, |ui| {
                title(ui, s.t_forget, p);
                ui.add_space(8.0);
                body(ui, s.t_forget_hint, p);
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    yes = theme::button(ui, s.t_forget, Btn::Primary, p).clicked();
                    no = theme::button(ui, s.cancel, Btn::Secondary, p).clicked();
                });
            });
            if yes {
                self.track.forget = None;
                self.forget_record(ctx, id);
            } else if no {
                self.track.forget = None;
            }
        }
    }
}
