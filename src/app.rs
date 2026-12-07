use crate::config::Config;
use crate::demo;
use crate::i18n::{self, Lang};
use crate::icons;
use crate::nimvoro::{self, UpdateState, Updater};
use crate::strings::{self, S};
use crate::support;
use crate::theme::{self, Btn, Pal, ThemeMode};
use crate::update_ui;
use eframe::egui::{self, Align, Align2, Color32, FontId, Frame, Id, Layout, Margin, Order, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, TextureHandle, TextureOptions, Ui, pos2, vec2};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use wipely::engine::{RestorePoint, RestoreResult};
use wipely::flow::{self, Committed, Options, Prepared};
use wipely::ipc::Client;
use wipely::programs::{self, Arch, Program, Source};
use wipely::quarantine::{self, Manifest, Status};
use wipely::scan::{Confidence, Group, Item, Kind, Mode, ScanResult};
use wipely::util::{format_utc, human_size, now_secs};

mod cleaner_ui;
mod tracked_ui;

pub const ACCENT: theme::Accent = theme::Accent::new(0x62d04f, 0x2e7d1c, 0x141415, 0xffffff);

#[derive(Clone, Default)]
pub struct Launch {
    pub demo: bool,
    pub shot_dir: Option<PathBuf>,
    pub prefix: String,
    pub theme: Option<ThemeMode>,
    pub lang: Option<Lang>,
    /// `--track <setup file>` (the Explorer menu entry): start tracking this installer.
    pub track: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Page {
    Uninstaller,
    Cleaner,
    Tracked,
    Quarantine,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortCol {
    Name,
    Publisher,
    Version,
    Date,
    Size,
    Source,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Store,
    Recent,
    Large,
    Tracked,
}

enum Msg {
    Programs(Vec<Program>),
    Size(String, u64),
    Status(String),
    Confirm(String, Sender<bool>),
    Prepared(Result<(Prepared, Option<RestorePoint>), String>),
    Committed(Result<Committed, String>),
    Restored(Result<Vec<RestoreResult>, String>),
    Deleted(Result<(), String>),
    /// The opt-in restore-point frequency was changed (or not): the wanted state and the outcome.
    MultiRestore(bool, Result<(), String>),
    CleanAnalysis(cleaner_ui::Analysis),
    CleanFiles(String, Result<(Vec<wipely::cleaner::FileHit>, u64), String>),
    CleanStatus(String),
    CleanDone(Vec<wipely::cleaner::CleanResult>, Vec<String>),
    BigDone(wipely::bigfiles::Found),
    Track(tracked_ui::TrackMsg),
}

struct Setup {
    programs: Vec<Program>,
    mode: Mode,
    restore: bool,
    quiet: bool,
    forced: bool,
}

struct Batch {
    queue: Vec<Program>,
    idx: usize,
    opts: Options,
    restore: Option<RestorePoint>,
    moved: usize,
    sessions: Vec<String>,
    failed: Vec<String>,
    reboot: bool,
    dry_would: usize,
}

struct Review {
    prepared: Prepared,
    sel: HashSet<u32>,
    mode: Mode,
    /// Kept items the user ticked by hand (Advanced mode, after a confirmation).
    unlocked: HashSet<u32>,
    ask_unlock: Option<u32>,
}

struct Summary {
    moved: usize,
    failed: Vec<String>,
    reboot: bool,
    restore: String,
    dry: bool,
    sessions: Vec<String>,
    undone: Option<usize>,
    working: bool,
}

enum Flow {
    None,
    Setup(Setup),
    Working(String),
    Confirm(String, Sender<bool>),
    Review(Review),
    Summary(Summary),
}

struct ShotDriver {
    dir: PathBuf,
    prefix: String,
    step: usize,
    wait: u32,
    asked: bool,
    done: Arc<std::sync::atomic::AtomicBool>,
}

const SHOT_STEPS: [&str; 15] = ["intro-1", "intro-2", "intro-3", "list", "setup", "review", "quarantine", "settings", "summary", "cleaner", "cleaner-confirm", "large", "tracked", "track-running", "track-review"];

pub struct App {
    cfg: Config,
    lang: Lang,
    launch: Launch,
    updater: Updater,
    page: Page,
    programs: Vec<Program>,
    sizes: HashMap<String, u64>,
    loading: bool,
    search: String,
    sort: SortCol,
    asc: bool,
    filter: Filter,
    checked: HashSet<String>,
    current: Option<String>,
    icons: HashMap<String, Option<TextureHandle>>,
    icon_pending: HashSet<String>,
    icon_tx: Sender<(String, String)>,
    icon_rx: Receiver<(String, Option<egui::ColorImage>)>,
    brand: TextureHandle,
    rx: Receiver<Msg>,
    tx: Sender<Msg>,
    client: Arc<Mutex<Option<Arc<Client>>>>,
    flow: Flow,
    batch: Option<Batch>,
    sessions: Vec<Manifest>,
    /// Saved sessions the helper did not make (id -> why): shown, never restored or deleted.
    untrusted: std::collections::HashMap<String, String>,
    log_lines: Vec<String>,
    q_open: Option<String>,
    q_sel: HashSet<(String, u32)>,
    q_confirm_del: Option<String>,
    q_confirm_empty: bool,
    q_msg: Option<String>,
    toast: Option<(String, f64)>,
    dirty: Option<f64>,
    shot: Option<ShotDriver>,
    intro: bool,
    intro_step: usize,
    cl: cleaner_ui::CleanerUi,
    track: tracked_ui::TrackUi,
}

fn s_of(lang: Lang) -> &'static S {
    strings::TABLE.get(lang)
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, mut cfg: Config, launch: Launch) -> Self {
        theme::set_accent(ACCENT);
        let mode = launch.theme.unwrap_or(cfg.theme);
        theme::install(&cc.egui_ctx, mode);
        let lang = launch.lang.unwrap_or_else(|| i18n::resolve(cfg.language.as_deref()));
        let mut dirty = None;
        if launch.lang.is_none() && !launch.demo && cfg.language.as_deref() != Some(lang.code()) {
            cfg.language = Some(lang.code().to_string());
            dirty = Some(0.0);
        }
        let (tx, rx) = mpsc::channel();
        let (icon_tx, ireq_rx) = mpsc::channel::<(String, String)>();
        let (ires_tx, icon_rx) = mpsc::channel();
        let ctx = cc.egui_ctx.clone();
        std::thread::spawn(move || {
            for (id, spec) in ireq_rx {
                let _ = ires_tx.send((id, icons::load(&spec)));
                ctx.request_repaint();
            }
        });
        let brand_img = image_from_png(include_bytes!("../assets/icon.png"));
        let brand = cc.egui_ctx.load_texture("brand", brand_img, TextureOptions::LINEAR);
        let updater = Updater::new("wipely", "GrigoryyKach/wipely", env!("CARGO_PKG_VERSION"));
        if cfg.check_updates && !launch.demo {
            let c = cc.egui_ctx.clone();
            updater.check(move || c.request_repaint());
        }
        let shot = launch.shot_dir.clone().map(|dir| ShotDriver { dir, prefix: launch.prefix.clone(), step: 0, wait: 0, asked: false, done: Arc::new(std::sync::atomic::AtomicBool::new(false)) });
        let intro = !cfg.first_run_done && !launch.demo;
        let mut app = App {
            cfg,
            lang,
            launch,
            updater,
            page: Page::Uninstaller,
            programs: Vec::new(),
            sizes: HashMap::new(),
            loading: true,
            search: String::new(),
            sort: SortCol::Name,
            asc: true,
            filter: Filter::All,
            checked: HashSet::new(),
            current: None,
            icons: HashMap::new(),
            icon_pending: HashSet::new(),
            icon_tx,
            icon_rx,
            brand,
            rx,
            tx,
            client: Arc::new(Mutex::new(None)),
            flow: Flow::None,
            batch: None,
            sessions: Vec::new(),
            untrusted: std::collections::HashMap::new(),
            log_lines: Vec::new(),
            q_open: None,
            q_sel: HashSet::new(),
            q_confirm_del: None,
            q_confirm_empty: false,
            q_msg: None,
            toast: None,
            dirty,
            shot,
            intro,
            intro_step: 0,
            cl: Default::default(),
            track: Default::default(),
        };
        if !app.launch.demo {
            app.track.recover = tracked_ui::marker_read();
            if let Some(f) = app.launch.track.clone().filter(|_| app.cfg.track_installs && app.track.recover.is_none()) {
                app.page = Page::Tracked;
                app.start_track(&cc.egui_ctx, Some(f));
            }
        }
        app.reload(&cc.egui_ctx);
        app.refresh_quarantine();
        app
    }

    fn s(&self) -> &'static S {
        s_of(self.lang)
    }

    fn touch(&mut self, ctx: &egui::Context) {
        self.dirty = Some(ctx.input(|i| i.time));
    }

    fn demo(&self) -> bool {
        self.launch.demo
    }

    // ───────────────────────── data ─────────────────────────

    fn reload(&mut self, ctx: &egui::Context) {
        self.loading = true;
        if self.demo() {
            self.programs = demo::programs();
            wipely::tracking::merge_tracked(&mut self.programs, &demo::tracked_records());
            self.loading = false;
            return;
        }
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut p = programs::list_win32();
            p.extend(wipely::winrt::list_store());
            // Tracked installs join the list (their records are readable without elevation).
            if let Ok(wipely::ipc::Response::TrackedList { records, .. }) = Client::local().call(wipely::ipc::Request::TrackList) {
                wipely::tracking::merge_tracked(&mut p, &records);
            }
            let todo: Vec<(String, String)> = p.iter().filter(|x| x.size_kb.is_none()).filter_map(|x| x.install_location.clone().map(|l| (x.id.clone(), l))).collect();
            let _ = tx.send(Msg::Programs(p));
            ctx.request_repaint();
            for (id, loc) in todo {
                let kb = programs::dir_size(std::path::Path::new(&loc), 60_000) / 1024;
                let _ = tx.send(Msg::Size(id, kb));
            }
            ctx.request_repaint();
        });
    }

    fn refresh_quarantine(&mut self) {
        if self.demo() {
            self.sessions = demo::sessions();
            self.log_lines = demo::log_lines();
            return;
        }
        let listed = quarantine::list_sessions();
        self.untrusted = listed.iter().filter_map(|s| s.untrusted.as_ref().map(|w| (s.manifest.id.clone(), w.clone()))).collect();
        self.sessions = listed.into_iter().map(|s| s.manifest).collect();
        self.log_lines = wipely::log::tail(300);
    }

    fn program(&self, id: &str) -> Option<&Program> {
        self.programs.iter().find(|p| p.id == id)
    }

    fn size_kb(&self, p: &Program) -> Option<u64> {
        p.size_kb.or_else(|| self.sizes.get(&p.id).copied())
    }

    fn visible(&self) -> Vec<usize> {
        let q = self.search.trim().to_lowercase();
        let cutoff = format_utc(now_secs().saturating_sub(30 * 86400))[..10].to_string();
        let mut v: Vec<usize> = (0..self.programs.len())
            .filter(|&i| {
                let p = &self.programs[i];
                if (p.system_component && !self.cfg.show_system) || (p.is_update && !self.cfg.show_updates) {
                    return false;
                }
                if !q.is_empty() && !(p.name.to_lowercase().contains(&q) || p.publisher.to_lowercase().contains(&q)) {
                    return false;
                }
                match self.filter {
                    Filter::All => true,
                    Filter::Store => p.source == Source::Store,
                    Filter::Recent => !p.install_date.is_empty() && p.install_date >= cutoff,
                    Filter::Large => self.size_kb(p).unwrap_or(0) >= 500 * 1024,
                    Filter::Tracked => p.source == Source::Tracked,
                }
            })
            .collect();
        let key = |i: usize| -> (String, u64) {
            let p = &self.programs[i];
            match self.sort {
                SortCol::Name => (p.name.to_lowercase(), 0),
                SortCol::Publisher => (p.publisher.to_lowercase(), 0),
                SortCol::Version => (p.version.clone(), 0),
                SortCol::Date => (p.install_date.clone(), 0),
                SortCol::Size => (String::new(), self.size_kb(p).unwrap_or(0)),
                SortCol::Source => (format!("{:?}", p.source), 0),
            }
        };
        v.sort_by(|&a, &b| {
            let o = key(a).cmp(&key(b)).then_with(|| self.programs[a].name.to_lowercase().cmp(&self.programs[b].name.to_lowercase()));
            if self.asc { o } else { o.reverse() }
        });
        v
    }

    // ───────────────────────── workers ─────────────────────────

    fn drain(&mut self, ctx: &egui::Context) {
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Msg::Programs(p) => {
                    self.programs = p;
                    self.loading = false;
                }
                Msg::Size(id, kb) => {
                    self.sizes.insert(id, kb);
                }
                Msg::Status(t) => {
                    if matches!(self.flow, Flow::Working(_)) {
                        self.flow = Flow::Working(t);
                    }
                }
                Msg::Confirm(reason, reply) => self.flow = Flow::Confirm(reason, reply),
                Msg::Track(m) => self.on_track_msg(ctx, m),
                Msg::Prepared(res) => self.on_prepared(res),
                Msg::Committed(res) => self.on_committed(ctx, res),
                Msg::MultiRestore(want, res) => {
                    let s = self.s();
                    match res {
                        Ok(()) => {
                            self.cfg.allow_multi_restore = want;
                            self.cfg.save();
                            self.toast = Some((if want { s.rp_multi_on } else { s.rp_multi_off }.to_string(), ctx.input(|i| i.time) + 3.0));
                        }
                        Err(e) => self.toast = Some((e, ctx.input(|i| i.time) + 4.0)),
                    }
                }
                Msg::CleanAnalysis(a) => self.finish_analysis(a),
                Msg::CleanFiles(k, r) => {
                    self.cl.files.insert(k, match r {
                        Ok((l, n)) => cleaner_ui::FilesState::Ready(l, n),
                        Err(e) => cleaner_ui::FilesState::Failed(e),
                    });
                }
                Msg::CleanStatus(t) => {
                    if self.cl.working.is_some() {
                        self.cl.working = Some(t);
                    }
                }
                Msg::CleanDone(r, e) => self.on_clean_done(ctx, r, e),
                Msg::BigDone(f) => {
                    self.cl.big.running = false;
                    self.cl.big.found = Some(f);
                }
                Msg::Restored(res) => self.on_restored(ctx, res),
                Msg::Deleted(res) => {
                    self.q_msg = res.err().map(|e| wipely::msg::tr(&e, self.lang.code()));
                    self.refresh_quarantine();
                }
            }
        }
        while let Ok((id, img)) = self.icon_rx.try_recv() {
            let tex = img.map(|i| ctx.load_texture(format!("icon-{}", id), i, TextureOptions::LINEAR));
            self.icons.insert(id, tex);
        }
    }

    fn get_client(slot: &Arc<Mutex<Option<Arc<Client>>>>, dry: bool, tx: &Sender<Msg>, connecting: &str) -> Result<Arc<Client>, String> {
        if dry {
            return Ok(Arc::new(Client::local()));
        }
        let mut g = slot.lock().unwrap();
        if let Some(c) = g.as_ref() {
            return Ok(c.clone());
        }
        let _ = tx.send(Msg::Status(connecting.to_string()));
        let c = Arc::new(wipely::ipc::connect_helper()?);
        *g = Some(c.clone());
        Ok(c)
    }

    fn set_multi_restore(&mut self, ctx: &egui::Context, want: bool) {
        if self.demo() || self.cfg.dry_run {
            self.cfg.allow_multi_restore = want;
            return;
        }
        let tx = self.tx.clone();
        let slot = self.client.clone();
        let ctx = ctx.clone();
        let connecting = self.s().st_connecting.to_string();
        std::thread::spawn(move || {
            let res = Self::get_client(&slot, false, &tx, &connecting).and_then(|c| match c.call(wipely::ipc::Request::SetMultiRestore { enable: want })? {
                wipely::ipc::Response::Ok => Ok(()),
                wipely::ipc::Response::Err { message } => Err(message),
                _ => Err("unexpected answer from the helper".into()),
            });
            let _ = tx.send(Msg::MultiRestore(want, res));
            ctx.request_repaint();
        });
    }

    fn start_run(&mut self, ctx: &egui::Context, setup: Setup) {
        let opts = Options { mode: setup.mode, restore_point: setup.restore, quiet: setup.quiet, forced: setup.forced, dry_run: self.cfg.dry_run, timeout_secs: 4 * 3600 };
        self.batch = Some(Batch { queue: setup.programs, idx: 0, opts, restore: None, moved: 0, sessions: Vec::new(), failed: Vec::new(), reboot: false, dry_would: 0 });
        self.prepare_current(ctx);
    }

    fn prepare_current(&mut self, ctx: &egui::Context) {
        let Some(b) = &self.batch else { return };
        let prog = b.queue[b.idx].clone();
        let opts = b.opts.clone();
        let restore_done = b.restore.clone();
        let s = self.s();
        let working = if opts.forced || opts.dry_run { s.st_scan.to_string() } else { s.st_uninstall.replace("{name}", &prog.name) };
        self.flow = Flow::Working(working.clone());
        if self.demo() {
            let ev = wipely::scan::Evidence { name: prog.name.clone(), ..Default::default() };
            let prepared = Prepared { program_name: prog.name.clone(), evidence: ev, scan: ScanResult { items: demo::review_items(), notes: vec![] }, ..Default::default() };
            let _ = self.tx.send(Msg::Prepared(Ok((prepared, None))));
            return;
        }
        let all = self.programs.clone();
        let tx = self.tx.clone();
        let slot = self.client.clone();
        let ctx = ctx.clone();
        let connecting = s.st_connecting.to_string();
        let wk = working.clone();
        std::thread::spawn(move || {
            let res = (|| {
                let client = Self::get_client(&slot, opts.dry_run, &tx, &connecting)?;
                let _ = tx.send(Msg::Status(wk));
                let mut rd = restore_done;
                let tx2 = tx.clone();
                let p = flow::prepare(&client, &prog, &all, &opts, &mut rd, &mut |reason| {
                    let (rtx, rrx) = mpsc::channel();
                    let _ = tx2.send(Msg::Confirm(reason.to_string(), rtx));
                    rrx.recv().unwrap_or(false)
                })?;
                Ok((p, rd))
            })();
            let _ = tx.send(Msg::Prepared(res));
            ctx.request_repaint();
        });
    }

    fn on_prepared(&mut self, res: Result<(Prepared, Option<RestorePoint>), String>) {
        match res {
            Ok((prepared, rd)) => {
                let mode = self.batch.as_ref().map(|b| b.opts.mode).unwrap_or_default();
                if let Some(b) = &mut self.batch {
                    b.restore = rd;
                    if prepared.reboot_hint {
                        b.reboot = true;
                    }
                }
                let sel: HashSet<u32> = flow::default_selection(&prepared.scan.items, mode).into_iter().collect();
                self.flow = Flow::Review(Review { prepared, sel, mode, unlocked: HashSet::new(), ask_unlock: None });
            }
            Err(e) => {
                let s = self.s();
                self.batch = None;
                self.flow = Flow::Summary(Summary { moved: 0, failed: vec![s.err_helper.replace("{e}", &wipely::msg::tr(&e, self.lang.code()))], reboot: false, restore: String::new(), dry: false, sessions: vec![], undone: None, working: false });
            }
        }
    }

    fn commit(&mut self, ctx: &egui::Context, rv: Review) {
        self.flow = Flow::Working(self.s().st_commit.to_string());
        let Some(b) = &self.batch else { return };
        let (dry, restore) = (b.opts.dry_run, b.restore.clone());
        if self.demo() {
            let n = rv.sel.len();
            let results = (0..n).map(|i| wipely::engine::ItemResult { target: format!("item {}", i), ok: true, status: "quarantined".into(), note: String::new(), size: 0 }).collect();
            let _ = self.tx.send(Msg::Committed(Ok(Committed { session_id: "20261206-120000-demo".into(), results, reboot_needed: false })));
            return;
        }
        let sel: Vec<u32> = rv.sel.iter().copied().collect();
        let unlocked: Vec<u32> = rv.unlocked.iter().copied().collect();
        let tx = self.tx.clone();
        let slot = self.client.clone();
        let ctx = ctx.clone();
        let connecting = self.s().st_connecting.to_string();
        std::thread::spawn(move || {
            let res = (|| {
                let client = Self::get_client(&slot, dry, &tx, &connecting)?;
                flow::commit(&client, &rv.prepared, &sel, &unlocked, &restore, dry)
            })();
            let _ = tx.send(Msg::Committed(res));
            ctx.request_repaint();
        });
    }

    fn on_committed(&mut self, ctx: &egui::Context, res: Result<Committed, String>) {
        let lang_code = self.lang.code();
        let Some(b) = &mut self.batch else { return };
        match res {
            Ok(c) => {
                for r in &c.results {
                    if r.ok {
                        if b.opts.dry_run {
                            b.dry_would += 1;
                        } else {
                            b.moved += 1;
                        }
                    } else {
                        b.failed.push(format!("{}: {}", r.target, wipely::msg::tr(&r.note, lang_code)));
                    }
                }
                if c.reboot_needed {
                    b.reboot = true;
                }
                if !b.opts.dry_run && !c.results.is_empty() {
                    b.sessions.push(c.session_id);
                }
            }
            Err(e) => b.failed.push(e),
        }
        b.idx += 1;
        if b.idx < b.queue.len() {
            self.prepare_current(ctx);
            return;
        }
        let b = self.batch.take().unwrap();
        let restore = flow::restore_text(&b.restore);
        self.flow = Flow::Summary(Summary { moved: if b.opts.dry_run { b.dry_would } else { b.moved }, failed: b.failed, reboot: b.reboot, restore, dry: b.opts.dry_run, sessions: b.sessions, undone: None, working: false });
        self.checked.clear();
        self.refresh_quarantine();
        self.reload(ctx);
    }

    fn on_restored(&mut self, ctx: &egui::Context, res: Result<Vec<RestoreResult>, String>) {
        match res {
            Ok(rs) => {
                let ok = rs.iter().filter(|r| r.ok).count();
                let exists: Vec<&RestoreResult> = rs.iter().filter(|r| r.exists).collect();
                if let Flow::Summary(s) = &mut self.flow {
                    s.undone = Some(ok);
                    s.working = false;
                }
                if !exists.is_empty() {
                    self.q_msg = Some(self.s().exists_ask.replace("{path}", &exists[0].target));
                } else if let Some(bad) = rs.iter().find(|r| !r.ok) {
                    self.q_msg = Some(format!("{}: {}", bad.target, wipely::msg::tr(&bad.note, self.lang.code())));
                } else {
                    self.q_msg = None;
                }
            }
            Err(e) => {
                if let Flow::Summary(s) = &mut self.flow {
                    s.working = false;
                }
                self.q_msg = Some(wipely::msg::tr(&e, self.lang.code()));
            }
        }
        self.refresh_quarantine();
        self.reload(ctx);
    }

    fn restore_async(&mut self, ctx: &egui::Context, session: String, only: Option<Vec<u32>>, overwrite: bool) {
        if self.demo() {
            let _ = self.tx.send(Msg::Restored(Ok(vec![RestoreResult { item_id: 1, target: "demo".into(), ok: true, exists: false, note: String::new() }])));
            return;
        }
        let tx = self.tx.clone();
        let slot = self.client.clone();
        let ctx = ctx.clone();
        let connecting = self.s().st_connecting.to_string();
        std::thread::spawn(move || {
            let res = (|| {
                let client = Self::get_client(&slot, false, &tx, &connecting)?;
                match client.call(wipely::ipc::Request::RestoreFromQuarantine { session_id: session, only, overwrite })? {
                    wipely::ipc::Response::Restore { results } => Ok(results),
                    wipely::ipc::Response::Err { message } => Err(message),
                    _ => Err("unexpected answer".into()),
                }
            })();
            let _ = tx.send(Msg::Restored(res));
            ctx.request_repaint();
        });
    }

    fn delete_async(&mut self, ctx: &egui::Context, ids: Vec<String>) {
        if self.demo() {
            self.sessions.retain(|s| !ids.contains(&s.id));
            return;
        }
        let tx = self.tx.clone();
        let slot = self.client.clone();
        let ctx = ctx.clone();
        let connecting = self.s().st_connecting.to_string();
        std::thread::spawn(move || {
            let res = (|| {
                let client = Self::get_client(&slot, false, &tx, &connecting)?;
                for id in ids {
                    match client.call(wipely::ipc::Request::DeleteSession { session_id: id })? {
                        wipely::ipc::Response::Err { message } => return Err(message),
                        _ => {}
                    }
                }
                Ok(())
            })();
            let _ = tx.send(Msg::Deleted(res));
            ctx.request_repaint();
        });
    }

    fn open_setup(&mut self, programs: Vec<Program>) {
        if programs.is_empty() {
            return;
        }
        let forced = programs.len() == 1 && programs::is_broken(&programs[0]) && programs[0].source != Source::Store;
        self.flow = Flow::Setup(Setup { programs, mode: self.cfg.scan_mode, restore: self.cfg.restore_points, quiet: false, forced });
    }

    // ───────────────────────── screenshots ─────────────────────────

    fn drive_shots(&mut self, ctx: &egui::Context) {
        let Some(sh) = self.shot.as_mut() else { return };
        ctx.request_repaint();
        if sh.done.swap(false, std::sync::atomic::Ordering::Relaxed) {
            sh.step += 1;
            sh.wait = 0;
            sh.asked = false;
            if sh.step >= SHOT_STEPS.len() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
        }
        let step = sh.step;
        if step >= SHOT_STEPS.len() {
            return;
        }
        if sh.wait == 0 {
            // Enter the screen of this step.
            let first = self.programs.first().cloned();
            match SHOT_STEPS[step] {
                "intro-1" | "intro-2" | "intro-3" => {
                    self.flow = Flow::None;
                    self.page = Page::Uninstaller;
                    self.intro = true;
                    self.intro_step = SHOT_STEPS[step].as_bytes()[6] as usize - b'1' as usize;
                }
                "list" => {
                    self.intro = false;
                    self.page = Page::Uninstaller;
                    self.current = self.programs.iter().find(|p| p.name == "Quartz Player").map(|p| p.id.clone());
                    self.checked.clear();
                }
                "setup" => {
                    if let Some(p) = first {
                        let p = self.programs.iter().find(|x| x.name == "Quartz Player").cloned().unwrap_or(p);
                        self.open_setup(vec![p]);
                    }
                }
                "review" => {
                    let prepared = Prepared { program_name: "Quartz Player".into(), scan: ScanResult { items: demo::review_items(), notes: vec![] }, ..Default::default() };
                    let sel: HashSet<u32> = flow::default_selection(&prepared.scan.items, Mode::Moderate).into_iter().collect();
                    self.batch = Some(Batch { queue: vec![], idx: 0, opts: Options::default(), restore: None, moved: 0, sessions: vec![], failed: vec![], reboot: false, dry_would: 0 });
                    self.flow = Flow::Review(Review { prepared, sel, mode: Mode::Moderate, unlocked: HashSet::new(), ask_unlock: None });
                }
                "quarantine" => {
                    self.flow = Flow::None;
                    self.page = Page::Quarantine;
                    self.q_open = self.sessions.first().map(|s| s.id.clone());
                }
                "settings" => {
                    self.page = Page::Settings;
                }
                "cleaner" => {
                    self.flow = Flow::None;
                    self.page = Page::Cleaner;
                    self.cl.tab = 0;
                    self.cl.confirm = false;
                    if self.cl.analysis.is_none() {
                        self.start_analysis(ctx);
                    }
                    self.cl.open.insert("user_temp".into());
                }
                "cleaner-confirm" => {
                    self.cl.confirm = true;
                }
                "large" => {
                    self.cl.confirm = false;
                    self.cl.tab = 1;
                    self.start_big(ctx);
                }
                "tracked" => {
                    self.flow = Flow::None;
                    self.page = Page::Tracked;
                    self.track.stage = tracked_ui::Stage::Idle;
                    self.track.records = demo::tracked_records();
                    self.track.loaded = true;
                }
                "track-running" => {
                    self.track.stage = tracked_ui::Stage::Running { name: "Quartz Player".into(), with_installer: true, files: 1840, alive: 2, wrapped: false, since: std::time::Instant::now() - std::time::Duration::from_secs(47) };
                }
                "track-review" => {
                    let (name, items) = demo::tracked_draft();
                    let d = tracked_ui::DraftData { id: "demo".into(), name, method: "usn".into(), notes: vec!["The file and registry logs do not say which program made a change. Changes that could not be tied to the installer are marked Low and are not selected.".into()], items, stats: wipely::tracker::Stats { baseline_ms: 9400, reg_keys: 58_210, reg_values: 201_433, reg_bytes: 38 << 20, fs_seen: 1840, fs_noise: 612, finish_ms: 3100 } };
                    let sel = d.items.iter().filter(|i| i.preselected(Mode::Moderate)).map(|i| i.id).collect();
                    self.track.stage = tracked_ui::Stage::Review(tracked_ui::ReviewState { name: d.name.clone(), d, sel });
                }
                "summary" => {
                    self.page = Page::Uninstaller;
                    self.flow = Flow::Summary(Summary { moved: 21, failed: vec![], reboot: false, restore: "created (#412)".into(), dry: false, sessions: vec!["demo".into()], undone: None, working: false });
                }
                _ => {}
            }
        }
        let sh = self.shot.as_mut().unwrap();
        sh.wait += 1;
        if sh.wait > 14 && !sh.asked {
            sh.asked = true;
            let path = sh.dir.join(format!("{}-{}.png", sh.prefix, SHOT_STEPS[sh.step]));
            let _ = std::fs::create_dir_all(&sh.dir);
            let done = sh.done.clone();
            let ctx2 = ctx.clone();
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |img| {
                let mut raw = Vec::with_capacity(img.pixels.len() * 4);
                for px in &img.pixels {
                    raw.extend_from_slice(&[px.r(), px.g(), px.b(), px.a()]);
                }
                let _ = image::save_buffer(path, &raw, img.size[0] as u32, img.size[1] as u32, image::ColorType::Rgba8);
                done.store(true, std::sync::atomic::Ordering::Relaxed);
                ctx2.request_repaint();
            })));
        }
    }
}

fn image_from_png(bytes: &[u8]) -> egui::ColorImage {
    eframe::icon_data::from_png_bytes(bytes).map(|d| egui::ColorImage::from_rgba_unmultiplied([d.width as usize, d.height as usize], &d.rgba)).unwrap_or_else(|_| egui::ColorImage::filled([2, 2], Color32::GRAY))
}

// ───────────────────────── small widgets ─────────────────────────

fn checkbox(ui: &mut Ui, on: bool, enabled: bool, p: &Pal) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(18.0, 18.0), if enabled { Sense::click() } else { Sense::hover() });
    let r = Rect::from_center_size(rect.center(), vec2(16.0, 16.0));
    let painter = ui.painter();
    if on {
        painter.rect_filled(r, 4.0, if enabled { p.accent } else { p.line_hi });
        theme::icon_check(painter, r.center(), if enabled { p.on_accent } else { p.muted });
    } else {
        painter.rect(r, 4.0, p.input, Stroke::new(1.0, if enabled { p.line_hi } else { p.line }), StrokeKind::Inside);
    }
    if enabled { resp.on_hover_cursor(egui::CursorIcon::PointingHand) } else { resp }
}

fn conf_color(c: Confidence, p: &Pal) -> Color32 {
    match c {
        Confidence::High => p.positive,
        Confidence::Medium => p.warning,
        Confidence::Low => p.muted,
    }
}

fn conf_name(c: Confidence, s: &S) -> &'static str {
    match c {
        Confidence::High => s.conf_high,
        Confidence::Medium => s.conf_medium,
        Confidence::Low => s.conf_low,
    }
}

fn truncate_mid(g: &str, max: usize) -> String {
    let n = g.chars().count();
    if n <= max {
        return g.to_string();
    }
    let keep = max.saturating_sub(1) / 2;
    let a: String = g.chars().take(keep).collect();
    let b: String = g.chars().skip(n - keep).collect();
    format!("{}…{}", a, b)
}

fn dim_layer(ctx: &egui::Context) -> bool {
    let screen = ctx.content_rect();
    let r = egui::Area::new(Id::unique("dim-layer")).order(Order::Foreground).fixed_pos(screen.min).show(ctx, |ui| {
        let r = ui.allocate_rect(screen, Sense::click());
        ui.painter().rect_filled(screen, 0.0, Color32::from_black_alpha(150));
        r
    });
    r.inner.clicked()
}

fn dialog(ctx: &egui::Context, p: &Pal, id: &str, width: f32, add: impl FnOnce(&mut Ui)) {
    egui::Area::new(Id::unique(id)).order(Order::Tooltip).anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0)).show(ctx, |ui| {
        Frame::new().fill(p.card).stroke(Stroke::new(1.0, p.line_hi)).corner_radius(16).inner_margin(Margin::symmetric(24, 22)).shadow(theme::shadow_for(p)).show(ui, |ui| {
            ui.set_width(width);
            add(ui);
        });
    });
}

fn title(ui: &mut Ui, text: &str, p: &Pal) {
    ui.label(RichText::new(text).font(theme::medium(18.0)).color(p.text));
}

fn body(ui: &mut Ui, text: &str, p: &Pal) {
    ui.add(egui::Label::new(RichText::new(text).font(theme::reg(13.5)).color(p.text2)).wrap());
}

fn check_row(ui: &mut Ui, label: &str, hint: Option<&str>, value: &mut bool, p: &Pal) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        if checkbox(ui, *value, true, p).clicked() {
            *value = !*value;
            changed = true;
        }
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(RichText::new(label).font(theme::reg(14.0)).color(p.text));
            if let Some(h) = hint {
                theme::hint(ui, h, p);
            }
        });
    });
    changed
}

fn switch_row(ui: &mut Ui, p: &Pal, title: &str, hint: &str, value: &mut bool) -> bool {
    let mut changed = false;
    let w = ui.available_width();
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.set_width(w - 56.0);
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(RichText::new(title).font(theme::reg(14.0)).color(p.text));
            theme::hint(ui, hint, p);
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            changed = theme::switch(ui, value, p).changed();
        });
    });
    changed
}

fn glyph_nav(kind: Page) -> fn(&egui::Painter, Pos2, Color32) {
    fn uninstall(p: &egui::Painter, c: Pos2, col: Color32) {
        let s = Stroke::new(1.6, col);
        p.rect_stroke(Rect::from_center_size(c, vec2(14.0, 12.0)), 3.0, s, StrokeKind::Middle);
        p.line_segment([c + vec2(-3.5, 0.0), c + vec2(3.5, 0.0)], s);
    }
    fn cleaner(p: &egui::Painter, c: Pos2, col: Color32) {
        let s = Stroke::new(1.6, col);
        p.line_segment([c + vec2(-6.0, 6.0), c + vec2(5.0, -5.0)], s);
        p.circle_stroke(c + vec2(5.0, -5.0), 2.2, s);
        p.line_segment([c + vec2(-7.0, 2.0), c + vec2(-2.0, 7.0)], s);
    }
    fn tracked(p: &egui::Painter, c: Pos2, col: Color32) {
        let s = Stroke::new(1.6, col);
        p.circle_stroke(c, 7.0, s);
        p.circle_filled(c, 2.2, col);
    }
    fn quarantine(p: &egui::Painter, c: Pos2, col: Color32) {
        let s = Stroke::new(1.6, col);
        p.rect_stroke(Rect::from_center_size(c + vec2(0.0, 1.0), vec2(14.0, 10.0)), 2.0, s, StrokeKind::Middle);
        p.line_segment([c + vec2(-7.0, -2.0), c + vec2(7.0, -2.0)], s);
        p.line_segment([c + vec2(-3.0, -5.5), c + vec2(3.0, -5.5)], s);
    }
    fn settings(p: &egui::Painter, c: Pos2, col: Color32) {
        let s = Stroke::new(1.6, col);
        for (dy, dx) in [(-5.0, -2.0), (0.0, 3.0), (5.0, -3.0)] {
            p.line_segment([c + vec2(-7.0, dy), c + vec2(7.0, dy)], s);
            p.circle_filled(c + vec2(dx, dy), 2.4, col);
        }
    }
    match kind {
        Page::Uninstaller => uninstall,
        Page::Cleaner => cleaner,
        Page::Tracked => tracked,
        Page::Quarantine => quarantine,
        Page::Settings => settings,
    }
}

fn nav_item(ui: &mut Ui, label: &str, page: Page, active: bool, p: &Pal) -> bool {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 38.0), Sense::click());
    let t = theme::fade(ui, resp.id.with("h"), resp.hovered() && !active);
    let painter = ui.painter();
    if active {
        painter.rect_filled(rect, 8.0, p.raised);
        painter.rect_filled(Rect::from_min_size(pos2(rect.left(), rect.center().y - 9.0), vec2(3.0, 18.0)), 1.5, p.accent);
    } else if t > 0.0 {
        painter.rect_filled(rect, 8.0, theme::alpha(p.raised, (t * 160.0) as u8));
    }
    let col = if active { p.text } else { theme::mix(p.text2, p.text, t) };
    glyph_nav(page)(painter, pos2(rect.left() + 22.0, rect.center().y), if active { p.accent } else { col });
    painter.text(pos2(rect.left() + 42.0, rect.center().y), Align2::LEFT_CENTER, label, theme::medium(13.5), col);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

// ───────────────────────── frame ─────────────────────────

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Once the first screens are up, hand startup scratch memory back to Windows.
        static TRIMMED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !TRIMMED.load(std::sync::atomic::Ordering::Relaxed) {
            if ctx.input(|i| i.time) > 3.0 {
                TRIMMED.store(true, std::sync::atomic::Ordering::Relaxed);
                unsafe {
                    windows_sys::Win32::System::ProcessStatus::K32EmptyWorkingSet(windows_sys::Win32::System::Threading::GetCurrentProcess());
                }
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(3100));
            }
        }
        if self.updater.is_busy() {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
        if self.updater.should_exit() {
            self.cfg.save();
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        self.drain(ctx);
        self.drive_shots(ctx);
        if let Some(t0) = self.dirty {
            let now = ctx.input(|i| i.time);
            if now - t0 > 0.5 {
                if !self.demo() {
                    self.cfg.save();
                }
                self.dirty = None;
            } else {
                ctx.request_repaint_after(std::time::Duration::from_millis(550));
            }
        }
        if self.loading || matches!(self.flow, Flow::Working(_)) {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let p = Pal::of(ui.visuals().dark_mode);
        let s = self.s();
        let review_open = matches!(self.flow, Flow::Review(_));

        egui::Panel::left("nav").exact_size(224.0).resizable(false).frame(Frame::new().fill(p.sidebar).inner_margin(Margin { left: 12, right: 12, top: 18, bottom: 14 })).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add_space(6.0);
                ui.add(egui::Image::new(&self.brand).fit_to_exact_size(vec2(30.0, 30.0)));
                ui.add_space(4.0);
                ui.label(RichText::new("Wipely").font(theme::medium(18.0)).color(p.text));
            });
            ui.add_space(18.0);
            ui.spacing_mut().item_spacing.y = 2.0;
            let go = !review_open;
            for (label, page) in [(s.nav_uninstaller, Page::Uninstaller), (s.nav_cleaner, Page::Cleaner), (s.nav_tracked, Page::Tracked), (s.nav_quarantine, Page::Quarantine)] {
                if nav_item(ui, label, page, self.page == page, &p) && go {
                    self.page = page;
                    if page == Page::Quarantine {
                        self.refresh_quarantine();
                    }
                }
            }
            ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                if nav_item(ui, s.nav_settings, Page::Settings, self.page == Page::Settings, &p) && go {
                    self.page = Page::Settings;
                }
                if self.demo() {
                    ui.add_space(8.0);
                    theme::hint(ui, s.demo_banner, &p);
                }
            });
        });
        ui.painter().vline(224.5, ui.max_rect().y_range(), Stroke::new(1.0, p.line));

        // Details of the selected program sit in their own panel on the right.
        let details_id = if self.page == Page::Uninstaller && !review_open { self.current.clone() } else { None };
        if let Some(id) = details_id.clone() {
            if self.program(&id).is_some() {
                let panel = egui::Panel::right("details").exact_size(340.0).resizable(false).frame(Frame::new().fill(p.sidebar).inner_margin(Margin { left: 20, right: 16, top: 20, bottom: 14 })).show(ui, |ui| self.details_panel(ui, &p, &id));
                let edge = panel.response.rect;
                ui.painter().vline(edge.left() + 0.5, edge.y_range(), Stroke::new(1.0, p.line));
            }
        }

        if self.page == Page::Cleaner && self.cl.tab == 0 && self.cl.analysis.is_some() && !review_open {
            egui::Panel::bottom("clean-bar").frame(Frame::new().fill(p.bg).inner_margin(Margin { left: 28, right: 28, top: 12, bottom: 14 })).show(ui, |ui| self.cleaner_bar(ui, &p));
        }

        egui::CentralPanel::default().frame(Frame::new().fill(p.bg).inner_margin(Margin::symmetric(28, 22))).show(ui, |ui| {
            if let Flow::Review(_) = self.flow {
                self.review_page(ui, &p, &ctx);
                return;
            }
            match self.page {
                Page::Uninstaller => self.list_page(ui, &p, &ctx),
                Page::Cleaner => self.cleaner_page(ui, &p, &ctx),
                Page::Tracked => self.tracked_page(ui, &p, &ctx),
                Page::Quarantine => self.quarantine_page(ui, &p, &ctx),
                Page::Settings => self.settings_page(ui, &p, &ctx),
            }
        });

        self.dialogs(&ctx, &p);
        self.tracked_dialogs(&ctx, &p);
        if self.page == Page::Cleaner {
            self.cleaner_dialogs(&ctx, &p);
        }
        self.toasts(&ctx, &p);
    }
}

impl App {
    fn toasts(&mut self, ctx: &egui::Context, p: &Pal) {
        let now = ctx.input(|i| i.time);
        if let Some((t, until)) = &self.toast {
            if now > *until {
                self.toast = None;
            } else {
                let t = t.clone();
                egui::Area::new(Id::unique("toast")).order(Order::Tooltip).anchor(Align2::CENTER_BOTTOM, vec2(0.0, -24.0)).show(ctx, |ui| {
                    Frame::new().fill(p.raised).stroke(Stroke::new(1.0, p.line_hi)).corner_radius(10).inner_margin(Margin::symmetric(16, 10)).show(ui, |ui| {
                        ui.label(RichText::new(t).font(theme::reg(13.5)).color(p.text));
                    });
                });
                ctx.request_repaint_after(std::time::Duration::from_millis(200));
            }
        }
    }

    // ───────────────────────── program list ─────────────────────────

    fn list_page(&mut self, ui: &mut Ui, p: &Pal, ctx: &egui::Context) {
        let s = self.s();
        // First-run hint line.
        ui.horizontal(|ui| {
            ui.label(RichText::new(s.nav_uninstaller).font(theme::medium(22.0)).color(p.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let n = self.checked.len();
                if n > 0 {
                    let label = s.uninstall_n.replace("{n}", &n.to_string());
                    if theme::button(ui, &label, Btn::Primary, p).clicked() {
                        let progs: Vec<Program> = self.programs.iter().filter(|x| self.checked.contains(&x.id)).cloned().collect();
                        self.open_setup(progs);
                    }
                } else {
                    theme::hint(ui, s.select_hint, p);
                }
            });
        });
        ui.add_space(12.0);
        // Search + filters
        ui.horizontal(|ui| {
            theme::field_frame(p).inner_margin(Margin::symmetric(10, 4)).show(ui, |ui| {
                ui.set_width(260.0);
                ui.set_min_height(26.0);
                let te = egui::TextEdit::singleline(&mut self.search).hint_text(RichText::new(s.search).color(p.muted)).frame(Frame::NONE).desired_width(f32::INFINITY).font(theme::reg(14.0)).align(egui::Align2::LEFT_CENTER);
                ui.add(te);
            });
            ui.add_space(8.0);
            let items = [(Filter::All, s.f_all), (Filter::Store, s.f_store), (Filter::Recent, s.f_recent), (Filter::Large, s.f_large), (Filter::Tracked, s.f_tracked)];
            let segs: Vec<theme::Seg> = items.iter().map(|(_, l)| theme::Seg { label: l, icon: None }).collect();
            let sel = items.iter().position(|(f, _)| *f == self.filter).unwrap_or(0);
            if let Some(i) = theme::segmented(ui, &segs, sel, p) {
                self.filter = items[i].0;
            }
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let cols = [(SortCol::Name, s.col_name), (SortCol::Publisher, s.col_publisher), (SortCol::Version, s.col_version), (SortCol::Date, s.col_date), (SortCol::Size, s.col_size), (SortCol::Source, s.col_source)];
            let cur = cols.iter().find(|(c, _)| *c == self.sort).map(|(_, l)| *l).unwrap_or("");
            egui::ComboBox::from_id_salt("sort").width(130.0).selected_text(RichText::new(cur).font(theme::reg(13.0))).show_ui(ui, |ui| {
                for (c, l) in cols {
                    if ui.selectable_label(self.sort == c, RichText::new(l).font(theme::reg(13.0))).clicked() {
                        self.sort = c;
                    }
                }
            });
            if theme::button(ui, if self.asc { "A → Z" } else { "Z → A" }, Btn::Small, p).clicked() {
                self.asc = !self.asc;
            }
            ui.add_space(8.0);
            let sys = self.cfg.show_system;
            let upd = self.cfg.show_updates;
            let (mut a, mut b) = (sys, upd);
            ui.label(RichText::new(s.show_system).font(theme::reg(12.5)).color(p.text2));
            theme::switch(ui, &mut a, p);
            ui.label(RichText::new(s.show_updates).font(theme::reg(12.5)).color(p.text2));
            theme::switch(ui, &mut b, p);
            if a != sys || b != upd {
                self.cfg.show_system = a;
                self.cfg.show_updates = b;
                self.touch(ctx);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let vis = self.visible();
                theme::meta(ui, &i18n::plural(self.lang, vis.len(), &s.programs_count), p);
            });
        });
        ui.add_space(8.0);
        if self.loading {
            theme::hint(ui, s.loading, p);
            return;
        }
        let vis = self.visible();
        if vis.is_empty() {
            theme::hint(ui, s.no_match, p);
            return;
        }
        // Table
        let mut toggle: Option<String> = None;
        let mut select: Option<String> = None;
        let mut want_icons: Vec<(String, String)> = Vec::new();
        let row_h = 46.0;
        let w = ui.available_width();
        let show_date = w > 620.0;
        let show_type = w > 760.0;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, row_h, vis.len(), |ui, range| {
            for k in range {
                let i = vis[k];
                let prog = &self.programs[i];
                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), row_h - 2.0), Sense::click());
                let selected = self.current.as_deref() == Some(prog.id.as_str());
                let t = theme::fade(ui, resp.id.with("h"), resp.hovered());
                let painter = ui.painter();
                if selected {
                    painter.rect_filled(rect, 8.0, p.raised);
                } else if t > 0.0 {
                    painter.rect_filled(rect, 8.0, theme::alpha(p.raised, (t * 140.0) as u8));
                }
                // checkbox
                let cb = Rect::from_center_size(pos2(rect.left() + 18.0, rect.center().y), vec2(18.0, 18.0));
                let on = self.checked.contains(&prog.id);
                let cr = ui.interact(cb.expand(4.0), resp.id.with("cb"), Sense::click());
                if on {
                    ui.painter().rect_filled(cb, 4.0, p.accent);
                    theme::icon_check(ui.painter(), cb.center(), p.on_accent);
                } else {
                    ui.painter().rect(cb, 4.0, p.input, Stroke::new(1.0, p.line_hi), StrokeKind::Inside);
                }
                if cr.clicked() {
                    toggle = Some(prog.id.clone());
                }
                // icon
                let ir = Rect::from_center_size(pos2(rect.left() + 52.0, rect.center().y), vec2(28.0, 28.0));
                match self.icons.get(&prog.id) {
                    Some(Some(tex)) => {
                        ui.painter().image(tex.id(), ir, Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0)), Color32::WHITE);
                    }
                    other => {
                        if other.is_none() && !self.icon_pending.contains(&prog.id) {
                            let spec = programs::icon_spec(prog);
                            want_icons.push((prog.id.clone(), spec));
                        }
                        let ch = prog.name.chars().next().unwrap_or('?').to_uppercase().to_string();
                        ui.painter().rect(ir, 7.0, p.raised, Stroke::new(1.0, p.line), StrokeKind::Inside);
                        ui.painter().text(ir.center(), Align2::CENTER_CENTER, ch, theme::medium(14.0), p.text2);
                    }
                }
                // columns from the right
                let mut x = rect.right() - 12.0;
                let right_col = |ui: &mut Ui, x: &mut f32, w: f32, text: &str, font: FontId, col: Color32| {
                    let g = ui.painter().layout_no_wrap(text.to_string(), font, col);
                    let r = Rect::from_min_max(pos2(*x - w, rect.top()), pos2(*x, rect.bottom()));
                    ui.painter().with_clip_rect(r).galley(pos2(r.left(), r.center().y - g.size().y / 2.0), g, col);
                    *x -= w + 10.0;
                };
                if show_type {
                    let arch = match prog.arch {
                        Arch::X64 => "64",
                        Arch::X86 => "32",
                        Arch::Unknown => "",
                    };
                    let scope = if prog.per_user { s.scope_user } else { s.scope_all };
                    let t = [wipely::scan::source_label(prog.source), arch, scope].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" · ");
                    right_col(ui, &mut x, 170.0, &t, theme::mono(11.5), p.muted);
                }
                let size = self.size_kb(prog).map(|kb| human_size(kb * 1024)).unwrap_or_default();
                right_col(ui, &mut x, 74.0, &size, theme::mono(12.0), p.text2);
                if show_date {
                    right_col(ui, &mut x, 84.0, &prog.install_date, theme::mono(12.0), p.muted);
                }
                // name + publisher/version
                let name_w = (x - (rect.left() + 74.0)).max(60.0);
                let nr = Rect::from_min_size(pos2(rect.left() + 74.0, rect.top()), vec2(name_w, rect.height()));
                let painter = ui.painter().with_clip_rect(nr);
                let g1 = painter.layout_no_wrap(prog.name.clone(), theme::medium(14.0), p.text);
                painter.galley(pos2(nr.left(), nr.top() + 6.0), g1, p.text);
                let sub = if prog.publisher.is_empty() { prog.version.clone() } else if prog.version.is_empty() { prog.publisher.clone() } else { format!("{} · {}", prog.publisher, prog.version) };
                let g2 = painter.layout_no_wrap(sub, theme::reg(12.0), p.muted);
                painter.galley(pos2(nr.left(), nr.top() + 24.0), g2, p.muted);
                if resp.clicked() && !cr.hovered() {
                    select = Some(prog.id.clone());
                }
            }
        });
        for (id, spec) in want_icons {
            self.icon_pending.insert(id.clone());
            if spec.is_empty() {
                self.icons.insert(id, None);
            } else {
                let _ = self.icon_tx.send((id, spec));
            }
        }
        if let Some(id) = toggle {
            if !self.checked.remove(&id) {
                self.checked.insert(id);
            }
        }
        if let Some(id) = select {
            self.current = if self.current.as_deref() == Some(id.as_str()) { None } else { Some(id) };
        }
    }

    fn details_panel(&mut self, ui: &mut Ui, p: &Pal, id: &str) {
        let s = self.s();
        let Some(prog) = self.program(id).cloned() else { return };
        let mut open_folder: Option<String> = None;
        let mut copy: Option<String> = None;
        let mut uninstall = false;
        let mut forced = false;
        let mut close = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new(s.details).font(theme::medium(13.0)).color(p.text2));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if theme::button(ui, s.close, Btn::Link, p).clicked() {
                    close = true;
                }
            });
        });
        ui.add_space(6.0);
        ui.add(egui::Label::new(RichText::new(&prog.name).font(theme::medium(18.0)).color(p.text)).wrap());
        let sub = format!("{} {}", prog.publisher, prog.version);
        if !sub.trim().is_empty() {
            theme::hint(ui, sub.trim(), p);
        }
        ui.add_space(10.0);
        let is_self = prog.name.eq_ignore_ascii_case("wipely");
        let broken = programs::is_broken(&prog);
        ui.horizontal(|ui| {
            if is_self {
                theme::hint(ui, s.d_protected, p);
            } else if !prog.removable {
                theme::hint(ui, s.d_not_removable, p);
            } else {
                if theme::button(ui, s.uninstall, Btn::Primary, p).clicked() {
                    uninstall = true;
                }
                if prog.source != Source::Store && theme::button(ui, s.forced_btn, Btn::Secondary, p).clicked() {
                    forced = true;
                }
            }
        });
        if broken && !is_self {
            ui.add_space(6.0);
            ui.add(egui::Label::new(RichText::new(s.d_broken).font(theme::reg(12.5)).color(p.warning)).wrap());
        }
        ui.add_space(12.0);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            let mut field = |ui: &mut Ui, label: &str, value: &str, mono: bool, folder: bool, copyable: bool| {
                ui.label(RichText::new(label).font(theme::medium(12.0)).color(p.text2));
                if value.is_empty() {
                    theme::hint(ui, s.d_none, p);
                } else {
                    ui.add(egui::Label::new(RichText::new(value).font(if mono { theme::mono(12.0) } else { theme::reg(13.0) }).color(p.text)).wrap());
                }
                if !value.is_empty() && (folder || copyable) {
                    ui.horizontal(|ui| {
                        if folder && theme::button(ui, s.d_open, Btn::Link, p).clicked() {
                            open_folder = Some(value.to_string());
                        }
                        if copyable && theme::button(ui, s.d_copy, Btn::Link, p).clicked() {
                            copy = Some(value.to_string());
                        }
                    });
                }
                ui.add_space(8.0);
            };
            field(ui, s.d_install_folder, prog.install_location.as_deref().unwrap_or(""), true, prog.install_location.is_some(), false);
            field(ui, s.d_key, prog.key_path.as_deref().unwrap_or(""), true, false, true);
            field(ui, s.d_uninstall_cmd, prog.uninstall_string.as_deref().unwrap_or(""), true, false, false);
            field(ui, s.d_quiet_cmd, prog.quiet_uninstall_string.as_deref().unwrap_or(""), true, false, false);
            if let Some(url) = &prog.url {
                if (url.starts_with("https://") || url.starts_with("http://")) && theme::button(ui, s.d_website, Btn::Link, p).clicked() {
                    ui.ctx().open_url(egui::OpenUrl::new_tab(url.clone()));
                }
                ui.add_space(8.0);
            }
            ui.label(RichText::new(s.d_values).font(theme::medium(12.0)).color(p.text2));
            for (k, v) in &prog.all_values {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(k).font(theme::mono(11.5)).color(p.muted));
                    ui.label(RichText::new(truncate_mid(v, 80)).font(theme::mono(11.5)).color(p.text2));
                });
            }
        });
        if close {
            self.current = None;
        }
        if let Some(path) = open_folder {
            let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
        }
        if let Some(t) = copy {
            ui.ctx().copy_text(t);
            self.toast = Some((s.copied.to_string(), ui.ctx().input(|i| i.time) + 1.5));
        }
        if uninstall || forced {
            self.open_setup(vec![prog]);
            if forced {
                if let Flow::Setup(st) = &mut self.flow {
                    st.forced = true;
                }
            }
        }
    }

    // ───────────────────────── dialogs ─────────────────────────

    fn dialogs(&mut self, ctx: &egui::Context, p: &Pal) {
        let s = self.s();
        let flow = std::mem::replace(&mut self.flow, Flow::None);
        self.flow = match flow {
            Flow::None => {
                self.intro_dialog(ctx, p);
                Flow::None
            }
            Flow::Setup(mut st) => {
                dim_layer(ctx);
                let (mut start, mut cancel) = (false, false);
                let dry = self.cfg.dry_run;
                dialog(ctx, p, "setup", 460.0, |ui| {
                    let t = if st.programs.len() == 1 { s.setup_title.replace("{name}", &st.programs[0].name) } else { s.setup_title_batch.replace("{n}", &st.programs.len().to_string()) };
                    title(ui, &t, p);
                    ui.add_space(12.0);
                    theme::section(ui, s.scan_mode, p);
                    ui.add_space(4.0);
                    let modes = [(Mode::Safe, s.mode_safe), (Mode::Moderate, s.mode_moderate), (Mode::Advanced, s.mode_advanced)];
                    let segs: Vec<theme::Seg> = modes.iter().map(|(_, l)| theme::Seg { label: l, icon: None }).collect();
                    let sel = modes.iter().position(|(m, _)| *m == st.mode).unwrap_or(0);
                    if let Some(i) = theme::segmented(ui, &segs, sel, p) {
                        st.mode = modes[i].0;
                    }
                    ui.add_space(4.0);
                    theme::hint(ui, match st.mode {
                        Mode::Safe => s.mode_safe_hint,
                        Mode::Moderate => s.mode_moderate_hint,
                        Mode::Advanced => s.mode_advanced_hint,
                    }, p);
                    ui.add_space(14.0);
                    check_row(ui, s.restore_cb, Some(s.restore_hint), &mut st.restore, p);
                    ui.add_space(8.0);
                    check_row(ui, s.quiet_cb, None, &mut st.quiet, p);
                    ui.add_space(8.0);
                    check_row(ui, s.forced_cb, None, &mut st.forced, p);
                    if st.forced {
                        ui.add_space(4.0);
                        ui.add(egui::Label::new(RichText::new(s.forced_warn).font(theme::reg(12.5)).color(p.warning)).wrap());
                    }
                    ui.add_space(14.0);
                    theme::hint(ui, if dry { s.dry_note } else { s.admin_note }, p);
                    ui.add_space(16.0);
                    ui.horizontal(|ui| {
                        if theme::button(ui, s.start, Btn::Primary, p).clicked() {
                            start = true;
                        }
                        if theme::button(ui, s.cancel, Btn::Secondary, p).clicked() {
                            cancel = true;
                        }
                    });
                });
                if start {
                    self.start_run(ctx, st);
                    std::mem::replace(&mut self.flow, Flow::None)
                } else if cancel {
                    Flow::None
                } else {
                    Flow::Setup(st)
                }
            }
            Flow::Working(text) => {
                dim_layer(ctx);
                dialog(ctx, p, "working", 400.0, |ui| {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().color(p.accent));
                        ui.add_space(8.0);
                        ui.add(egui::Label::new(RichText::new(&text).font(theme::reg(14.0)).color(p.text)).wrap());
                    });
                });
                Flow::Working(text)
            }
            Flow::Confirm(reason, reply) => {
                dim_layer(ctx);
                let mut ans: Option<bool> = None;
                dialog(ctx, p, "confirm", 420.0, |ui| {
                    title(ui, s.no_restore_title, p);
                    ui.add_space(8.0);
                    if let Some(when) = reason.strip_prefix("throttle|") {
                        body(ui, &s.rp_continue_body.replace("{reason}", &s.rp_throttle.replace("{time}", when)), p);
                    } else {
                        body(ui, &s.no_restore_body.replace("{reason}", reason.trim_end_matches('.')), p);
                    }
                    ui.add_space(16.0);
                    ui.horizontal(|ui| {
                        if theme::button(ui, s.continue_btn, Btn::Primary, p).clicked() {
                            ans = Some(true);
                        }
                        if theme::button(ui, s.cancel, Btn::Secondary, p).clicked() {
                            ans = Some(false);
                        }
                    });
                });
                match ans {
                    Some(a) => {
                        let _ = reply.send(a);
                        Flow::Working(s.st_scan.to_string())
                    }
                    None => Flow::Confirm(reason, reply),
                }
            }
            Flow::Review(r) => Flow::Review(r),
            Flow::Summary(mut sm) => {
                dim_layer(ctx);
                let (mut close, mut undo) = (false, false);
                dialog(ctx, p, "summary", 480.0, |ui| {
                    title(ui, s.done_title, p);
                    ui.add_space(8.0);
                    body(ui, &if sm.dry { s.dry_done.replace("{n}", &sm.moved.to_string()) } else { s.done_body.replace("{n}", &sm.moved.to_string()) }, p);
                    if !sm.restore.is_empty() {
                        ui.add_space(4.0);
                        theme::hint(ui, &s.restore_status.replace("{s}", &sm.restore), p);
                    }
                    if sm.reboot {
                        ui.add_space(6.0);
                        ui.add(egui::Label::new(RichText::new(s.reboot_needed).font(theme::reg(13.0)).color(p.warning)).wrap());
                    }
                    if !sm.failed.is_empty() {
                        ui.add_space(8.0);
                        ui.label(RichText::new(s.failed_n.replace("{n}", &sm.failed.len().to_string())).font(theme::medium(13.0)).color(p.negative));
                        egui::ScrollArea::vertical().max_height(110.0).show(ui, |ui| {
                            for f in &sm.failed {
                                ui.add(egui::Label::new(RichText::new(truncate_mid(f, 120)).font(theme::mono(11.5)).color(p.text2)).wrap());
                            }
                        });
                    }
                    if let Some(n) = sm.undone {
                        ui.add_space(8.0);
                        ui.label(RichText::new(s.undone.replace("{n}", &n.to_string())).font(theme::medium(13.0)).color(p.positive));
                    }
                    ui.add_space(16.0);
                    ui.horizontal(|ui| {
                        if theme::button(ui, s.close, Btn::Primary, p).clicked() {
                            close = true;
                        }
                        if !sm.dry && !sm.sessions.is_empty() && sm.undone.is_none() && !sm.working && theme::button(ui, s.undo, Btn::Secondary, p).clicked() {
                            undo = true;
                        }
                        if sm.working {
                            ui.add(egui::Spinner::new().color(p.accent));
                        }
                    });
                });
                if undo {
                    sm.working = true;
                    let sessions = sm.sessions.clone();
                    for sid in sessions {
                        self.restore_async(ctx, sid, None, false);
                    }
                }
                if close { Flow::None } else { Flow::Summary(sm) }
            }
        };
    }

    fn intro_dialog(&mut self, ctx: &egui::Context, p: &Pal) {
        if !self.intro {
            return;
        }
        let s = self.s();
        dim_layer(ctx);
        const STEPS: usize = 3;
        let step = self.intro_step.min(STEPS - 1);
        let (head, text) = match step {
            0 => (s.intro_s1_title, s.intro_s1_body),
            1 => (s.intro_s2_title, s.intro_s2_body),
            _ => (s.intro_s3_title, s.intro_s3_body),
        };
        let mut close = false;
        let mut go: i32 = 0;
        dialog(ctx, p, "intro", 460.0, |ui| {
            ui.label(RichText::new(s.intro_step.replace("{n}", &(step + 1).to_string()).replace("{m}", &STEPS.to_string())).font(theme::reg(12.0)).color(p.muted));
            ui.add_space(4.0);
            title(ui, head, p);
            ui.add_space(10.0);
            ui.allocate_ui(vec2(460.0, 96.0), |ui| body(ui, text, p));
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                for i in 0..STEPS {
                    let (r, _) = ui.allocate_exact_size(vec2(18.0, 8.0), Sense::hover());
                    let c = if i == step { p.accent } else { p.line_hi };
                    ui.painter().rect_filled(egui::Rect::from_center_size(r.center(), vec2(if i == step { 16.0 } else { 8.0 }, 6.0)), 3.0, c);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if step + 1 == STEPS {
                        if theme::button(ui, s.start, Btn::Primary, p).clicked() {
                            close = true;
                        }
                    } else if theme::button(ui, s.intro_next, Btn::Primary, p).clicked() {
                        go = 1;
                    }
                    if step > 0 && theme::button(ui, s.intro_back, Btn::Quiet, p).clicked() {
                        go = -1;
                    }
                    if step + 1 < STEPS && theme::button(ui, s.skip, Btn::Quiet, p).clicked() {
                        close = true;
                    }
                });
            });
        });
        if go != 0 {
            self.intro_step = (step as i32 + go).clamp(0, STEPS as i32 - 1) as usize;
        }
        if close {
            self.intro = false;
            self.intro_step = 0;
            self.cfg.first_run_done = true;
            self.touch(ctx);
        }
    }

    // ───────────────────────── review ─────────────────────────

    fn review_page(&mut self, ui: &mut Ui, p: &Pal, ctx: &egui::Context) {
        let s = self.s();
        let lang_code = self.lang.code();
        let Flow::Review(mut rv) = std::mem::replace(&mut self.flow, Flow::None) else { return };
        let mode = rv.mode;
        let batch_info = self.batch.as_ref().map(|b| (b.idx + 1, b.queue.len())).unwrap_or((1, 1));
        let items: Vec<Item> = rv.prepared.scan.items.iter().filter(|i| i.visible(mode)).cloned().collect();
        let mut commit = false;
        let mut skip = false;
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(RichText::new(s.review_title.replace("{name}", &rv.prepared.program_name)).font(theme::medium(22.0)).color(p.text));
                theme::hint(ui, &s.review_sub.replace("{n}", &items.len().to_string()), p);
                if batch_info.1 > 1 {
                    theme::hint(ui, &s.next_of.replace("{i}", &batch_info.0.to_string()).replace("{n}", &batch_info.1.to_string()), p);
                }
            });
        });
        for n in &rv.prepared.scan.notes {
            ui.add_space(4.0);
            theme::hint(ui, &wipely::msg::tr(n, lang_code), p);
        }
        if !rv.prepared.uninstall_note.is_empty() {
            theme::hint(ui, &wipely::msg::tr(&rv.prepared.uninstall_note, lang_code), p);
        }
        ui.add_space(10.0);
        // Selection shortcuts
        ui.horizontal(|ui| {
            if theme::button(ui, s.sel_all, Btn::Small, p).clicked() {
                rv.sel = items.iter().filter(|i| i.selectable()).map(|i| i.id).collect();
            }
            if theme::button(ui, s.sel_none, Btn::Small, p).clicked() {
                rv.sel.clear();
            }
            if theme::button(ui, s.sel_high, Btn::Small, p).clicked() {
                rv.sel = items.iter().filter(|i| i.selectable() && !i.user_data && i.confidence == Confidence::High).map(|i| i.id).collect();
            }
            if theme::button(ui, s.sel_medium, Btn::Small, p).clicked() {
                rv.sel = items.iter().filter(|i| i.selectable() && !i.user_data && i.confidence >= Confidence::Medium).map(|i| i.id).collect();
            }
        });
        ui.add_space(8.0);
        // Footer first (bottom-up) so the list gets the rest.
        let total: u64 = items.iter().filter(|i| rv.sel.contains(&i.id)).map(|i| i.size).sum();
        let selected_n = items.iter().filter(|i| rv.sel.contains(&i.id)).count();
        egui::Panel::bottom("review-footer").frame(Frame::new().fill(p.bg).inner_margin(Margin { left: 0, right: 0, top: 12, bottom: 0 })).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(s.total_line.replace("{sel}", &i18n::plural(self.lang, selected_n, &s.selected_count)).replace("{size}", &human_size(total))).font(theme::reg(13.5)).color(p.text2));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if theme::button(ui, s.move_btn, Btn::Primary, p).clicked() {
                        commit = true;
                    }
                    if theme::button(ui, s.skip, Btn::Secondary, p).clicked() {
                        skip = true;
                    }
                });
            });
        });
        if items.is_empty() {
            theme::hint(ui, s.nothing_found, p);
        }
        // Flatten into group headers and rows.
        enum Row {
            Head(&'static str, usize),
            Item(usize),
        }
        let mut rows: Vec<Row> = Vec::new();
        for (g, name) in [(Group::Files, s.g_files), (Group::Registry, s.g_registry), (Group::Services, s.g_services), (Group::Shortcuts, s.g_shortcuts)] {
            let idx: Vec<usize> = (0..items.len()).filter(|&i| items[i].group() == g).collect();
            if idx.is_empty() {
                continue;
            }
            rows.push(Row::Head(name, idx.len()));
            rows.extend(idx.into_iter().map(Row::Item));
        }
        let mut toggle: Option<u32> = None;
        let mut ask: Option<u32> = None;
        let mut open_loc: Option<String> = None;
        let row_h = 44.0;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, row_h, rows.len(), |ui, range| {
            for k in range {
                match &rows[k] {
                    Row::Head(name, n) => {
                        let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), row_h - 2.0), Sense::hover());
                        ui.painter().text(pos2(rect.left() + 4.0, rect.bottom() - 10.0), Align2::LEFT_BOTTOM, format!("{}  ·  {}", name, n), theme::medium(13.0), p.text2);
                        ui.painter().hline(rect.x_range(), rect.bottom(), Stroke::new(1.0, p.line));
                    }
                    Row::Item(i) => {
                        let it = &items[*i];
                        let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), row_h - 2.0), Sense::click());
                        if resp.hovered() {
                            ui.painter().rect_filled(rect, 8.0, theme::alpha(p.raised, 120));
                        }
                        let cb = Rect::from_center_size(pos2(rect.left() + 18.0, rect.center().y), vec2(16.0, 16.0));
                        let unlocked = rv.unlocked.contains(&it.id);
                        let on = rv.sel.contains(&it.id);
                        let enabled = it.selectable() || it.unlockable(mode);
                        if on && enabled && (it.selectable() || unlocked) {
                            ui.painter().rect_filled(cb, 4.0, p.accent);
                            theme::icon_check(ui.painter(), cb.center(), p.on_accent);
                        } else {
                            ui.painter().rect(cb, 4.0, if enabled { p.input } else { p.raised }, Stroke::new(1.0, if enabled { p.line_hi } else { p.line }), StrokeKind::Inside);
                        }
                        if resp.clicked() && enabled {
                            if it.shared_kept && !unlocked {
                                ask = Some(it.id);
                            } else {
                                toggle = Some(it.id);
                            }
                        }
                        // right: confidence + size
                        let mut x = rect.right() - 12.0;
                        let (label, col) = if it.shared_kept {
                            (if it.shared_similar { s.similar_kept } else { s.shared_kept }, p.muted)
                        } else if it.kind == Kind::Driver {
                            (s.conf_high, p.muted)
                        } else {
                            (conf_name(it.confidence, s), conf_color(it.confidence, p))
                        };
                        let g = ui.painter().layout_no_wrap(label.to_string(), theme::medium(11.5), col);
                        let bw = g.size().x + 14.0;
                        let br = Rect::from_min_size(pos2(x - bw, rect.center().y - 10.0), vec2(bw, 20.0));
                        ui.painter().rect(br, 6.0, theme::alpha(col, if p.dark { 30 } else { 26 }), Stroke::new(1.0, theme::alpha(col, 90)), StrokeKind::Inside);
                        ui.painter().galley(pos2(br.left() + 7.0, br.center().y - g.size().y / 2.0), g, col);
                        x -= bw + 12.0;
                        if it.size > 0 {
                            let sz = human_size(it.size);
                            let g = ui.painter().layout_no_wrap(sz, theme::mono(12.0), p.text2);
                            ui.painter().galley(pos2(x - g.size().x, rect.center().y - g.size().y / 2.0), g.clone(), p.text2);
                            x -= g.size().x + 12.0;
                        }
                        if it.user_data {
                            let g = ui.painter().layout_no_wrap(s.user_data.to_string(), theme::medium(11.5), p.warning);
                            ui.painter().galley(pos2(x - g.size().x, rect.center().y - g.size().y / 2.0), g.clone(), p.warning);
                            x -= g.size().x + 12.0;
                        }
                        let tr = Rect::from_min_max(pos2(rect.left() + 38.0, rect.top()), pos2(x, rect.bottom()));
                        let painter = ui.painter().with_clip_rect(tr);
                        let head = match (&it.value, it.kind) {
                            (Some(v), _) => if v.is_empty() { format!("{}  {}", it.target, s.t_default_value) } else { format!("{}  [{}]", it.target, v) },
                            _ => it.target.clone(),
                        };
                        let g1 = painter.layout_no_wrap(head, theme::mono(12.5), if enabled { p.text } else { p.muted });
                        painter.galley(pos2(tr.left(), tr.top() + 5.0), g1, p.text);
                        let reason = if it.kind == Kind::Driver { s.driver_note.to_string() } else { wipely::msg::tr(&it.reason, lang_code) };
                        let g2 = painter.layout_no_wrap(reason, theme::reg(12.0), p.muted);
                        painter.galley(pos2(tr.left(), tr.top() + 23.0), g2, p.muted);
                        let target = it.target.clone();
                        let kind = it.kind;
                        resp.context_menu(|ui| {
                            if matches!(kind, Kind::Dir | Kind::File | Kind::Shortcut) && ui.button(s.open_location).clicked() {
                                open_loc = Some(target.clone());
                                ui.close();
                            }
                        });
                    }
                }
            }
        });
        if let Some(id) = toggle {
            if !rv.sel.remove(&id) {
                rv.sel.insert(id);
            } else {
                rv.unlocked.remove(&id);
            }
        }
        if ask.is_some() {
            rv.ask_unlock = ask;
        }
        if let Some(id) = rv.ask_unlock {
            let other = items.iter().find(|i| i.id == id).map(|i| i.shared_with.clone()).unwrap_or_default();
            dim_layer(ctx);
            let mut ans: Option<bool> = None;
            dialog(ctx, p, "unlock", 440.0, |ui| {
                title(ui, s.unlock_title, p);
                ui.add_space(8.0);
                body(ui, &s.unlock_body.replace("{other}", &other), p);
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    if theme::button(ui, s.unlock_btn, Btn::Primary, p).clicked() {
                        ans = Some(true);
                    }
                    if theme::button(ui, s.cancel, Btn::Secondary, p).clicked() {
                        ans = Some(false);
                    }
                });
            });
            if let Some(a) = ans {
                if a {
                    rv.unlocked.insert(id);
                    rv.sel.insert(id);
                }
                rv.ask_unlock = None;
            }
        }
        if let Some(path) = open_loc {
            let pth = std::path::Path::new(&path);
            let dir = if pth.is_dir() { pth.to_path_buf() } else { pth.parent().map(|x| x.to_path_buf()).unwrap_or_default() };
            let _ = std::process::Command::new("explorer.exe").arg(dir).spawn();
        }
        let _ = ctx;
        if commit {
            let sel = rv.sel.clone();
            // Only visible, selectable items can go.
            rv.sel = items.iter().filter(|i| sel.contains(&i.id) && (i.selectable() || (rv.unlocked.contains(&i.id) && i.unlockable(mode)))).map(|i| i.id).collect();
            self.commit(ctx, rv);
        } else if skip {
            // Skip this program, go on with the batch.
            let ok = Ok(Committed { session_id: String::new(), results: vec![], reboot_needed: false });
            self.on_committed(ctx, ok);
        } else {
            self.flow = Flow::Review(rv);
        }
    }

    // ───────────────────────── quarantine ─────────────────────────

    fn quarantine_page(&mut self, ui: &mut Ui, p: &Pal, ctx: &egui::Context) {
        let s = self.s();
        ui.horizontal(|ui| {
            ui.label(RichText::new(s.nav_quarantine).font(theme::medium(22.0)).color(p.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !self.sessions.is_empty() && theme::button(ui, s.q_empty_btn, Btn::Secondary, p).clicked() {
                    self.q_confirm_empty = true;
                }
                let size = if self.demo() { 410 << 20 } else { quarantine::quarantine_size() };
                theme::meta(ui, &s.q_size.replace("{size}", &human_size(size)), p);
            });
        });
        ui.add_space(6.0);
        if let Some(m) = &self.q_msg {
            ui.add(egui::Label::new(RichText::new(m).font(theme::reg(13.0)).color(p.warning)).wrap());
        }
        theme::hint(ui, s.restore_admin, p);
        ui.add_space(10.0);
        let mut restore: Option<(String, Option<Vec<u32>>)> = None;
        let mut del: Option<String> = None;
        let mut open: Option<Option<String>> = None;
        let untrusted = self.untrusted.clone();
        let lang_code = self.lang.code();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            if self.sessions.is_empty() {
                theme::hint(ui, s.q_empty, p);
            }
            for m in &self.sessions {
                let is_open = self.q_open.as_deref() == Some(m.id.as_str());
                theme::card(p).inner_margin(Margin::same(14)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        if theme::disclosure(ui, &m.program, is_open, p).clicked() {
                            open = Some(if is_open { None } else { Some(m.id.clone()) });
                        }
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let size: u64 = m.items.iter().map(|i| i.size).sum();
                            theme::meta(ui, &format!("{} · {} · {}", wipely::util::format_local(m.created), s.q_items.replace("{n}", &m.items.len().to_string()), human_size(size)), p);
                            if untrusted.contains_key(&m.id) {
                                ui.label(RichText::new(s.q_untrusted).font(theme::medium(12.5)).color(p.warning));
                            }
                        });
                    });
                    if is_open {
                        ui.add_space(8.0);
                        let distrust = untrusted.get(&m.id);
                        if let Some(why) = distrust {
                            ui.add(egui::Label::new(RichText::new(s.q_untrusted_note.replace("{reason}", &wipely::msg::tr(why, lang_code))).font(theme::reg(13.0)).color(p.warning)).wrap());
                            ui.add_space(6.0);
                        }
                        for it in &m.items {
                            ui.horizontal(|ui| {
                                let key = (m.id.clone(), it.id);
                                let mut on = self.q_sel.contains(&key);
                                let can = it.status != Status::Restored && distrust.is_none();
                                if checkbox(ui, on, can, p).clicked() && can {
                                    on = !on;
                                    if on {
                                        self.q_sel.insert(key);
                                    } else {
                                        self.q_sel.remove(&key);
                                    }
                                }
                                let st = match it.status {
                                    Status::Restored => format!("  ({})", s.q_restored),
                                    Status::PendingReboot => format!("  ({})", s.q_pending),
                                    _ => String::new(),
                                };
                                ui.add(egui::Label::new(RichText::new(format!("{}{}", truncate_mid(&it.original, 90), st)).font(theme::mono(12.0)).color(if can { p.text2 } else { p.muted })).truncate());
                            });
                        }
                        ui.add_space(6.0);
                        theme::hint(ui, &format!("Restore point: {}", m.restore_point), p);
                        ui.add_space(8.0);
                        if m.items.is_empty() {
                            theme::hint(ui, s.q_nothing, p);
                        }
                        ui.horizontal(|ui| {
                            if m.items.is_empty() || distrust.is_some() {
                                return;
                            }
                            if theme::button(ui, s.restore_all, Btn::Secondary, p).clicked() {
                                restore = Some((m.id.clone(), None));
                            }
                            let picked: Vec<u32> = self.q_sel.iter().filter(|(sid, _)| *sid == m.id).map(|(_, i)| *i).collect();
                            if !picked.is_empty() && theme::button(ui, s.restore_sel, Btn::Secondary, p).clicked() {
                                restore = Some((m.id.clone(), Some(picked)));
                            }
                            if theme::button(ui, s.del_perm, Btn::Quiet, p).clicked() {
                                del = Some(m.id.clone());
                            }
                        });
                    }
                });
                ui.add_space(8.0);
            }
            ui.add_space(12.0);
            theme::divider(ui, p);
            ui.label(RichText::new(s.log_title).font(theme::medium(14.0)).color(p.text));
            ui.add_space(6.0);
            if self.log_lines.is_empty() {
                theme::hint(ui, s.log_empty, p);
            }
            for l in self.log_lines.iter().rev().take(200) {
                ui.add(egui::Label::new(RichText::new(l).font(theme::mono(11.5)).color(p.muted)).truncate());
            }
        });
        if let Some(o) = open {
            self.q_open = o;
        }
        if let Some((id, only)) = restore {
            self.q_msg = None;
            self.restore_async(ctx, id, only, false);
        }
        if let Some(id) = del {
            self.q_confirm_del = Some(id);
        }
        // Confirmations
        if self.q_confirm_del.is_some() || self.q_confirm_empty {
            dim_layer(ctx);
            let mut ans: Option<bool> = None;
            let empty = self.q_confirm_empty;
            dialog(ctx, p, "q-confirm", 400.0, |ui| {
                body(ui, if empty { s.q_confirm_empty } else { s.confirm_del }, p);
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if theme::button(ui, s.yes, Btn::Primary, p).clicked() {
                        ans = Some(true);
                    }
                    if theme::button(ui, s.no, Btn::Secondary, p).clicked() {
                        ans = Some(false);
                    }
                });
            });
            if let Some(a) = ans {
                if a {
                    let ids: Vec<String> = if empty { self.sessions.iter().filter(|m| !self.untrusted.contains_key(&m.id)).map(|m| m.id.clone()).collect() } else { vec![self.q_confirm_del.clone().unwrap()] };
                    self.delete_async(ctx, ids);
                }
                self.q_confirm_del = None;
                self.q_confirm_empty = false;
            }
        }
    }

    // ───────────────────────── settings ─────────────────────────

    fn settings_page(&mut self, ui: &mut Ui, p: &Pal, ctx: &egui::Context) {
        let s = self.s();
        ui.label(RichText::new(s.nav_settings).font(theme::medium(22.0)).color(p.text));
        ui.add_space(12.0);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width(640.0);
            let mut lang = self.lang;
            if i18n::language_row(ui, &mut lang, p) {
                self.lang = lang;
                self.cfg.language = Some(lang.code().to_string());
                self.touch(ctx);
            }
            ui.add_space(6.0);
            let mut mode = self.cfg.theme;
            if i18n::theme_row(ui, &mut mode, self.lang, p) {
                self.cfg.theme = mode;
                theme::apply(ctx, mode);
                self.touch(ctx);
            }
            theme::divider(ui, p);
            // default scan mode
            ui.horizontal(|ui| {
                ui.label(RichText::new(s.s_scan_mode).font(theme::reg(14.0)).color(p.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let modes = [(Mode::Safe, s.mode_safe), (Mode::Moderate, s.mode_moderate), (Mode::Advanced, s.mode_advanced)];
                    let segs: Vec<theme::Seg> = modes.iter().map(|(_, l)| theme::Seg { label: l, icon: None }).collect();
                    let sel = modes.iter().position(|(m, _)| *m == self.cfg.scan_mode).unwrap_or(0);
                    if let Some(i) = theme::segmented(ui, &segs, sel, p) {
                        self.cfg.scan_mode = modes[i].0;
                        self.touch(ctx);
                    }
                });
            });
            ui.add_space(10.0);
            let mut v = self.cfg.restore_points;
            if switch_row(ui, p, s.s_restore, s.s_restore_hint, &mut v) {
                self.cfg.restore_points = v;
                self.touch(ctx);
            }
            ui.add_space(10.0);
            let mut menu = self.cfg.explorer_menu;
            if switch_row(ui, p, s.s_menu, s.s_menu_hint, &mut menu) {
                // Only on the user's action, and only the current user's own settings (HKCU).
                let exe = std::env::current_exe().map(|e| e.to_string_lossy().to_string()).unwrap_or_default();
                if self.demo() || wipely::procwatch::set_menu(wipely::procwatch::MENU_BASE, menu, &exe, s.t_menu_label) {
                    self.cfg.explorer_menu = menu;
                }
                self.touch(ctx);
            }
            ui.add_space(10.0);
            let mut multi = self.cfg.allow_multi_restore;
            if switch_row(ui, p, s.s_multi_rp, s.s_multi_rp_hint, &mut multi) {
                // Only on the user's action; the helper changes the Windows value and the setting follows the result.
                self.set_multi_restore(ctx, multi);
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(s.s_retention).font(theme::reg(14.0)).color(p.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let opts = [(7u32, s.ret_7), (30, s.ret_30), (90, s.ret_90), (0, s.ret_forever)];
                    let cur = opts.iter().find(|(d, _)| *d == self.cfg.retention_days).map(|(_, l)| *l).unwrap_or(s.ret_30);
                    egui::ComboBox::from_id_salt("retention").width(150.0).selected_text(RichText::new(cur).font(theme::reg(13.5))).show_ui(ui, |ui| {
                        for (d, l) in opts {
                            if ui.selectable_label(self.cfg.retention_days == d, RichText::new(l).font(theme::reg(13.5))).clicked() {
                                self.cfg.retention_days = d;
                                self.touch(ctx);
                            }
                        }
                    });
                });
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(RichText::new(s.s_cl_reminder).font(theme::reg(14.0)).color(p.text));
                    theme::hint(ui, s.s_cl_reminder_hint, p);
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let opts = [(0u32, s.cl_rem_off), (2, s.cl_rem_2), (4, s.cl_rem_4), (8, s.cl_rem_8)];
                    let segs: Vec<theme::Seg> = opts.iter().map(|(_, l)| theme::Seg { label: l, icon: None }).collect();
                    let sel = opts.iter().position(|(w, _)| *w == self.cfg.cleaner_reminder_weeks).unwrap_or(0);
                    if let Some(i) = theme::segmented(ui, &segs, sel, p) {
                        self.cfg.cleaner_reminder_weeks = opts[i].0;
                        self.touch(ctx);
                    }
                });
            });
            ui.add_space(10.0);
            let mut v = self.cfg.dry_run;
            if switch_row(ui, p, s.s_dry, s.s_dry_hint, &mut v) {
                self.cfg.dry_run = v;
                self.touch(ctx);
            }
            ui.add_space(10.0);
            let mut v = self.cfg.show_system;
            if switch_row(ui, p, s.s_show_system, "", &mut v) {
                self.cfg.show_system = v;
                self.touch(ctx);
            }
            ui.add_space(10.0);
            let mut v = self.cfg.show_updates;
            if switch_row(ui, p, s.s_show_updates, "", &mut v) {
                self.cfg.show_updates = v;
                self.touch(ctx);
            }
            ui.add_space(10.0);
            let mut v = self.cfg.track_installs;
            if switch_row(ui, p, s.s_track, s.s_track_hint, &mut v) {
                self.cfg.track_installs = v;
                self.touch(ctx);
            }
            // Updates
            let u = nimvoro::strings(self.lang);
            theme::divider(ui, p);
            theme::section(ui, u.updates, p);
            let mut check = self.cfg.check_updates;
            if switch_row(ui, p, u.check_on_start, u.check_on_start_hint, &mut check) {
                self.cfg.check_updates = check;
                self.touch(ctx);
            }
            ui.horizontal(|ui| {
                theme::hint(ui, &self.updater.status_text(self.lang), p);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if !self.updater.is_checking() && theme::button(ui, u.check_now, Btn::Link, p).clicked() {
                        let c = ctx.clone();
                        self.updater.check(move || c.request_repaint());
                    }
                });
            });
            if let UpdateState::Available { version, .. } = self.updater.state() {
                ui.add_space(8.0);
                theme::card(p).inner_margin(Margin::same(12)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if update_ui::progress(ui, &self.updater, self.lang, p) {
                        return;
                    }
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(u.available.replace("{v}", &version)).font(theme::medium(14.0)).color(p.text));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if theme::button(ui, u.update_btn, Btn::Primary, p).clicked() {
                                let saved = self.cfg.save();
                                if self.updater.apply_if(saved) {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            }
                        });
                    });
                });
            }
            theme::divider(ui, p);
            support::support_section(ui, self.lang);
            theme::divider(ui, p);
            theme::section(ui, s.s_about, p);
            ui.add_space(4.0);
            body(ui, s.about_text, p);
            ui.add_space(4.0);
            theme::meta(ui, &s.version.replace("{v}", env!("CARGO_PKG_VERSION")), p);
            ui.add_space(12.0);
        });
    }
}

impl Drop for App {
    fn drop(&mut self) {
        if self.dirty.is_some() && !self.launch.demo {
            self.cfg.save();
        }
        // Tell the helper to leave; it also leaves by itself when this process ends.
        if let Some(c) = self.client.lock().unwrap().take() {
            let _ = c.call(wipely::ipc::Request::Shutdown);
        }
    }
}
