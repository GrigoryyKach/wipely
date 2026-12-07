//! The Cleaner page: the junk cleaner (analyse, then clean) and the read-only large-files finder.

use super::*;
use wipely::bigfiles::{self, Found, Progress};
use wipely::cleaner::{self, Category, CleanResult, FileHit, Kind as CKind, Level};
use wipely::diskclean::{self, HandlerInfo};
use wipely::ipc::{Request, Response};

pub(super) struct Analysis {
    pub cats: Vec<Category>,
    pub handlers: Vec<HandlerInfo>,
    pub secs: f32,
}

pub(super) enum FilesState {
    Loading,
    Ready(Vec<FileHit>, u64),
    Failed(String),
}

pub(super) struct Report {
    pub results: Vec<CleanResult>,
    pub errors: Vec<String>,
    pub dry: bool,
}

#[derive(Default)]
pub(super) struct Big {
    pub drives: Vec<String>,
    pub sel: usize,
    pub running: bool,
    pub prog: Arc<Progress>,
    pub found: Option<Found>,
}

#[derive(Default)]
pub(super) struct CleanerUi {
    pub tab: usize,
    pub analyzing: bool,
    pub analysis: Option<Analysis>,
    pub sel: HashSet<String>,
    pub hsel: HashSet<String>,
    pub open: HashSet<String>,
    pub files: HashMap<String, FilesState>,
    pub confirm: bool,
    pub working: Option<String>,
    pub report: Option<Report>,
    pub big: Big,
}

fn level_name(l: Level, s: &S) -> &'static str {
    match l {
        Level::Safe => s.cl_level_safe,
        Level::Moderate => s.cl_level_moderate,
        Level::Advanced => s.cl_level_advanced,
    }
}

fn level_color(l: Level, p: &Pal) -> Color32 {
    match l {
        Level::Safe => p.positive,
        Level::Moderate => p.warning,
        Level::Advanced => p.text2,
    }
}

fn file_key(cat: &str, root: &str) -> String {
    format!("{}|{}", cat, root)
}

impl CleanerUi {
    /// The size that cleaning this category would free right now (handlers count by their own ticks).
    fn picked_size(&self, c: &Category, a: &Analysis) -> Option<u64> {
        if c.kind == CKind::Handlers {
            let picked: Vec<&HandlerInfo> = a.handlers.iter().filter(|h| self.hsel.contains(&h.key)).collect();
            return if picked.is_empty() { None } else { Some(picked.iter().map(|h| h.size).sum()) };
        }
        if self.sel.contains(&c.id) && c.blocked.is_none() { Some(c.size) } else { None }
    }

    fn picked(&self) -> (u64, Vec<&Category>) {
        let Some(a) = &self.analysis else { return (0, vec![]) };
        let mut total = 0;
        let mut cats = vec![];
        for c in &a.cats {
            if let Some(sz) = self.picked_size(c, a) {
                total += sz;
                cats.push(c);
            }
        }
        (total, cats)
    }
}

impl App {
    // ───────────────────────── analysis ─────────────────────────

    pub(super) fn start_analysis(&mut self, ctx: &egui::Context) {
        if self.cl.analyzing {
            return;
        }
        self.cl.analyzing = true;
        self.cl.files.clear();
        if self.demo() {
            let (cats, handlers) = demo::cleaner_analysis();
            self.finish_analysis(Analysis { cats, handlers, secs: 4.2 });
            return;
        }
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            let env = cleaner::Env::current();
            let running = cleaner::running_processes();
            let now = wipely::util::now_secs();
            let handlers_job = std::thread::spawn(|| diskclean::handlers_list(25));
            let mut cats = cleaner::analyze(&env, now, &running);
            let mut recycle = Category::from_rule(cleaner::rule("recycle").unwrap());
            recycle.roots = diskclean::recycle_query().into_iter().map(|b| cleaner::RootInfo { path: b.drive, size: b.size, files: b.items, ..Default::default() }).collect();
            recycle.finish();
            cats.push(recycle);
            let handlers = handlers_job.join().unwrap_or_default();
            let mut hc = Category::from_rule(cleaner::rule("handlers").unwrap());
            hc.roots = handlers.iter().map(|h| cleaner::RootInfo { path: h.name.clone(), size: h.size, files: 0, denied: !h.ok, ..Default::default() }).collect();
            hc.finish();
            cats.push(hc);
            let order: Vec<&str> = cleaner::rules().iter().map(|r| r.id.as_str()).collect();
            cats.sort_by_key(|c| order.iter().position(|i| *i == c.id).unwrap_or(999));
            let secs = t0.elapsed().as_secs_f32();
            wipely::log::info(&format!("cleaner analysis finished in {:.1} s", secs));
            let _ = tx.send(Msg::CleanAnalysis(Analysis { cats, handlers, secs }));
            ctx.request_repaint();
        });
    }

    pub(super) fn finish_analysis(&mut self, a: Analysis) {
        self.cl.analyzing = false;
        // Only Safe categories start ticked, and only when there is something in them.
        self.cl.sel = a.cats.iter().filter(|c| c.preselected && c.size > 0 && c.kind != CKind::Handlers).map(|c| c.id.clone()).collect();
        self.cl.hsel.clear();
        if self.cl.open.is_empty() {
            self.cl.open.insert("handlers".into());
        }
        self.cl.analysis = Some(a);
    }

    fn load_files(&mut self, ctx: &egui::Context, cat: &str, root: &str) {
        let key = file_key(cat, root);
        self.cl.files.insert(key.clone(), FilesState::Loading);
        if self.demo() {
            self.cl.files.insert(key, FilesState::Ready(demo::cleaner_files(), 3_112));
            return;
        }
        let (tx, ctx, cat, root) = (self.tx.clone(), ctx.clone(), cat.to_string(), root.to_string());
        std::thread::spawn(move || {
            let r = cleaner::list_files(&cleaner::Env::current(), &cat, &root, wipely::util::now_secs(), &cleaner::running_processes(), 200);
            let _ = tx.send(Msg::CleanFiles(file_key(&cat, &root), r));
            ctx.request_repaint();
        });
    }

    // ───────────────────────── cleaning ─────────────────────────

    fn start_clean(&mut self, ctx: &egui::Context) {
        let Some(a) = &self.cl.analysis else { return };
        let lang = self.lang.code();
        // (id, kind, needs admin, display name)
        let mut jobs: Vec<(String, CKind, bool, String)> = Vec::new();
        for c in &a.cats {
            if self.cl.picked_size(c, a).is_some() {
                let name = cleaner::rule(&c.id).map(|r| r.text(lang).name.clone()).unwrap_or_default();
                jobs.push((c.id.clone(), c.kind, c.needs_admin, name));
            }
        }
        let hkeys: Vec<String> = a.handlers.iter().filter(|h| self.cl.hsel.contains(&h.key)).map(|h| h.key.clone()).collect();
        if jobs.is_empty() {
            return;
        }
        let dry = self.cfg.dry_run;
        self.cl.confirm = false;
        self.cl.working = Some(String::new());
        if self.demo() {
            let results: Vec<CleanResult> = a.cats.iter().filter(|c| self.cl.picked_size(c, a).is_some()).map(|c| CleanResult { category: c.id.clone(), freed: c.size, deleted: c.files.max(1), ..Default::default() }).collect();
            let _ = self.tx.send(Msg::CleanDone(results, vec![]));
            return;
        }
        let (tx, slot, ctx) = (self.tx.clone(), self.client.clone(), ctx.clone());
        let connecting = self.s().st_connecting.to_string();
        let working = self.s().cl_working;
        std::thread::spawn(move || {
            let mut results: Vec<CleanResult> = Vec::new();
            let mut errors: Vec<String> = Vec::new();
            let local = Client::local();
            let mut run = |client: &Client, id: &str, kind: CKind, name: &str, hkeys: &[String]| {
                let _ = tx.send(Msg::CleanStatus(working.replace("{name}", name)));
                ctx.request_repaint();
                let req = match kind {
                    CKind::Files => Request::Clean { category: id.to_string(), root: None, rels: None, dry_run: dry },
                    CKind::Recycle => Request::CleanRecycle { dry_run: dry },
                    CKind::Handlers => Request::CleanHandlers { keys: hkeys.to_vec(), dry_run: dry },
                };
                match client.call(req) {
                    Ok(Response::Cleaned { result }) => results.push(result),
                    Ok(Response::Err { message }) => errors.push(format!("{}: {}", name, message)),
                    Ok(_) => errors.push(format!("{}: unexpected answer", name)),
                    Err(e) => errors.push(format!("{}: {}", name, e)),
                }
            };
            // Your own folders first, with no administrator prompt.
            for (id, kind, admin, name) in jobs.iter().filter(|j| !j.2) {
                let _ = admin;
                run(&local, id, *kind, name, &hkeys);
            }
            let admin_jobs: Vec<&(String, CKind, bool, String)> = jobs.iter().filter(|j| j.2).collect();
            if !admin_jobs.is_empty() {
                match App::get_client(&slot, dry, &tx, &connecting) {
                    Ok(client) => {
                        for (id, kind, _, name) in admin_jobs {
                            run(&client, id, *kind, name, &hkeys);
                        }
                    }
                    Err(e) => errors.push(e),
                }
            }
            let _ = tx.send(Msg::CleanDone(results, errors));
            ctx.request_repaint();
        });
    }

    pub(super) fn on_clean_done(&mut self, ctx: &egui::Context, results: Vec<CleanResult>, errors: Vec<String>) {
        self.cl.working = None;
        let dry = self.cfg.dry_run || self.demo();
        if !dry && !results.is_empty() {
            self.cfg.last_clean = wipely::util::now_secs();
            self.touch(ctx);
        }
        self.cl.report = Some(Report { results, errors, dry });
    }

    pub(super) fn start_big(&mut self, ctx: &egui::Context) {
        if self.cl.big.running {
            return;
        }
        let Some(drive) = self.cl.big.drives.get(self.cl.big.sel).cloned() else { return };
        self.cl.big.found = None;
        if self.demo() {
            self.cl.big.found = Some(demo::big_found());
            return;
        }
        self.cl.big.running = true;
        self.cl.big.prog = Arc::new(Progress::default());
        let (tx, prog, ctx) = (self.tx.clone(), self.cl.big.prog.clone(), ctx.clone());
        std::thread::spawn(move || {
            let f = bigfiles::scan(std::path::Path::new(&drive), 100, &prog);
            let _ = tx.send(Msg::BigDone(f));
            ctx.request_repaint();
        });
    }

    // ───────────────────────── page ─────────────────────────

    pub(super) fn cleaner_page(&mut self, ui: &mut Ui, p: &Pal, ctx: &egui::Context) {
        let s = self.s();
        if self.cl.big.drives.is_empty() {
            self.cl.big.drives = if self.demo() { vec!["C:\\".into(), "D:\\".into()] } else { diskclean::fixed_drives() };
        }
        ui.horizontal(|ui| {
            ui.label(RichText::new(s.nav_cleaner).font(theme::medium(22.0)).color(p.text));
            ui.add_space(14.0);
            let segs = [theme::Seg { label: s.cl_tab_junk, icon: None }, theme::Seg { label: s.cl_tab_large, icon: None }];
            if let Some(i) = theme::segmented(ui, &segs, self.cl.tab, p) {
                self.cl.tab = i;
            }
        });
        ui.add_space(8.0);
        if self.cl.tab == 0 { self.junk_tab(ui, p, ctx) } else { self.large_tab(ui, p, ctx) }
    }

    fn junk_tab(&mut self, ui: &mut Ui, p: &Pal, ctx: &egui::Context) {
        let s = self.s();
        if self.cl.analyzing {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
        // Optional reminder: nothing runs in the background, the page only compares dates when it is open.
        let weeks = self.cfg.cleaner_reminder_weeks as u64;
        if weeks > 0 && self.cfg.last_clean > 0 {
            let since = wipely::util::now_secs().saturating_sub(self.cfg.last_clean) / (7 * 86400);
            if since >= weeks {
                ui.add(egui::Label::new(RichText::new(s.cl_reminder.replace("{n}", &since.to_string())).font(theme::reg(13.0)).color(p.warning)).wrap());
                ui.add_space(6.0);
            }
        }
        if self.cl.analysis.is_none() {
            ui.add_space(8.0);
            ui.set_max_width(620.0);
            body(ui, s.cl_intro, p);
            ui.add_space(14.0);
            if self.cl.analyzing {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().color(p.accent));
                    ui.add_space(6.0);
                    theme::hint(ui, s.cl_analyzing, p);
                });
            } else if theme::button(ui, s.cl_analyze, Btn::Primary, p).clicked() {
                self.start_analysis(ctx);
            }
            return;
        }
        // Header line: summary, time, analyse again.
        let (summary, secs) = {
            let a = self.cl.analysis.as_ref().unwrap();
            let total: u64 = a.cats.iter().map(|c| c.size).sum();
            let n = a.cats.iter().filter(|c| c.size > 0).count();
            (s.cl_summary.replace("{size}", &human_size(total)).replace("{n}", &n.to_string()), a.secs)
        };
        let mut again = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new(summary).font(theme::medium(14.0)).color(p.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.cl.analyzing {
                    ui.add(egui::Spinner::new().color(p.accent));
                } else if theme::button(ui, s.cl_reanalyze, Btn::Secondary, p).clicked() {
                    again = true;
                }
                theme::meta(ui, &s.cl_took.replace("{sec}", &format!("{:.1}", secs)), p);
            });
        });
        ui.add_space(8.0);
        let mut toggle: Option<String> = None;
        let mut open: Option<String> = None;
        let mut htoggle: Option<String> = None;
        let mut hall = false;
        let mut want_files: Option<(String, String)> = None;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            let a = self.cl.analysis.as_ref().unwrap();
            let mut empties: Vec<String> = vec![];
            for level in [Level::Safe, Level::Moderate, Level::Advanced] {
                let rows: Vec<&Category> = a.cats.iter().filter(|c| c.level == level && (c.size > 0 || c.blocked.is_some() || (c.kind == CKind::Handlers && !a.handlers.is_empty()))).collect();
                for c in a.cats.iter().filter(|c| c.level == level && !rows.iter().any(|r| r.id == c.id)) {
                    if let Some(r) = cleaner::rule(&c.id) {
                        empties.push(r.text(self.lang.code()).name.clone());
                    }
                }
                if rows.is_empty() {
                    continue;
                }
                ui.horizontal(|ui| {
                    ui.label(RichText::new(level_name(level, s)).font(theme::medium(15.0)).color(level_color(level, p)));
                    ui.add_space(6.0);
                    theme::hint(ui, match level {
                        Level::Safe => s.cl_sect_safe,
                        Level::Moderate => s.cl_sect_moderate,
                        Level::Advanced => s.cl_sect_advanced,
                    }, p);
                });
                ui.add_space(6.0);
                for c in rows {
                    ui.push_id(&c.id, |ui| self.category_card(ui, p, c, a, &mut toggle, &mut open, &mut htoggle, &mut hall, &mut want_files));
                    ui.add_space(6.0);
                }
                ui.add_space(10.0);
            }
            if !empties.is_empty() {
                theme::hint(ui, &format!("{} {}", s.cl_empty, empties.join(", ")), p);
            }
            ui.add_space(8.0);
        });
        if again {
            self.cl.analysis = None;
            self.start_analysis(ctx);
        }
        if let Some(id) = toggle {
            if !self.cl.sel.remove(&id) {
                self.cl.sel.insert(id);
            }
        }
        if let Some(id) = open {
            if !self.cl.open.remove(&id) {
                self.cl.open.insert(id);
            }
        }
        if let Some(k) = htoggle {
            if !self.cl.hsel.remove(&k) {
                self.cl.hsel.insert(k);
            }
        }
        if hall {
            if self.cl.hsel.is_empty() {
                let keys: Vec<String> = self.cl.analysis.as_ref().map(|a| a.handlers.iter().map(|h| h.key.clone()).collect()).unwrap_or_default();
                self.cl.hsel.extend(keys);
            } else {
                self.cl.hsel.clear();
            }
        }
        if let Some((cat, root)) = want_files {
            let k = file_key(&cat, &root);
            if self.cl.files.contains_key(&k) {
                self.cl.files.remove(&k);
            } else {
                self.load_files(ctx, &cat, &root);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn category_card(&self, ui: &mut Ui, p: &Pal, c: &Category, a: &Analysis, toggle: &mut Option<String>, open: &mut Option<String>, htoggle: &mut Option<String>, hall: &mut bool, want_files: &mut Option<(String, String)>) {
        let s = self.s();
        let rule = cleaner::rule(&c.id);
        let Some(rule) = rule else { return };
        let text = rule.text(self.lang.code());
        let is_open = self.cl.open.contains(&c.id);
        let handlers = c.kind == CKind::Handlers;
        let usable = c.blocked.is_none() && (c.size > 0 || handlers);
        let on = if handlers { !self.cl.hsel.is_empty() } else { self.cl.sel.contains(&c.id) && usable };
        theme::card(p).inner_margin(Margin::same(12)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                if checkbox(ui, on, usable, p).clicked() && usable {
                    if handlers {
                        *hall = true;
                    } else {
                        *toggle = Some(c.id.clone());
                    }
                }
                if theme::disclosure(ui, &text.name, is_open, p).clicked() {
                    *open = Some(c.id.clone());
                }
                if c.needs_admin {
                    ui.label(RichText::new(s.cl_admin).font(theme::reg(11.5)).color(p.muted)).on_hover_text(s.cl_admin_tip);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let size = if handlers { a.handlers.iter().map(|h| h.size).sum() } else { c.size };
                    let known = !handlers || a.handlers.iter().any(|h| h.ok);
                    ui.label(RichText::new(if known { human_size(size) } else { "—".into() }).font(theme::medium(14.0)).color(if usable { p.text } else { p.muted }));
                    if !handlers && c.kind == CKind::Files && c.files > 0 {
                        theme::meta(ui, &s.cl_files.replace("{n}", &c.files.to_string()), p);
                    }
                });
            });
            if let Some(app) = &c.blocked {
                ui.add_space(2.0);
                ui.add(egui::Label::new(RichText::new(s.cl_running.replace("{app}", app)).font(theme::reg(12.5)).color(p.warning)).wrap());
            }
            if !is_open {
                return;
            }
            ui.add_space(6.0);
            theme::hint(ui, &text.desc, p);
            if let Some(w) = &text.warn {
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(w).font(theme::reg(12.5)).color(p.warning)).wrap());
            }
            ui.add_space(8.0);
            if handlers {
                if a.handlers.is_empty() {
                    theme::hint(ui, s.cl_handler_none, p);
                }
                for h in &a.handlers {
                    ui.horizontal(|ui| {
                        let hon = self.cl.hsel.contains(&h.key);
                        if checkbox(ui, hon, true, p).clicked() {
                            *htoggle = Some(h.key.clone());
                        }
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&h.name).font(theme::reg(13.5)).color(p.text));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    theme::meta(ui, &if h.ok { human_size(h.size) } else { "—".into() }, p);
                                });
                            });
                            // The handler's own words, as Disk Cleanup shows them.
                            if !h.desc.is_empty() {
                                theme::hint(ui, &h.desc, p);
                            }
                            if !h.ok {
                                theme::hint(ui, if h.note == "timeout" { s.cl_handler_timeout } else { s.cl_handler_needs_admin }, p);
                            }
                        });
                    });
                    ui.add_space(6.0);
                }
                return;
            }
            for r in &c.roots {
                ui.push_id(&r.path, |ui| {
                ui.horizontal(|ui| {
                    let label = if c.kind == CKind::Recycle { s.cl_recycle_drive.replace("{drive}", r.path.trim_end_matches('\\')) } else { truncate_mid(&r.path, 84) };
                    ui.add(egui::Label::new(RichText::new(label).font(theme::mono(11.5)).color(p.text2)).truncate());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        theme::meta(ui, &format!("{} · {}", human_size(r.size), s.cl_files.replace("{n}", &r.files.to_string())), p);
                        if c.kind == CKind::Files && r.refused.is_none() && r.files > 0 {
                            let k = file_key(&c.id, &r.path);
                            let shown = self.cl.files.contains_key(&k);
                            if theme::button(ui, if shown { s.cl_hide_files } else { s.cl_show_files }, Btn::Link, p).clicked() {
                                *want_files = Some((c.id.clone(), r.path.clone()));
                            }
                        }
                    });
                });
                if let Some(why) = &r.refused {
                    theme::hint(ui, &s.cl_refused.replace("{why}", &wipely::msg::tr(why, self.lang.code())), p);
                }
                if r.denied {
                    theme::hint(ui, s.cl_denied, p);
                }
                if r.links > 0 {
                    theme::hint(ui, &s.cl_links.replace("{n}", &r.links.to_string()), p);
                }
                if let Some(f) = self.cl.files.get(&file_key(&c.id, &r.path)) {
                    ui.add_space(2.0);
                    match f {
                        FilesState::Loading => {
                            ui.add(egui::Spinner::new().color(p.accent));
                        }
                        FilesState::Failed(e) => {
                            theme::hint(ui, &wipely::msg::tr(e, self.lang.code()), p);
                        }
                        FilesState::Ready(list, total) => {
                            theme::hint(ui, &s.cl_files_top.replace("{n}", &list.len().to_string()).replace("{total}", &total.to_string()), p);
                            for h in list.iter().take(12) {
                                ui.horizontal(|ui| {
                                    ui.add_space(14.0);
                                    ui.add(egui::Label::new(RichText::new(truncate_mid(&h.rel, 70)).font(theme::mono(11.0)).color(p.muted)).truncate());
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        theme::meta(ui, &human_size(h.size), p);
                                    });
                                });
                            }
                        }
                    }
                }
                ui.add_space(4.0);
                });
            }
        });
    }

    /// The bar under the list: what is selected and the Clean button.
    pub(super) fn cleaner_bar(&mut self, ui: &mut Ui, p: &Pal) {
        let s = self.s();
        let (size, cats) = self.cl.picked();
        let n = cats.len();
        let admin: Vec<String> = cats.iter().filter(|c| c.needs_admin).filter_map(|c| cleaner::rule(&c.id).map(|r| r.text(self.lang.code()).name.clone())).collect();
        let mut go = false;
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                ui.label(RichText::new(if n == 0 { s.cl_nothing_selected.to_string() } else { s.cl_selected.replace("{size}", &human_size(size)).replace("{n}", &n.to_string()) }).font(theme::medium(14.0)).color(p.text));
                if !admin.is_empty() {
                    theme::hint(ui, &s.cl_admin_tip, p);
                }
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_enabled_ui(n > 0 && self.cl.working.is_none(), |ui| {
                    if theme::button(ui, s.cl_clean, Btn::Primary, p).clicked() {
                        go = true;
                    }
                });
            });
        });
        if go {
            self.cl.confirm = true;
        }
    }

    pub(super) fn cleaner_dialogs(&mut self, ctx: &egui::Context, p: &Pal) {
        let s = self.s();
        if self.cl.confirm {
            let (size, cats) = self.cl.picked();
            let names: Vec<String> = cats.iter().filter_map(|c| cleaner::rule(&c.id).map(|r| r.text(self.lang.code()).name.clone())).collect();
            let admin: Vec<String> = cats.iter().filter(|c| c.needs_admin).filter_map(|c| cleaner::rule(&c.id).map(|r| r.text(self.lang.code()).name.clone())).collect();
            let mut ans: Option<bool> = None;
            let dry = self.cfg.dry_run && !self.demo();
            dim_layer(ctx);
            dialog(ctx, p, "clean-confirm", 480.0, |ui| {
                title(ui, s.cl_confirm_title, p);
                ui.add_space(8.0);
                theme::hint(ui, &format!("{} ({})", names.join(", "), human_size(size)), p);
                ui.add_space(10.0);
                body(ui, s.cl_confirm_body, p);
                if !admin.is_empty() {
                    ui.add_space(8.0);
                    theme::hint(ui, &s.cl_confirm_admin.replace("{names}", &admin.join(", ")), p);
                }
                if dry {
                    ui.add_space(8.0);
                    ui.add(egui::Label::new(RichText::new(s.cl_confirm_dry).font(theme::reg(12.5)).color(p.warning)).wrap());
                }
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    if theme::button(ui, s.cl_clean, Btn::Primary, p).clicked() {
                        ans = Some(true);
                    }
                    if theme::button(ui, s.cancel, Btn::Secondary, p).clicked() {
                        ans = Some(false);
                    }
                });
            });
            match ans {
                Some(true) => self.start_clean(ctx),
                Some(false) => self.cl.confirm = false,
                None => {}
            }
        }
        if let Some(status) = self.cl.working.clone() {
            dim_layer(ctx);
            dialog(ctx, p, "clean-working", 380.0, |ui| {
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().color(p.accent));
                    ui.add_space(8.0);
                    body(ui, if status.is_empty() { s.cl_analyzing } else { &status }, p);
                });
            });
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }
        if self.cl.report.is_some() {
            let mut close = false;
            dim_layer(ctx);
            let rep = self.cl.report.as_ref().unwrap();
            let freed: u64 = rep.results.iter().map(|r| r.freed).sum();
            let files: u64 = rep.results.iter().map(|r| r.deleted).sum();
            let skipped: u64 = rep.results.iter().map(|r| r.skipped).sum();
            let errs: u64 = rep.results.iter().map(|r| r.errors).sum();
            dialog(ctx, p, "clean-report", 480.0, |ui| {
                title(ui, s.cl_done_title, p);
                ui.add_space(8.0);
                let head = if rep.dry { s.cl_done_dry } else { s.cl_done_freed };
                ui.label(RichText::new(head.replace("{size}", &human_size(freed)).replace("{n}", &files.to_string())).font(theme::medium(15.0)).color(p.accent));
                ui.add_space(8.0);
                for r in &rep.results {
                    if let Some(rule) = cleaner::rule(&r.category) {
                        theme::hint(ui, &format!("{}: {}", rule.text(self.lang.code()).name, human_size(r.freed)), p);
                    }
                }
                if skipped > 0 {
                    ui.add_space(6.0);
                    theme::hint(ui, &s.cl_done_skipped.replace("{n}", &skipped.to_string()), p);
                }
                if errs > 0 {
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(RichText::new(s.cl_done_errors.replace("{n}", &errs.to_string())).font(theme::reg(12.5)).color(p.warning)).wrap());
                }
                for e in &rep.errors {
                    ui.add_space(4.0);
                    ui.add(egui::Label::new(RichText::new(e).font(theme::reg(12.5)).color(p.warning)).wrap());
                }
                ui.add_space(16.0);
                if theme::button(ui, s.cl_close, Btn::Primary, p).clicked() {
                    close = true;
                }
            });
            if close {
                self.cl.report = None;
                self.cl.analysis = None;
                self.start_analysis(ctx);
            }
        }
    }

    // ───────────────────────── large files ─────────────────────────

    fn large_tab(&mut self, ui: &mut Ui, p: &Pal, ctx: &egui::Context) {
        let s = self.s();
        ui.set_max_width(760.0);
        body(ui, s.bf_intro, p);
        ui.add_space(12.0);
        let mut start = false;
        let mut cancel = false;
        ui.horizontal(|ui| {
            let drives = self.cl.big.drives.clone();
            if !drives.is_empty() {
                let segs: Vec<theme::Seg> = drives.iter().map(|d| theme::Seg { label: d.trim_end_matches('\\'), icon: None }).collect();
                if !self.cl.big.running {
                    if let Some(i) = theme::segmented(ui, &segs, self.cl.big.sel.min(drives.len() - 1), p) {
                        self.cl.big.sel = i;
                    }
                }
            }
            ui.add_space(10.0);
            if self.cl.big.running {
                ui.add(egui::Spinner::new().color(p.accent));
                if theme::button(ui, s.bf_cancel, Btn::Secondary, p).clicked() {
                    cancel = true;
                }
                let f = self.cl.big.prog.files.load(std::sync::atomic::Ordering::Relaxed);
                let b = self.cl.big.prog.bytes.load(std::sync::atomic::Ordering::Relaxed);
                theme::hint(ui, &s.bf_scanning.replace("{n}", &f.to_string()).replace("{size}", &human_size(b)), p);
                ctx.request_repaint_after(std::time::Duration::from_millis(150));
            } else if theme::button(ui, s.bf_scan, Btn::Primary, p).clicked() {
                start = true;
            }
        });
        if cancel {
            self.cl.big.prog.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        if start {
            self.start_big(ctx);
        }
        ui.add_space(10.0);
        let mut show: Option<String> = None;
        if let Some(f) = &self.cl.big.found {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                theme::hint(ui, &s.bf_done.replace("{n}", &f.scanned_files.to_string()).replace("{size}", &human_size(f.scanned_bytes)), p);
                if f.cancelled {
                    ui.add(egui::Label::new(RichText::new(s.bf_stopped).font(theme::reg(12.5)).color(p.warning)).wrap());
                }
                for (title_text, list) in [(s.bf_files, &f.files), (s.bf_folders, &f.folders)] {
                    ui.add_space(12.0);
                    ui.label(RichText::new(title_text).font(theme::medium(15.0)).color(p.text));
                    ui.add_space(6.0);
                    theme::card(p).inner_margin(Margin::same(10)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        for (i, e) in list.iter().take(30).enumerate() {
                            ui.push_id((title_text, i), |ui| ui.horizontal(|ui| {
                                ui.add(egui::Label::new(RichText::new(truncate_mid(&e.path, 78)).font(theme::mono(11.5)).color(p.text2)).truncate());
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    // The only action: look at it in Explorer. There is no delete here.
                                    if theme::button(ui, s.bf_show, Btn::Link, p).clicked() {
                                        show = Some(e.path.clone());
                                    }
                                    ui.add_space(8.0);
                                    theme::meta(ui, &human_size(e.size), p);
                                });
                            }));
                        }
                    });
                }
                ui.add_space(10.0);
            });
        }
        if let Some(path) = show {
            if !self.demo() {
                bigfiles::show_in_explorer(&path);
            }
        }
    }
}
