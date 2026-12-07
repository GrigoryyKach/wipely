#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod config;
mod demo;
mod i18n;
mod icons;
mod lucide;
#[allow(dead_code)]
mod nimvoro;
mod selfupdate;
#[allow(dead_code)]
mod strings;
mod support;
mod theme;
mod update_ui;

use eframe::egui;

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn main() -> eframe::Result<()> {
    selfupdate::startup("wipely");
    let args: Vec<String> = std::env::args().skip(1).collect();

    // Headless test modes: no window.
    if let Some(name) = arg_value(&args, "--scenario") {
        wipely::log::set_role("scenario");
        let report = arg_value(&args, "--report").unwrap_or_else(|| format!("{}.json", name));
        std::process::exit(wipely::scenario::run_scenario(&name, std::path::Path::new(&report)));
    }
    if let Some(path) = arg_value(&args, "--dry-run-report") {
        wipely::log::set_role("dry-report");
        let names: Vec<String> = args.windows(2).filter(|w| w[0] == "--program").map(|w| w[1].clone()).collect();
        let limit = arg_value(&args, "--limit").and_then(|l| l.parse().ok()).unwrap_or(12);
        std::process::exit(wipely::scenario::host_report(std::path::Path::new(&path), &names, limit));
    }

    if let Some(path) = arg_value(&args, "--cleaner-report") {
        // Read-only analysis of the junk categories. Nothing is cleaned, emptied or purged in this mode.
        wipely::log::set_role("dry-report");
        std::process::exit(wipely::scenario::host_cleaner_report(std::path::Path::new(&path)));
    }

    if args.iter().any(|a| a == "--icon-report") {
        // How many installed programs get a real icon (same lookup as the list).
        let all = wipely::programs::list_win32();
        let mut ok = 0;
        let mut missing = Vec::new();
        for p in &all {
            let spec = wipely::programs::icon_spec(p);
            if icons::load(&spec).is_some() {
                ok += 1;
            } else {
                missing.push(p.name.clone());
            }
        }
        println!("{} of {} programs have an icon; without: {}", ok, all.len(), missing.iter().take(15).cloned().collect::<Vec<_>>().join(" | "));
        return Ok(());
    }

    wipely::paths::init_protection();
    let mut cfg = config::Config::load();
    if args.iter().any(|a| a == "--dry-run") {
        cfg.dry_run = true;
    }
    let launch = app::Launch {
        demo: args.iter().any(|a| a == "--demo"),
        shot_dir: arg_value(&args, "--shot").map(Into::into),
        prefix: arg_value(&args, "--prefix").unwrap_or_else(|| "shot".into()),
        theme: arg_value(&args, "--theme").and_then(|t| match t.as_str() {
            "dark" => Some(theme::ThemeMode::Dark),
            "light" => Some(theme::ThemeMode::Light),
            "system" => Some(theme::ThemeMode::System),
            _ => None,
        }),
        lang: arg_value(&args, "--lang").and_then(|l| i18n::Lang::from_code(&l)),
        track: arg_value(&args, "--track").map(Into::into),
    };
    let viewport = egui::ViewportBuilder::default()
        .with_title("Wipely")
        .with_app_id("local.wipely")
        .with_inner_size([1360.0, 820.0])
        .with_min_inner_size([980.0, 620.0])
        .with_icon(std::sync::Arc::new(app_icon()));
    let options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
    eframe::run_native("Wipely", options, Box::new(move |cc| Ok(Box::new(app::App::new(cc, cfg, launch)))))
}

fn app_icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")).unwrap_or_default()
}
