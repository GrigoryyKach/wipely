use crate::theme::ThemeMode;
use serde::{Deserialize, Serialize};
use wipely::scan::Mode;

#[derive(Serialize, Deserialize, Clone)]
#[serde(default)]
pub struct Config {
    pub language: Option<String>,
    pub theme: ThemeMode,
    /// Default scan mode of the uninstall flow.
    pub scan_mode: Mode,
    /// Default state of the "Create a restore point first" checkbox (always on unless changed here).
    pub restore_points: bool,
    /// Quarantine retention in days; 0 keeps everything until it is emptied.
    pub retention_days: u32,
    /// Run the whole flow but change nothing.
    pub dry_run: bool,
    pub show_system: bool,
    pub show_updates: bool,
    pub check_updates: bool,
    /// Show the install-tracking options (nothing ever runs in the background).
    pub track_installs: bool,
    /// The Explorer menu entry "Install with Wipely tracking" (current user only). Off by default.
    pub explorer_menu: bool,
    pub first_run_done: bool,
    /// The user opted in to more than one restore point per day (sets a Windows value through the helper).
    pub allow_multi_restore: bool,
    /// Show a "time to clean" notice on the Cleaner page after this many weeks (0 = never). Nothing runs in the background.
    pub cleaner_reminder_weeks: u32,
    /// When the junk cleaner last ran (Unix seconds, 0 = never).
    pub last_clean: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            language: None,
            theme: ThemeMode::System,
            scan_mode: Mode::Safe,
            restore_points: true,
            retention_days: 30,
            dry_run: false,
            show_system: false,
            show_updates: false,
            check_updates: true,
            track_installs: true,
            explorer_menu: false,
            first_run_done: false,
            allow_multi_restore: false,
            cleaner_reminder_weeks: 0,
            last_clean: 0,
        }
    }
}

fn path() -> std::path::PathBuf {
    wipely::paths::config_dir().join("config.json")
}

impl Config {
    pub fn load() -> Self {
        std::fs::read_to_string(path()).ok().and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok()).unwrap_or_default()
    }

    pub fn save(&self) -> bool {
        let p = path();
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        serde_json::to_string_pretty(self).map(|j| std::fs::write(p, j).is_ok()).unwrap_or(false)
    }
}
