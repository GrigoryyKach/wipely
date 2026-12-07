//! Where Wipely keeps its data. `WIPELY_DATA_DIR` and `WIPELY_CONFIG_DIR` override the defaults
//! (used by tests and the Sandbox scenarios).

use std::path::PathBuf;

/// `%ProgramData%\Wipely`: quarantine, logs and tracked-install records.
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("WIPELY_DATA_DIR") {
        return PathBuf::from(d);
    }
    let pd = std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("C:\\ProgramData"));
    pd.join("Wipely")
}

pub fn quarantine_dir() -> PathBuf {
    data_dir().join("Quarantine")
}

/// The helper's log folder, `%ProgramData%\Wipely\Logs`. Only the elevated helper writes here.
pub fn logs_dir() -> PathBuf {
    data_dir().join("Logs")
}

/// The window's own log folder, `%APPDATA%\Wipely\Logs`. The unelevated window never writes under ProgramData.
pub fn user_logs_dir() -> PathBuf {
    config_dir().join("Logs")
}

/// The per-user settings folder, `%APPDATA%\Wipely`.
pub fn config_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("WIPELY_CONFIG_DIR") {
        return PathBuf::from(d);
    }
    dirs::config_dir().unwrap_or_else(|| PathBuf::from(".")).join("Wipely")
}

/// Puts Wipely's own folders on the protection list. Call once at startup, in the UI and in the helper.
pub fn init_protection() {
    crate::protect::add_protected_tree(&data_dir().to_string_lossy());
    crate::protect::add_protected_tree(&config_dir().to_string_lossy());
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            crate::protect::add_protected_tree(&dir.to_string_lossy());
        }
    }
}

/// Unit tests: one throw-away data folder per test process, so nothing lands in the real ProgramData.
#[cfg(test)]
pub fn test_init() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        std::env::set_var("WIPELY_DATA_DIR", std::env::temp_dir().join(format!("wipely-test-data-{}", std::process::id())));
        std::env::set_var("WIPELY_CONFIG_DIR", std::env::temp_dir().join(format!("wipely-test-config-{}", std::process::id())));
    });
}
