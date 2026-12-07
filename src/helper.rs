//! WipelyHelper.exe: the elevated helper. Started on demand by Wipely.exe with `runas`, one UAC prompt per session.
//! It listens on a named pipe limited to the user's SID and SYSTEM, accepts only a small typed command set,
//! checks every path and key against the protection list again, and exits when the UI exits or after 10 minutes idle.
//! It installs no service and no scheduled task.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(pipe), Some(token), Some(parent), Some(sid)) = (arg(&args, "--pipe"), arg(&args, "--token"), arg(&args, "--parent").and_then(|p| p.parse::<u32>().ok()), arg(&args, "--sid")) else {
        std::process::exit(2);
    };
    wipely::log::set_role("helper");
    wipely::paths::init_protection();
    // Before anything is written under ProgramData (the log included): make the folders safe, or find out that they
    // cannot be. A helper that cannot secure them still answers, and refuses every request that needs them.
    match wipely::secure::prepare() {
        Ok(p) => {
            wipely::log::info(&format!("helper started; {} saved session(s) secured", p.secured));
            for (id, why) in p.rejected {
                wipely::log::warn(&format!("saved session {} is not trusted and was left as it is ({})", id, why));
            }
        }
        Err(e) => wipely::log::error(&format!("helper started; its data folders are not safe: {}", e)),
    }
    let r = wipely::ipc::serve(&pipe, &token, parent, &sid);
    if let Err(e) = r {
        wipely::log::error(&format!("helper stopped: {}", e));
        std::process::exit(1);
    }
    wipely::log::info("helper finished");
}
