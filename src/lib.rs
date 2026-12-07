//! Wipely core: everything except the window. The UI (`Wipely.exe`) and the elevated helper
//! (`WipelyHelper.exe`) both link this crate, so the protection list and the engine are the same code.

pub mod bigfiles;
pub mod cleaner;
pub mod diskclean;
pub mod engine;
pub mod flow;
pub mod ipc;
pub mod log;
pub mod matching;
pub mod msg;
pub mod paths;
pub mod procwatch;
pub mod programs;
pub mod protect;
pub mod quarantine;
pub mod safefs;
pub mod regfile;
pub mod registry;
pub mod scan;
pub mod secure;
pub mod scenario;
pub mod track_ipc;
pub mod tracker;
pub mod tracking;
pub mod usn;
pub mod util;
pub mod winrt;
