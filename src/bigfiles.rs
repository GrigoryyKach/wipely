//! The large-files finder: a read-only walk that lists the biggest files and folders of a drive or folder.
//! It never deletes anything and has no way to; the UI only offers "Show in Explorer".

use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Entry {
    pub path: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Found {
    pub files: Vec<Entry>,
    pub folders: Vec<Entry>,
    pub scanned_files: u64,
    pub scanned_bytes: u64,
    pub cancelled: bool,
}

/// Progress shared with the UI thread.
#[derive(Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub bytes: AtomicU64,
    pub cancel: AtomicBool,
}

struct Top {
    n: usize,
    heap: BinaryHeap<Reverse<(u64, String)>>,
}

impl Top {
    fn new(n: usize) -> Top {
        Top { n, heap: BinaryHeap::new() }
    }

    fn offer(&mut self, size: u64, path: &Path) {
        if self.heap.len() < self.n || self.heap.peek().map(|Reverse((s, _))| size > *s).unwrap_or(true) {
            self.heap.push(Reverse((size, path.to_string_lossy().to_string())));
            if self.heap.len() > self.n {
                self.heap.pop();
            }
        }
    }

    fn into_sorted(self) -> Vec<Entry> {
        let mut v: Vec<Entry> = self.heap.into_iter().map(|Reverse((s, p))| Entry { path: p, size: s }).collect();
        v.sort_by(|a, b| b.size.cmp(&a.size).then(a.path.cmp(&b.path)));
        v
    }
}

const REPARSE: u32 = 0x400;
const MAX_DEPTH: usize = 80;
/// Folders deeper than this below the start are not listed on their own (their size still counts upwards).
const FOLDER_DEPTH: usize = 3;

struct Ctx<'a> {
    files: Top,
    folders: Top,
    progress: &'a Progress,
}

fn walk(dir: &Path, depth: usize, cx: &mut Ctx) -> u64 {
    if cx.progress.cancel.load(Ordering::Relaxed) || depth > MAX_DEPTH {
        return 0;
    }
    let Ok(rd) = std::fs::read_dir(dir) else { return 0 };
    let mut total = 0u64;
    for e in rd.flatten() {
        if cx.progress.cancel.load(Ordering::Relaxed) {
            break;
        }
        let Ok(md) = e.metadata() else { continue };
        // Links are never followed: a junction would count the same bytes twice (or loop).
        if md.file_attributes() & REPARSE != 0 {
            continue;
        }
        let p = e.path();
        if md.is_dir() {
            total += walk(&p, depth + 1, cx);
        } else if md.is_file() {
            let sz = md.len();
            total += sz;
            cx.files.offer(sz, &p);
            cx.progress.files.fetch_add(1, Ordering::Relaxed);
            cx.progress.bytes.fetch_add(sz, Ordering::Relaxed);
        }
    }
    if depth >= 1 && depth <= FOLDER_DEPTH {
        cx.folders.offer(total, dir);
    }
    total
}

/// Walks `start` (a drive root or any folder) and keeps the `top_n` biggest files and folders.
pub fn scan(start: &Path, top_n: usize, progress: &Progress) -> Found {
    let mut cx = Ctx { files: Top::new(top_n), folders: Top::new(top_n), progress };
    let _ = walk(start, 0, &mut cx);
    Found { files: cx.files.into_sorted(), folders: cx.folders.into_sorted(), scanned_files: progress.files.load(Ordering::Relaxed), scanned_bytes: progress.bytes.load(Ordering::Relaxed), cancelled: progress.cancel.load(Ordering::Relaxed) }
}

/// Opens Explorer with the item selected. The only thing the finder can do to a file.
pub fn show_in_explorer(path: &str) {
    use std::os::windows::process::CommandExt;
    let p = PathBuf::from(path);
    if !p.exists() {
        return;
    }
    let _ = std::process::Command::new("explorer.exe").raw_arg(format!("/select,\"{}\"", path)).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_biggest_and_ignores_junctions() {
        let base = std::env::temp_dir().join(format!("wipely-cl-big-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("a\\b")).unwrap();
        std::fs::create_dir_all(base.join("other")).unwrap();
        std::fs::write(base.join("a\\b\\big.bin"), vec![0u8; 5000]).unwrap();
        std::fs::write(base.join("a\\mid.bin"), vec![0u8; 900]).unwrap();
        std::fs::write(base.join("small.bin"), vec![0u8; 10]).unwrap();
        std::fs::write(base.join("other\\huge.bin"), vec![0u8; 20000]).unwrap();
        // A junction back to the start must not double the numbers or loop.
        let out = std::process::Command::new("cmd").args(["/C", "mklink", "/J"]).arg(base.join("a\\loop")).arg(&base).output().unwrap();
        assert!(out.status.success());
        let prog = Progress::default();
        let f = scan(&base, 3, &prog);
        assert_eq!(f.files[0].size, 20000);
        assert_eq!(f.files[1].size, 5000);
        assert_eq!(f.files.len(), 3);
        assert_eq!(f.scanned_files, 4);
        assert_eq!(f.folders[0].size, 20000);
        assert!(f.folders.iter().any(|e| e.size == 5900));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn can_be_cancelled() {
        let base = std::env::temp_dir().join(format!("wipely-cl-big2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("x"), b"x").unwrap();
        let prog = Progress::default();
        prog.cancel.store(true, Ordering::Relaxed);
        assert!(scan(&base, 3, &prog).cancelled);
        let _ = std::fs::remove_dir_all(&base);
    }
}
