use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use tracing::{debug, info, warn};
use warden_common::health::Heartbeat;
use warden_common::permissions::has_setuid_or_setgid;

/// Per-ROOT bound on files examined by one walk. It used to be a single
/// global cap shared by every root: filling `/tmp` (walked before `$HOME`)
/// with that many empty files - or simply having a large home directory -
/// meant every later root was never looked at. Each root now gets its
/// own budget, and system binary directories are walked first.
const MAX_FILES_PER_ROOT: usize = 200_000;

/// Walks every root (without following symlinks or crossing into another
/// filesystem - a hung NFS/FUSE mount under `$HOME` must not stall the
/// module) and returns every setuid/setgid regular file found.
fn walk(roots: &[PathBuf], heartbeat: Option<&Heartbeat>) -> HashSet<PathBuf> {
    let mut found = HashSet::new();

    for root in roots {
        let Ok(root_meta) = std::fs::symlink_metadata(root) else { continue };
        if !root_meta.is_dir() {
            continue;
        }
        let root_dev = root_meta.dev();
        let mut stack: Vec<PathBuf> = vec![root.clone()];
        let mut scanned = 0usize;

        'root: while let Some(dir) = stack.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(e) => e,
                Err(e) => {
                    debug!(dir = %dir.display(), error = %e, "scan: cannot read directory");
                    continue;
                }
            };

            for entry in entries.flatten() {
                if scanned >= MAX_FILES_PER_ROOT {
                    warn!(root = %root.display(), limit = MAX_FILES_PER_ROOT, "scan: per-root file limit reached, the rest of this root relies on event-driven detection");
                    break 'root;
                }
                // `DirEntry::metadata` does not follow symlinks.
                let Ok(meta) = entry.metadata() else { continue };
                let path = entry.path();

                if meta.is_dir() {
                    if meta.dev() == root_dev {
                        stack.push(path);
                    }
                    continue;
                }
                if !meta.is_file() {
                    continue;
                }

                scanned += 1;
                if scanned.is_multiple_of(4096) {
                    if let Some(h) = heartbeat {
                        h.beat();
                    }
                }
                if has_setuid_or_setgid(meta.mode()) {
                    found.insert(path);
                }
            }
        }
    }

    found
}

pub fn seed(watch_dirs: &[PathBuf]) -> HashSet<PathBuf> {
    let found = walk(watch_dirs, None);
    info!(known_suid_sgid = found.len(), "privesc baseline scan complete");
    found
}

pub fn rescan(watch_dirs: &[PathBuf], heartbeat: Option<&Heartbeat>) -> HashSet<PathBuf> {
    let found = walk(watch_dirs, heartbeat);
    debug!(current_suid_sgid = found.len(), "privesc safety sweep complete");
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn finds_setuid_files_and_ignores_symlinks() {
        let d = std::env::temp_dir().join(format!("warden-privesc-walk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub")).unwrap();
        let suid = d.join("sub/backdoor");
        std::fs::write(&suid, b"x").unwrap();
        std::fs::set_permissions(&suid, std::fs::Permissions::from_mode(0o4755)).unwrap();
        std::fs::write(d.join("plain"), b"x").unwrap();
        std::os::unix::fs::symlink(&suid, d.join("link")).unwrap();

        let found = walk(std::slice::from_ref(&d), None);
        assert_eq!(found.len(), 1);
        assert!(found.contains(&suid));
        std::fs::remove_dir_all(&d).ok();
    }
}
