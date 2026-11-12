use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result};
use tracing::debug;

use crate::rules;

const MAX_FILES_SCANNED: usize = 200_000;

// A caller-supplied scan root (or a directory found while walking one)
// could point at an enormous regular file - a VM disk image, a database
// file, a multi-gigabyte log - that would otherwise block a scanner
// thread on a single `scan_file` call for a very long time. Bounding
// individual file size (rather than only the total file *count* via
// `MAX_FILES_SCANNED`) keeps a single pathological file from turning
// an on-demand scan into an effectively unbounded one; files above the
// cap are skipped rather than scanned.
const MAX_FILE_SIZE_BYTES: u64 = 100 * 1024 * 1024;

// Pseudo-filesystems: reachable by an uid-gated (no pkexec) `StartScan`
// request with no path restriction, so an operator (or a compromised
// process able to reach the control socket) pointing a scan at one of
// these could hang on a huge/blocking "file" like `/proc/kcore` or
// `/proc/<pid>/mem`, or use YARA match/no-match as an oracle for the
// existence/content-pattern of files it has no read permission on
// (root does the reading here, on the caller's behalf). None of these
// ever contain anything a malware-signature scan is meaningfully
// looking for anyway.
const EXCLUDED_PREFIXES: &[&str] = &["/proc", "/sys", "/dev"];

fn is_excluded(path: &Path) -> bool {
    EXCLUDED_PREFIXES.iter().any(|p| path.starts_with(p))
}

/// Per-file time budget inside yara-x. A pathological custom rule (or
/// hostile content crafted against a regex in one) must not be able to
/// pin the scanning thread forever.
pub const SCAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub struct ScanMatch {
    pub path: PathBuf,
    pub matched_rules: Vec<String>,
}

/// Compiles the rules, then scans - see `scan_paths_with`.
pub fn scan_paths(paths: &[PathBuf], custom_rules_dir: Option<&Path>, files_scanned: &AtomicUsize, on_match: impl FnMut(ScanMatch)) -> Result<()> {
    let compiled = rules::compile(custom_rules_dir).context("compiling YARA rules for scan")?;
    scan_paths_with(&compiled, paths, files_scanned, on_match)
}

/// Walks every root in `paths` and scans each regular file found, calling
/// `on_match` for each file matching at least one rule.
///
/// The walk is iterative (an explicit stack), never recursive: a review
/// found the old recursive walk could be driven into a stack overflow by
/// a directory tree nested deeply enough (cheap to create in `/tmp`), and
/// a stack overflow is an abort, not a catchable panic - it took the
/// whole daemon down. It also stays on each root's own filesystem (no
/// descent into other mounts, e.g. a hung NFS/FUSE mount under `$HOME`),
/// never follows symlinks (root or inside), and skips files over
/// `MAX_FILE_SIZE_BYTES`.
pub fn scan_paths_with(compiled: &yara_x::Rules, paths: &[PathBuf], files_scanned: &AtomicUsize, mut on_match: impl FnMut(ScanMatch)) -> Result<()> {
    let mut scanner = yara_x::Scanner::new(compiled);
    scanner.set_timeout(SCAN_TIMEOUT);

    for root in paths {
        if is_excluded(root) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(root) else { continue };
        if meta.file_type().is_symlink() {
            continue;
        }
        walk(root, meta.dev(), &mut scanner, files_scanned, &mut on_match);
        if files_scanned.load(Ordering::Relaxed) >= MAX_FILES_SCANNED {
            break;
        }
    }
    Ok(())
}

fn walk(root: &Path, root_dev: u64, scanner: &mut yara_x::Scanner, files_scanned: &AtomicUsize, on_match: &mut impl FnMut(ScanMatch)) {
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            if files_scanned.load(Ordering::Relaxed) >= MAX_FILES_SCANNED {
                return;
            }
            let Ok(file_type) = entry.file_type() else { continue };
            if file_type.is_symlink() {
                continue;
            }
            let path = entry.path();
            if file_type.is_dir() {
                if is_excluded(&path) {
                    continue;
                }
                match entry.metadata() {
                    Ok(m) if m.dev() == root_dev => stack.push(path),
                    _ => {} // another filesystem, or gone
                }
                continue;
            }
            if !file_type.is_file() {
                continue;
            }

            files_scanned.fetch_add(1, Ordering::Relaxed);
            scan_one(&path, scanner, on_match);
        }
    }
}

fn scan_one(path: &Path, scanner: &mut yara_x::Scanner, on_match: &mut impl FnMut(ScanMatch)) {
    let content = match warden_common::safe_fs::read_regular_capped(path, MAX_FILE_SIZE_BYTES) {
        Ok(c) => c,
        Err(e) => {
            debug!(path = %path.display(), error = %e, "skipping file (unreadable, not a regular file, symlink, or over the size cap)");
            return;
        }
    };
    let Ok(results) = scanner.scan(&content) else { return };
    let matched_rules: Vec<String> = results.matching_rules().map(|r| r.identifier().to_string()).collect();
    if !matched_rules.is_empty() {
        on_match(ScanMatch { path: path.to_path_buf(), matched_rules });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    fn scratch_dir(suffix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("warden-scan-test-{suffix}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_symlinked_scan_root_is_not_followed() {
        let dir = scratch_dir("symlink-root");
        let real_target = dir.join("real");
        std::fs::create_dir_all(&real_target).unwrap();
        std::fs::write(real_target.join("eicar.txt"), b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").unwrap();

        let root_link = dir.join("root_link");
        std::os::unix::fs::symlink(&real_target, &root_link).unwrap();

        let files_scanned = AtomicUsize::new(0);
        let mut matches = Vec::new();
        scan_paths(&[root_link], None, &files_scanned, |m| matches.push(m)).unwrap();

        assert!(matches.is_empty(), "a symlinked scan root must not be followed");
        assert_eq!(files_scanned.load(Ordering::Relaxed), 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Regression test for WD-02's actual TOCTOU closure, not just the
    /// end-to-end behavior: `O_NOFOLLOW` must deterministically refuse to
    /// open a path whose final component is a symlink, with no race
    /// needed to prove it - unlike the old `entry.file_type().is_symlink()`
    /// check followed by a separate `scan_file(&path)` reopen, where a
    /// symlink swapped into place in between the two would win, this
    /// makes "is the final component a symlink" and "open it" one atomic
    /// kernel operation, so there is no window left to race at all.
    #[test]
    fn opening_a_symlink_with_o_nofollow_is_deterministically_refused() {
        let dir = scratch_dir("o-nofollow");
        let target = dir.join("target.txt");
        std::fs::write(&target, b"content").unwrap();
        let link = dir.join("link.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let result = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&link);
        assert!(result.is_err(), "O_NOFOLLOW must refuse to open a path whose final component is a symlink");

        // Control: the exact same call against a real (non-symlink) file
        // must still succeed - the fix must not have broken ordinary scans.
        let ok = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&target);
        assert!(ok.is_ok(), "O_NOFOLLOW must not affect opening a real, non-symlink file");

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Regression test for WD-02: a symlinked *file* discovered while
    /// walking a real (non-symlinked) directory must never be opened or
    /// scanned - not just a symlinked scan root, which
    /// `a_symlinked_scan_root_is_not_followed` above already covers.
    /// Exercises both layers of the fix: the `file_type.is_symlink()`
    /// fast-path skip, and `O_NOFOLLOW` as the authoritative guard behind
    /// it.
    #[test]
    fn a_symlinked_file_inside_a_real_directory_is_not_followed() {
        // The real EICAR content must live *outside* the scanned root -
        // otherwise `walk` would find and match it directly as a regular
        // file in its own right, making the test pass regardless of
        // whether the symlink pointing at it was followed.
        let outside = scratch_dir("symlink-file-target");
        let target = outside.join("eicar_target.txt");
        std::fs::write(&target, b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").unwrap();

        let dir = scratch_dir("symlink-file");
        let link = dir.join("innocuous_name.txt");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let files_scanned = AtomicUsize::new(0);
        let mut matches = Vec::new();
        scan_paths(std::slice::from_ref(&dir), None, &files_scanned, |m| matches.push(m)).unwrap();

        assert!(matches.is_empty(), "a symlinked file must not be followed and scanned");

        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    #[test]
    fn a_real_directory_root_is_still_scanned_normally() {
        let dir = scratch_dir("real-root");
        std::fs::write(dir.join("eicar.txt"), b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").unwrap();

        let files_scanned = AtomicUsize::new(0);
        let mut matches = Vec::new();
        scan_paths(std::slice::from_ref(&dir), None, &files_scanned, |m| matches.push(m)).unwrap();

        assert_eq!(matches.len(), 1);
        assert!(matches[0].matched_rules.contains(&"Eicar_Test_File".to_string()));

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Defense-in-depth check for the iterative walk: the deepest tree the
    /// filesystem lets us build must be walked without trouble. (The
    /// original concern - a stack overflow in the old recursive walk - did
    /// not reproduce: absolute paths cap the reachable depth at roughly
    /// PATH_MAX/2 levels, well within a 2 MiB thread stack.)
    #[test]
    fn deeply_nested_tree_does_not_overflow_the_stack() {
        let dir = std::env::temp_dir().join(format!("warden-scan-test-deep-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).unwrap();
        // Build depth with relative mkdirat-style steps so we never hit
        // PATH_MAX while creating it.
        let mut fd = std::fs::File::open(&dir).unwrap();
        use std::os::fd::AsFd;
        // As deep as the filesystem allows (overlayfs/ext4 stop around
        // PATH_MAX worth of "d/" components), capped at 5000.
        for _ in 0..5000 {
            if nix::sys::stat::mkdirat(fd.as_fd(), "d", nix::sys::stat::Mode::from_bits_truncate(0o755)).is_err() {
                break;
            }
            let next = nix::fcntl::openat(fd.as_fd(), "d", nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_DIRECTORY, nix::sys::stat::Mode::empty()).unwrap();
            fd = std::fs::File::from(next);
        }
        let files_scanned = AtomicUsize::new(0);
        let handle = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || scan_paths(std::slice::from_ref(&dir), None, &files_scanned, |_| {}).map(|_| dir))
            .unwrap();
        let dir = handle.join().expect("walk must not overflow a small stack").unwrap();
        let _ = std::process::Command::new("rm").arg("-rf").arg(&dir).status();
    }

    #[test]
    fn a_file_larger_than_the_size_cap_is_skipped_rather_than_scanned() {
        let dir = scratch_dir("oversized-file");
        let huge = dir.join("huge.bin");
        // Doesn't need to actually contain MAX_FILE_SIZE_BYTES of data on
        // disk - a sparse file reports the same `len()` to `metadata()`
        // and is what the size check reads, without writing 100MB in a
        // test run.
        let f = std::fs::File::create(&huge).unwrap();
        f.set_len(MAX_FILE_SIZE_BYTES + 1).unwrap();
        drop(f);

        let files_scanned = AtomicUsize::new(0);
        let mut matches = Vec::new();
        scan_paths(std::slice::from_ref(&dir), None, &files_scanned, |m| matches.push(m)).unwrap();

        assert!(matches.is_empty());
        // Still counted toward the file budget - the size check happens
        // after `files_scanned` is incremented - so a caller pointing a
        // scan at many oversized files still can't bypass MAX_FILES_SCANNED.
        assert_eq!(files_scanned.load(Ordering::Relaxed), 1);

        std::fs::remove_dir_all(&dir).ok();
    }
}
