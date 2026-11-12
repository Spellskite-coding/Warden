use std::collections::HashSet;
use std::path::Path;

/// Reads a text file as lines. `None` if it doesn't exist or isn't valid
/// UTF-8 text (binary files aren't meaningful to line-diff, and none of
/// the targets this module watches are expected to be binary).
/// Largest persistence file read for diffing. Real crontabs, units,
/// autostart entries and shell rc files are a few KiB.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Reads a watched file's lines. Runs as root on paths inside directories
/// the target user can write (`~/.config/autostart`, `~/.bashrc`, ...), so
/// - after a review found the old `read_to_string` followed symlinks
///   (leaking matching lines of root-only files into history, which the
///   user can read back over the control socket), blocked forever on a
///   FIFO (wedging the whole module, and at startup the daemon's readiness)
///   and had no size limit (OOM on a multi-GB file) - it now opens with
///   `O_NOFOLLOW|O_NONBLOCK`, requires a regular file, and caps the size.
///   Non-UTF-8 bytes are replaced rather than making the file unreadable.
pub fn read_lines(path: &Path) -> Option<Vec<String>> {
    let bytes = warden_common::safe_fs::read_regular_capped(path, MAX_FILE_BYTES).ok()?;
    Some(String::from_utf8_lossy(&bytes).lines().map(str::to_string).collect())
}

/// Lines present in `new` but not in `old` - a simple set difference, not a
/// positional diff. That means reordering existing lines never gets
/// flagged (acceptable: reordering an existing `alias` isn't a persistence
/// concern) and a line removed then later re-added identically won't
/// re-trigger either. Good enough for "what new content showed up", which
/// is what actually matters here.
pub fn added_lines(old: &[String], new: &[String]) -> Vec<String> {
    let old_set: HashSet<&str> = old.iter().map(String::as_str).collect();
    new.iter().filter(|l| !old_set.contains(l.as_str())).cloned().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_appended_line() {
        let old = vec!["a".to_string(), "b".to_string()];
        let new = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        assert_eq!(added_lines(&old, &new), vec!["c".to_string()]);
    }

    #[test]
    fn reordering_is_not_flagged() {
        let old = vec!["a".to_string(), "b".to_string()];
        let new = vec!["b".to_string(), "a".to_string()];
        assert!(added_lines(&old, &new).is_empty());
    }

    /// Regression test for S3: a FIFO or a symlink must be refused
    /// immediately (no blocking, no reading through the link).
    #[test]
    fn read_lines_refuses_fifos_and_symlinks() {
        let d = std::env::temp_dir().join(format!("warden-diff-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let secret = d.join("secret");
        std::fs::write(&secret, "root-only line with /tmp/ inside\n").unwrap();
        std::os::unix::fs::symlink(&secret, d.join("evil.desktop")).unwrap();
        nix::unistd::mkfifo(&d.join("fifo.desktop"), nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();

        assert!(read_lines(&d.join("evil.desktop")).is_none());
        assert!(read_lines(&d.join("fifo.desktop")).is_none());
        assert_eq!(read_lines(&secret).unwrap().len(), 1);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn brand_new_file_flags_every_line() {
        let old: Vec<String> = vec![];
        let new = vec!["x".to_string(), "y".to_string()];
        assert_eq!(added_lines(&old, &new), new);
    }
}
