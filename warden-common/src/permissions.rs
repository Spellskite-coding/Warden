use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::{Context, Result};
use tracing::warn;

/// setuid (04000) and setgid (02000) bits.
const SUID_SGID_MASK: u32 = 0o6000;

pub fn has_setuid_or_setgid(mode: u32) -> bool {
    mode & SUID_SGID_MASK != 0
}

/// Removes the setuid and setgid bits from `path` - the safe,
/// non-destructive response to a system binary unexpectedly gaining one:
/// it neutralizes the privilege-escalation vector without deleting a
/// binary that might still turn out to be a legitimate re-grant. Returns
/// `Ok(false)` without doing anything if the file is already clean, gone,
/// or not a regular file.
///
/// Opens the file once with `O_NOFOLLOW` and acts on that descriptor
/// (`fstat` + `fchmod`), rather than `symlink_metadata` followed by a
/// path-based `chmod(2)` (which follows symlinks): the old check-then-act
/// left a window where the path could be swapped for a symlink and root
/// would rewrite the mode of an arbitrary target instead.
pub fn strip_setuid_setgid(path: &Path) -> Result<bool> {
    let file = match crate::safe_fs::open_regular_nofollow(path) {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            warn!(path = %path.display(), "refusing to chmod through a symlink");
            return Ok(false);
        }
        Err(_) => return Ok(false),
    };
    let mode = file.metadata().with_context(|| format!("fstat {}", path.display()))?.permissions().mode();
    if !has_setuid_or_setgid(mode) {
        return Ok(false);
    }
    use std::os::fd::AsFd;
    nix::sys::stat::fchmod(file.as_fd(), nix::sys::stat::Mode::from_bits_truncate(mode & 0o7777 & !SUID_SGID_MASK)).with_context(|| format!("fchmod {}", path.display()))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_bits_on_a_real_file_and_ignores_symlinks() {
        let d = std::env::temp_dir().join(format!("warden-perm-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("bin");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o4755)).unwrap();
        let link = d.join("link");
        std::os::unix::fs::symlink(&f, &link).unwrap();

        assert!(!strip_setuid_setgid(&link).unwrap(), "must not act through a symlink");
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o7777, 0o4755);
        assert!(strip_setuid_setgid(&f).unwrap());
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o7777, 0o755);
        std::fs::remove_dir_all(&d).ok();
    }
}
