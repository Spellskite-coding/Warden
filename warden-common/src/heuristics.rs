/// Filesystem locations nothing legitimate normally executes *from* on a
/// workstation - world-writable scratch space or hidden cache dirs a
/// browser/document exploit would drop a fileless payload into. Shared
/// between the persistence module (flagging a reference to one of these in
/// a newly-added autostart/cron/unit line) and the exec module (flagging a
/// process whose own binary path is one of these), so the list only needs
/// tuning in one place.
pub const SUSPICIOUS_EXEC_PATH_FRAGMENTS: &[&str] = &["/tmp/", "/dev/shm/", "/var/tmp/", "/.cache/"];

pub fn mentions_suspicious_exec_path(text: &str) -> bool {
    SUSPICIOUS_EXEC_PATH_FRAGMENTS.iter().any(|p| text.contains(p))
}

/// Directories nothing legitimate executes from on a workstation (matched
/// as path *prefixes*).
pub const SUSPICIOUS_EXEC_DIRS: &[&str] = &["/tmp/", "/dev/shm/", "/var/tmp/"];

/// Whether `exe_path` is a location nothing legitimate executes from on a
/// workstation: world-writable scratch space, the target user's hidden
/// cache directory, their Downloads folder - the classic drop points for
/// a browser- or document-exploit-delivered payload - or an anonymous
/// in-memory file (`memfd_create` + `fexecve`, the canonical "fileless"
/// technique). Shared between the exec module (checking the kernel-resolved
/// `/proc/<pid>/exe` right after `execve`) and the network module (same,
/// at connection time).
///
/// Prefix matching on a resolved absolute path, not substring matching on
/// whatever string was passed to `execve`: a review found the old
/// `contains("/tmp/")` check missed `cd /tmp && ./payload` entirely (the
/// exec'd filename is `./payload`) while flagging any legitimate path that
/// merely contained a `tmp` component, such as `~/project/tmp/build/tool`.
/// (`mentions_suspicious_exec_path` above stays substring-based on
/// purpose: it scans free-form text lines for references, not paths.)
pub fn is_suspicious_exec_location(exe_path: &str, target: &crate::target::TargetUser) -> bool {
    if is_memfd_exe(exe_path) {
        return true;
    }
    if SUSPICIOUS_EXEC_DIRS.iter().any(|d| exe_path.starts_with(d)) {
        return true;
    }
    let path = std::path::Path::new(exe_path);
    path.starts_with(target.home.join(".cache")) || path.starts_with(&target.downloads_dir)
}

/// An executable image backed by an anonymous memory file: what
/// `/proc/<pid>/exe` reads as after `memfd_create` + `fexecve`/`execveat`.
pub fn is_memfd_exe(exe_path: &str) -> bool {
    exe_path.starts_with("/memfd:")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::TargetUser;
    use std::path::PathBuf;

    fn t() -> TargetUser {
        TargetUser { uid: 1000, gid: 1000, home: PathBuf::from("/home/u"), downloads_dir: PathBuf::from("/home/u/Téléchargements") }
    }

    #[test]
    fn prefix_not_substring() {
        assert!(is_suspicious_exec_location("/tmp/payload", &t()));
        assert!(is_suspicious_exec_location("/dev/shm/x", &t()));
        assert!(is_suspicious_exec_location("/home/u/.cache/x/y", &t()));
        assert!(is_suspicious_exec_location("/home/u/Téléchargements/a.bin", &t()));
        assert!(!is_suspicious_exec_location("/home/u/project/tmp/build/tool", &t()), "a tmp component elsewhere is not scratch space");
        assert!(!is_suspicious_exec_location("/usr/bin/bash", &t()));
    }

    #[test]
    fn memfd_execution_is_suspicious() {
        assert!(is_suspicious_exec_location("/memfd:payload (deleted)", &t()));
        assert!(is_memfd_exe("/memfd: (deleted)"));
        assert!(!is_memfd_exe("/usr/lib/firefox/firefox (deleted)"));
    }
}
