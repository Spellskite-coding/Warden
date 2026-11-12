use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use tracing::{error, info};
use warden_common::control_protocol::ScanStatusInfo;
use warden_common::event::{DetectionEvent, Severity};
use warden_common::history::HistoryStore;

const MODULE: &str = "yara-scan";

/// Shared state for the single on-demand scan this daemon can run at a
/// time - a live snapshot the control socket reads on every
/// `ScanStatus` request, updated from inside the scan's own thread.
#[derive(Default)]
pub struct ScanState {
    running: AtomicBool,
    files_scanned: AtomicUsize,
    matches_found: AtomicUsize,
}

impl ScanState {
    pub fn snapshot(&self) -> ScanStatusInfo {
        ScanStatusInfo {
            running: self.running.load(Ordering::Relaxed),
            files_scanned: self.files_scanned.load(Ordering::Relaxed),
            matches_found: self.matches_found.load(Ordering::Relaxed),
        }
    }

    pub fn try_start(&self) -> bool {
        if self.running.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
            self.files_scanned.store(0, Ordering::Relaxed);
            self.matches_found.store(0, Ordering::Relaxed);
            true
        } else {
            false
        }
    }
}

/// Drops THIS THREAD's filesystem credentials to the target user's.
///
/// On Linux, the filesystem uid/gid (`setfsuid`/`setfsgid`) and the
/// supplementary group list (raw `setgroups` syscall - glibc's wrapper
/// would broadcast it to every thread of the daemon) are per-thread
/// kernel attributes, and moving the fsuid away from 0 clears
/// `CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH`/`CAP_FOWNER` from this thread's
/// effective set. Every file access the scan makes from here on is
/// therefore checked exactly as if the user had made it - which closes the
/// whole "same-uid client uses the root daemon as a read oracle" class
/// (the `/root` finding, and its symlink-swap variants racing the path
/// check), instead of only the paths a prefix check happens to catch.
/// Must only ever run on a dedicated thread that exits after the scan.
fn drop_thread_fs_credentials(uid: u32, gid: u32) -> std::io::Result<()> {
    let groups = [gid as libc::gid_t];
    // SAFETY: raw setgroups(2) with a valid pointer/length pair; affects
    // only the calling thread at the kernel level.
    let ret = unsafe { libc::syscall(libc::SYS_setgroups, 1usize, groups.as_ptr()) };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    nix::unistd::setfsgid(nix::unistd::Gid::from_raw(gid));
    nix::unistd::setfsuid(nix::unistd::Uid::from_raw(uid));
    // setfs[ug]id never report failure directly: query back (an invalid
    // id leaves the value unchanged and returns the current one).
    let now_uid = nix::unistd::setfsuid(nix::unistd::Uid::from_raw(u32::MAX)).as_raw();
    let now_gid = nix::unistd::setfsgid(nix::unistd::Gid::from_raw(u32::MAX)).as_raw();
    if now_uid != uid || now_gid != gid {
        return Err(std::io::Error::other(format!("fsuid/fsgid are {now_uid}/{now_gid} after dropping to {uid}/{gid}")));
    }
    Ok(())
}

/// Runs one on-demand YARA scan to completion on its own dedicated thread
/// (with the target user's filesystem credentials - see
/// `drop_thread_fs_credentials`), then marks `state` as no longer
/// running. Matches are recorded to history like live detections, but
/// nothing is ever quarantined: a full-tree audit scan has far less
/// context than live monitoring, so it is meant for a human to review.
pub fn spawn(paths: Vec<PathBuf>, custom_rules_dir: PathBuf, history: HistoryStore, state: Arc<ScanState>, target_uid: u32, target_gid: u32) {
    // Rules are compiled before dropping credentials (the custom rules
    // directory is root-owned configuration, not user data).
    let compiled = match warden_yara::compile_rules(Some(custom_rules_dir.as_path())) {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "on-demand YARA scan: compiling rules failed");
            state.running.store(false, Ordering::SeqCst);
            return;
        }
    };

    // Matches are recorded by a separate thread that keeps the daemon's own
    // credentials: once the scan thread has dropped to the user's
    // filesystem identity, it can no longer write the root-only history
    // file itself (found by the end-to-end test: matches were counted but
    // never recorded).
    let (match_tx, match_rx) = std::sync::mpsc::channel::<warden_yara::ScanMatch>();
    let recorder = std::thread::Builder::new().name("warden-scan-rec".into()).spawn(move || {
        for m in match_rx {
            record_match(&history, &m.path, &m.matched_rules);
        }
    });
    if let Err(e) = recorder {
        error!(error = %e, "could not spawn the on-demand scan recorder thread");
        state.running.store(false, Ordering::SeqCst);
        return;
    }

    let thread_state = state.clone();
    let spawned = std::thread::Builder::new().name("warden-scan".into()).spawn(move || {
        let state = thread_state;
        if let Err(e) = drop_thread_fs_credentials(target_uid, target_gid) {
            error!(error = %e, "on-demand YARA scan: could not drop to the target user's filesystem credentials - refusing to scan as root");
            state.running.store(false, Ordering::SeqCst);
            return;
        }
        info!(?paths, uid = target_uid, "on-demand YARA scan started");

        // Caught explicitly: `running` is only reset by the store below,
        // so a panic inside yara-x on hostile content must not wedge it.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            warden_yara::scan_paths_with(&compiled, &paths, &state.files_scanned, |m| {
                if warden_common::exceptions::is_exempt(&m.path) {
                    return;
                }
                state.matches_found.fetch_add(1, Ordering::Relaxed);
                let _ = match_tx.send(m);
            })
        }));

        match result {
            Ok(Ok(())) => info!(
                files_scanned = state.files_scanned.load(Ordering::Relaxed),
                matches_found = state.matches_found.load(Ordering::Relaxed),
                "on-demand YARA scan complete"
            ),
            Ok(Err(e)) => error!(error = %e, "on-demand YARA scan failed"),
            Err(panic) => error!(panic = %panic_message(&panic), "on-demand YARA scan panicked; aborting scan"),
        }
        state.running.store(false, Ordering::SeqCst);
    });
    if let Err(e) = spawned {
        error!(error = %e, "could not spawn the on-demand scan thread");
        state.running.store(false, Ordering::SeqCst);
    }
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> &str {
    payload.downcast_ref::<&str>().copied().or_else(|| payload.downcast_ref::<String>().map(String::as_str)).unwrap_or("non-string panic payload")
}

fn record_match(history: &HistoryStore, path: &Path, matched_rules: &[String]) {
    let summary = format!("scan found {} YARA rule match(es): {}", matched_rules.len(), path.display());
    let detail = format!("{} (found by an on-demand scan, not quarantined - review manually)", matched_rules.join(", "));
    let evt = DetectionEvent::new(MODULE, Severity::High, summary, detail).with_response(None, vec![path.to_path_buf()], false);
    if let Err(e) = history.record(&evt) {
        error!(id = evt.id, error = %e, "failed to persist scan match to history");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The credential drop must actually take effect on the scan thread
    /// and must NOT leak to other threads of the daemon. Only meaningful
    /// as root (the build container runs tests as root); skipped otherwise.
    #[test]
    fn credential_drop_is_effective_and_thread_local() {
        if nix::unistd::geteuid().as_raw() != 0 {
            eprintln!("skipping: needs root");
            return;
        }
        let dir = std::env::temp_dir().join(format!("warden-scan-cred-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let secret = dir.join("root_only");
        std::fs::write(&secret, b"secret").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();

        let s = secret.clone();
        let readable_after_drop = std::thread::spawn(move || {
            drop_thread_fs_credentials(65534, 65534).unwrap();
            std::fs::read(&s).is_ok()
        })
        .join()
        .unwrap();
        assert!(!readable_after_drop, "after dropping to nobody, a root-only 0600 file must be unreadable on that thread");
        assert!(std::fs::read(&secret).is_ok(), "other threads must keep root's filesystem credentials");
        std::fs::remove_dir_all(&dir).ok();
    }
}
