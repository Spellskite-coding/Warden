use std::collections::{HashMap, HashSet};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use nix::poll::{PollFd, PollFlags};
use nix::sys::fanotify::{EventFFlags, Fanotify, InitFlags, MarkFlags, MaskFlags};
use nix::sys::inotify::{AddWatchFlags, InitFlags as InotifyInitFlags, Inotify};
use tracing::{debug, info, warn};
use warden_common::event::{DetectionEvent, Mode, Severity};
use warden_common::health::Heartbeat;
use warden_common::permissions::{has_setuid_or_setgid, strip_setuid_setgid};
use warden_common::quarantine::Quarantine;
use warden_common::response;

use crate::baseline;
use crate::config::{PrivescConfig, WatchDirs};

const MODULE: &str = "privesc";

/// How often the slow safety sweep re-walks every watched root. The sweep
/// is a backstop (it catches what the event sources below can't see, e.g.
/// `chmod u+s` on an OLD file under `$HOME`, or events lost to an inotify
/// overflow), not the primary detector any more - see `run`.
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// A file closed-after-write under a scratch/home directory is re-checked
/// this long afterwards (twice), to catch the "write, close, then
/// `chmod u+s`" sequence: `FAN_CLOSE_WRITE` fires before the chmod.
const RECHECK_DELAYS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(5)];

/// Bound on queued re-checks, so a process writing millions of files can't
/// grow this without limit (the sweep still covers whatever is dropped).
const MAX_PENDING_RECHECKS: usize = 20_000;

/// How long the loop waits on its event sources before servicing the
/// re-check queue / sweep / heartbeat.
const LOOP_TICK_MS: u16 = 500;

/// A binary under one of the standard `$PATH` directories unexpectedly
/// gaining setuid/setgid. The safe Enforce response is to strip the bit
/// back off, not delete the file: it may otherwise be an entirely
/// legitimate system binary (`chmod +s /usr/bin/find` is a well-known
/// GTFOBins privesc technique that doesn't stop `find` from also being
/// the real `find` the system needs elsewhere).
/// Returns the event to report, plus whether this path should be
/// remembered in `already_flagged` (never re-evaluated again until it
/// disappears from a scan). A review found the original version marked
/// EVERY non-acting outcome sticky, including "a package manager is
/// active right now" - a transient condition, not a permanent one. Since
/// nothing ever clears an entry from `already_flagged` except the path
/// vanishing from `current` (see `run`'s loop), a setuid backdoor dropped
/// during the brief, routine window a real package manager happens to be
/// running got suppressed once and then silently NEVER reconsidered
/// again, even seconds later once the update finished - a permanent,
/// Enforce-mode bypass for a GTFOBins-style attack timed to piggyback on
/// legitimate update activity. Only a real exception is genuinely
/// permanent; every other non-acting outcome here must be retried on the
/// next tick.
fn handle_system_binary(mode: Mode, path: &Path) -> (DetectionEvent, bool) {
    let reason = format!("system binary gained setuid/setgid: {}", path.display());
    warn!(module = MODULE, path = %path.display(), "suspicious behavior detected");

    if mode == Mode::Monitor {
        return (
            DetectionEvent::new(MODULE, Severity::Critical, &reason, "monitor mode: permissions left untouched").with_response(None, vec![path.to_path_buf()], false),
            // Sticky: monitor mode will never act on it, so re-reporting the
            // same unchanged anomaly every tick only floods history and
            // notifications. A changed anomaly (bit removed then re-added)
            // is still reported afresh - see `run`.
            true,
        );
    }

    if warden_common::exceptions::is_exempt(path) {
        return (
            DetectionEvent::new(MODULE, Severity::Critical, &reason, "exempted: permissions left untouched").with_response(None, vec![path.to_path_buf()], false),
            true,
        );
    }

    // A freshly-installed/upgraded package can legitimately ship a new
    // setuid/setgid binary (e.g. a packet-capture or privilege-helper
    // tool) - suppress the strip while a trusted installer is active
    // rather than breaking it the moment it's installed. Deliberately
    // NOT sticky (see this function's doc comment): re-evaluated fresh
    // every tick, so the strip actually happens the moment the real
    // package manager exits, instead of never.
    if warden_common::package_manager::is_active() {
        return (
            DetectionEvent::new(MODULE, Severity::Critical, &reason, "package manager active: permissions left untouched, review recommended")
                .with_response(None, vec![path.to_path_buf()], false),
            false,
        );
    }

    match strip_setuid_setgid(path) {
        Ok(true) => {
            info!(path = %path.display(), "stripped setuid/setgid bit");
            (
                DetectionEvent::new(MODULE, Severity::Critical, &reason, "setuid/setgid bit stripped").with_response(None, vec![path.to_path_buf()], true),
                false,
            )
        }
        Ok(false) => (
            DetectionEvent::new(MODULE, Severity::Critical, &reason, "file already gone or already clean by the time we acted").with_response(None, vec![], false),
            false,
        ),
        Err(e) => {
            warn!(path = %path.display(), error = %e, "failed to strip setuid/setgid bit");
            (
                DetectionEvent::new(MODULE, Severity::Critical, &reason, format!("failed to strip setuid/setgid bit: {e}")).with_response(None, vec![], false),
                false,
            )
        }
    }
}

/// A brand-new setuid/setgid file in world-writable scratch space or the
/// target user's own files - nothing legitimate needs one there, so it's
/// safe to quarantine outright.
///
/// Except while a package manager is active: `update-initramfs`/
/// `mkinitramfs` (triggered by any kernel package upgrade) legitimately
/// stages copies of setuid system binaries like `ntfs-3g` under
/// `/var/tmp/mkinitramfs_XXXXXX/` while building the boot initrd - the
/// exact same shape of trusted-installer activity `handle_system_binary`
/// already accounts for, just via a different code path since this one
/// is scratch-dir quarantine, not a system-bin-dir strip.
/// Same `(event, sticky)` reasoning as `handle_system_binary` - see its
/// doc comment. The package-manager-active branch here has the identical
/// bug for the same reason (`update-initramfs` staging a setuid copy
/// under `/var/tmp` during a real kernel upgrade): not sticky, so a
/// setuid drop in scratch space that piggybacks on that window is still
/// quarantined the moment the legitimate installer activity ends.
fn handle_new_file(mode: Mode, path: &Path, quarantine: &Quarantine) -> (DetectionEvent, bool) {
    let summary = format!("new setuid/setgid file appeared: {}", path.display());

    if mode == Mode::Enforce && warden_common::exceptions::is_exempt(path) {
        return (
            DetectionEvent::new(MODULE, Severity::Critical, &summary, "exempted: file left untouched").with_response(None, vec![path.to_path_buf()], false),
            true,
        );
    }

    if mode == Mode::Enforce && warden_common::package_manager::is_active() {
        warn!(module = MODULE, path = %path.display(), "suspicious behavior detected");
        return (
            DetectionEvent::new(MODULE, Severity::Critical, &summary, "package manager active: file left untouched, review recommended")
                .with_response(None, vec![path.to_path_buf()], false),
            false,
        );
    }

    (
        response::handle_file_only_detection(
            mode,
            MODULE,
            Severity::Critical,
            &summary,
            "detected via periodic scan, no originating process available",
            path,
            quarantine,
        ),
        false,
    )
}
/// What the module currently knows, and what it already reported.
struct State {
    mode: Mode,
    watch_dirs: WatchDirs,
    quarantine: Quarantine,
    event_tx: tokio::sync::mpsc::UnboundedSender<DetectionEvent>,
    /// Immutable ground truth: whatever already carried setuid/setgid
    /// before Warden started watching is presumed legitimate forever, so a
    /// routine package upgrade re-touching /usr/bin/sudo never gets flagged.
    baseline: HashSet<PathBuf>,
    /// Currently-unresolved anomalies already reported, with the inode and
    /// mode they were reported with: the same unchanged anomaly is not
    /// re-reported, but a different file at that path (or the bit coming
    /// back after being removed) is a fresh incident.
    already_flagged: HashMap<PathBuf, (u64, u32)>,
    /// Paths whose last outcome was transient (package manager active,
    /// strip failed) and must be re-evaluated soon, never forgotten.
    deferred: HashSet<PathBuf>,
    rechecks: Vec<(Instant, PathBuf)>,
}

impl State {
    /// Inspects one path (never following a symlink) and reports/acts if it
    /// is a new setuid/setgid regular file in a watched location.
    fn check(&mut self, path: &Path) {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            self.already_flagged.remove(path);
            self.deferred.remove(path);
            return;
        };
        if !meta.is_file() || !has_setuid_or_setgid(meta.mode()) {
            self.already_flagged.remove(path);
            self.deferred.remove(path);
            return;
        }
        if self.baseline.contains(path) {
            return;
        }
        let identity = (meta.ino(), meta.mode());
        if self.already_flagged.get(path) == Some(&identity) {
            return;
        }
        let in_system = self.watch_dirs.is_system_bin_dir(path);
        if !in_system && !self.watch_dirs.is_quarantine_dir(path) {
            return;
        }

        let (evt, sticky) = if in_system { handle_system_binary(self.mode, path) } else { handle_new_file(self.mode, path, &self.quarantine) };
        // In monitor mode nothing will ever be acted on, so the outcome is
        // final: report it once, not on every re-check.
        let sticky = sticky || self.mode == Mode::Monitor;
        if sticky {
            self.already_flagged.insert(path.to_path_buf(), identity);
            self.deferred.remove(path);
        } else if !evt.action_taken {
            self.deferred.insert(path.to_path_buf());
        } else {
            self.deferred.remove(path);
        }
        let _ = self.event_tx.send(evt);
    }

    fn schedule_rechecks(&mut self, path: PathBuf) {
        if self.rechecks.len() >= MAX_PENDING_RECHECKS {
            return;
        }
        let now = Instant::now();
        for d in RECHECK_DELAYS {
            self.rechecks.push((now + d, path.clone()));
        }
    }

    fn run_due_rechecks(&mut self) {
        let now = Instant::now();
        let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.rechecks).into_iter().partition(|(t, _)| *t <= now);
        self.rechecks = later;
        let unique: HashSet<PathBuf> = due.into_iter().map(|(_, p)| p).collect();
        for p in unique {
            self.check(&p);
        }
        for p in self.deferred.clone() {
            self.check(&p);
        }
    }

    fn sweep(&mut self, heartbeat: &Heartbeat) {
        let found = baseline::rescan(&self.watch_dirs.all(), Some(heartbeat));
        for p in &found {
            self.check(p);
        }
        // Forget anomalies that are gone, so a later re-infection is new.
        let stale: Vec<PathBuf> = self.already_flagged.keys().filter(|p| !found.contains(*p)).cloned().collect();
        for p in stale {
            self.check(&p);
        }
    }
}

/// Inotify on the (flat) system binary directories: `IN_ATTRIB` reports a
/// `chmod u+s` the instant it happens, `IN_CREATE`/`IN_MOVED_TO`/
/// `IN_CLOSE_WRITE` a new binary.
fn init_inotify(system_dirs: &[PathBuf]) -> Option<(Inotify, HashMap<nix::sys::inotify::WatchDescriptor, PathBuf>)> {
    let inotify = Inotify::init(InotifyInitFlags::IN_CLOEXEC | InotifyInitFlags::IN_NONBLOCK).map_err(|e| warn!(error = %e, "privesc: inotify unavailable, relying on the periodic sweep for system binary dirs")).ok()?;
    let mut wds = HashMap::new();
    for dir in system_dirs {
        match inotify.add_watch(dir, AddWatchFlags::IN_ATTRIB | AddWatchFlags::IN_CREATE | AddWatchFlags::IN_MOVED_TO | AddWatchFlags::IN_CLOSE_WRITE) {
            Ok(wd) => {
                wds.insert(wd, dir.clone());
            }
            Err(e) => warn!(dir = %dir.display(), error = %e, "privesc: could not watch system binary dir"),
        }
    }
    Some((inotify, wds))
}

/// Fanotify `FAN_CLOSE_WRITE` (the same mechanism the ransomware and YARA
/// modules use) on the filesystems backing the scratch/home directories:
/// every newly written file there is checked immediately and re-checked
/// shortly after. `FAN_ATTRIB` would be better still, but it requires a
/// `FAN_REPORT_FID` group, whose path resolution needs
/// `open_by_handle_at`/`CAP_DAC_READ_SEARCH` - a capability deliberately
/// not granted to this service (it is also the classic container-escape
/// primitive). Old files gaining the bit are left to the sweep.
fn init_fanotify(dirs: &[PathBuf]) -> Option<Fanotify> {
    let group = Fanotify::init(InitFlags::FAN_CLASS_NOTIF | InitFlags::FAN_CLOEXEC | InitFlags::FAN_NONBLOCK, EventFFlags::O_RDONLY)
        .map_err(|e| warn!(error = %e, "privesc: fanotify unavailable, relying on the periodic sweep for scratch/home dirs"))
        .ok()?;
    let mut marked = HashSet::new();
    let mut any = false;
    for dir in dirs {
        let Ok(handle) = std::fs::File::open(dir) else { continue };
        let dev = handle.metadata().map(|m| m.dev()).unwrap_or(0);
        if !marked.insert(dev) {
            continue;
        }
        match group.mark(MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_FILESYSTEM, MaskFlags::FAN_CLOSE_WRITE, &handle, None::<&Path>) {
            Ok(()) => any = true,
            Err(e) => warn!(dir = %dir.display(), error = %e, "privesc: fanotify mark failed for this filesystem, relying on the sweep there"),
        }
    }
    any.then_some(group)
}

/// Event-driven loop (inotify + fanotify, see `init_inotify`/
/// `init_fanotify`) with a slow, bounded safety sweep every
/// `SWEEP_INTERVAL`. Replaces the old design, which recursively walked
/// `/tmp`, `/var/tmp`, `/dev/shm` AND the whole of `$HOME` every 2 seconds
/// under a single global 100,000-file cap: permanent CPU and I/O load on a
/// real workstation, a scan that could stall on a hung network mount, and
/// (since the cap was global) a trivial blind spot: fill `/tmp` with
/// 100,000 empty files and nothing after it was ever looked at again.
pub fn run(
    cfg: PrivescConfig,
    home: &Path,
    mode: Mode,
    event_tx: tokio::sync::mpsc::UnboundedSender<DetectionEvent>,
    ready_tx: tokio::sync::oneshot::Sender<std::result::Result<(), String>>,
    heartbeat: Heartbeat,
) -> Result<()> {
    let watch_dirs = cfg.resolve_watch_dirs(home);
    if watch_dirs.is_empty() {
        let e = anyhow::anyhow!("no watch directories resolved");
        let _ = ready_tx.send(Err(e.to_string()));
        return Err(e);
    }

    let quarantine = match Quarantine::new(Path::new("/var/lib/warden/quarantine")).context("initializing quarantine") {
        Ok(q) => q,
        Err(e) => {
            let _ = ready_tx.send(Err(e.to_string()));
            return Err(e);
        }
    };

    // Event sources first, baseline second: anything created while the
    // baseline walk runs is then still seen as an event.
    let inotify = init_inotify(&watch_dirs.system_bin_dirs);
    let fanotify = init_fanotify(&watch_dirs.quarantine_dirs);

    let baseline = baseline::seed(&watch_dirs.all());
    let mut state = State {
        mode,
        watch_dirs,
        quarantine,
        event_tx,
        baseline,
        already_flagged: HashMap::new(),
        deferred: HashSet::new(),
        rechecks: Vec::new(),
    };

    let _ = ready_tx.send(Ok(()));
    info!(
        ?mode,
        system_bin_dirs = state.watch_dirs.system_bin_dirs.len(),
        quarantine_dirs = state.watch_dirs.quarantine_dirs.len(),
        baseline_suid_sgid = state.baseline.len(),
        inotify = inotify.is_some(),
        fanotify = fanotify.is_some(),
        "privesc monitor started (event-driven, with a periodic safety sweep)"
    );

    let own_pid = std::process::id() as i32;
    let mut last_sweep = Instant::now();

    loop {
        heartbeat.beat();

        let mut fds: Vec<PollFd> = Vec::with_capacity(2);
        if let Some((i, _)) = &inotify {
            fds.push(PollFd::new(i.as_fd(), PollFlags::POLLIN));
        }
        if let Some(f) = &fanotify {
            fds.push(PollFd::new(f.as_fd(), PollFlags::POLLIN));
        }
        if fds.is_empty() {
            std::thread::sleep(Duration::from_millis(LOOP_TICK_MS as u64));
        } else if let Err(e) = nix::poll::poll(&mut fds, nix::poll::PollTimeout::from(LOOP_TICK_MS)) {
            if e != nix::errno::Errno::EINTR {
                warn!(error = %e, "privesc: poll failed");
                std::thread::sleep(Duration::from_millis(LOOP_TICK_MS as u64));
            }
        }
        drop(fds);

        if let Some((i, wds)) = &inotify {
            match i.read_events() {
                Ok(events) => {
                    let mut overflow = false;
                    for ev in events {
                        if ev.mask.contains(AddWatchFlags::IN_Q_OVERFLOW) {
                            overflow = true;
                            continue;
                        }
                        let (Some(dir), Some(name)) = (wds.get(&ev.wd), ev.name.as_ref()) else { continue };
                        state.check(&dir.join(name));
                    }
                    if overflow {
                        warn!("privesc: inotify queue overflowed, running the safety sweep now");
                        last_sweep = Instant::now() - SWEEP_INTERVAL;
                    }
                }
                Err(nix::errno::Errno::EAGAIN) => {}
                Err(e) => debug!(error = %e, "privesc: inotify read failed"),
            }
        }

        if let Some(f) = &fanotify {
            match f.read_events() {
                Ok(events) => {
                    for ev in events {
                        if ev.pid() == own_pid {
                            continue;
                        }
                        let Some(fd) = ev.fd() else {
                            warn!("privesc: fanotify queue overflowed, running the safety sweep now");
                            last_sweep = Instant::now() - SWEEP_INTERVAL;
                            continue;
                        };
                        let Ok(path) = std::fs::read_link(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&fd))) else { continue };
                        if !state.watch_dirs.is_quarantine_dir(&path) || state.watch_dirs.is_system_bin_dir(&path) {
                            continue;
                        }
                        state.check(&path);
                        state.schedule_rechecks(path);
                    }
                }
                Err(nix::errno::Errno::EAGAIN) => {}
                Err(e) => debug!(error = %e, "privesc: fanotify read failed"),
            }
        }

        state.run_due_rechecks();

        if last_sweep.elapsed() >= SWEEP_INTERVAL {
            state.sweep(&heartbeat);
            last_sweep = Instant::now();
        }
    }
}
