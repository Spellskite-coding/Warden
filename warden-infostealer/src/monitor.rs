use std::collections::{HashMap, HashSet};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use nix::poll::{PollFd, PollFlags};
use nix::sys::fanotify::{EventFFlags, Fanotify, FanotifyResponse, InitFlags, MarkFlags, MaskFlags, Response};
use tracing::{debug, info, warn};
use warden_common::event::{DetectionEvent, Mode, Severity};
use warden_common::health::Heartbeat;
use warden_common::notify::{SecretAccess, SecretKind, SecretSource};
use warden_common::process::Frozen;
use warden_common::quarantine::Quarantine;

use crate::catalog::{self, Store, WatchedDir};
use crate::config::InfostealerConfig;
use crate::decoys;
use crate::procinfo;
use crate::scoring::{Scope, Scorer, Verdict};

const MODULE: &str = "infostealer";

/// How often store directories are re-enumerated (a browser profile, a
/// wallet or a KeePass database created after startup gets its watch
/// within this delay; a credential file replaced by a new inode gets its
/// permission mark back).
const RESCAN_INTERVAL: Duration = Duration::from_secs(60);

/// After an alert, further credential-store opens by the same processes
/// and process group are refused (prevention mode) for this long - the job
/// is being killed anyway; this covers whatever is still in flight.
const BLOCK_FOR: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    Allow,
    Deny,
}

/// The slow part of a response (kill, quarantine, report), handed to the
/// responder thread so the decision thread can keep answering the kernel:
/// while a permission event is pending, the opener is blocked.
struct ResponseJob {
    severity: Severity,
    summary: String,
    detail: String,
    trigger: Option<i32>,
    frozen: Vec<Frozen>,
    to_quarantine: Vec<PathBuf>,
    files: Vec<PathBuf>,
    enforce: bool,
}

struct Responder {
    quarantine: Quarantine,
    event_tx: tokio::sync::mpsc::UnboundedSender<DetectionEvent>,
}

impl Responder {
    fn respond(&self, job: ResponseJob) {
        if !job.enforce {
            let evt = DetectionEvent::new(MODULE, job.severity, job.summary, format!("{} (monitor mode: processes left running)", job.detail))
                .with_response(job.trigger, job.files, false);
            let _ = self.event_tx.send(evt);
            return;
        }
        let killed = job.frozen.into_iter().map(Frozen::kill).filter(|k| *k).count();
        let mut quarantined = Vec::new();
        for path in &job.to_quarantine {
            match self.quarantine.take(path, MODULE, job.trigger.unwrap_or(-1), &job.summary) {
                Ok(Some(dest)) => quarantined.push(dest),
                Ok(None) => {}
                Err(e) => warn!(path = %path.display(), error = %e, "failed to quarantine infostealer program"),
            }
        }
        let detail = format!("{} ({killed} process(es) killed, {} program file(s) quarantined)", job.detail, quarantined.len());
        let mut affected = quarantined;
        affected.extend(job.files);
        let evt = DetectionEvent::new(MODULE, job.severity, job.summary, detail).with_response(job.trigger, affected, killed > 0);
        let _ = self.event_tx.send(evt);
    }
}

struct Monitor {
    mode: Mode,
    /// Permission events are in use (enforce + `prevention` + kernel support).
    permission: bool,
    home: PathBuf,
    target_uid: u32,
    catalog: Vec<Store>,
    dirs: HashMap<PathBuf, Vec<WatchedDir>>,
    notify_marked: HashSet<PathBuf>,
    perm_marked_files: HashSet<PathBuf>,
    perm_marked_dirs: HashSet<PathBuf>,
    decoys: HashSet<PathBuf>,
    scorer: Scorer,
    /// pid or pgid -> blocked since.
    blocked: HashMap<i32, Instant>,
    jobs: std::sync::mpsc::Sender<ResponseJob>,
    own_pid: i32,
}

impl Monitor {
    /// Marks `path` through its parent directory (a normal descriptor) and
    /// its name, with `FAN_MARK_DONT_FOLLOW`: the secret file itself is never
    /// opened to be marked, and a symlink planted in its place is never
    /// followed. (An `O_PATH` descriptor would also avoid opening it, but
    /// `fanotify_mark` rejects those with `EBADF` - found by the end-to-end
    /// suite, where it silently left every store unwatched.)
    fn mark(group: &Fanotify, path: &Path, mask: MaskFlags) -> bool {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else { return false };
        let Ok(parent_dir) = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC).open(parent) else { return false };
        match group.mark(MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_DONT_FOLLOW, mask, &parent_dir, Some(Path::new(name))) {
            Ok(()) => true,
            Err(e) => {
                warn!(path = %path.display(), error = %e, "could not watch credential store location");
                false
            }
        }
    }

    fn refresh_marks(&mut self, group: &Fanotify) {
        self.dirs = catalog::resolve(&self.catalog, &self.home);
        for decoy in &self.decoys {
            if let Some(parent) = decoy.parent() {
                self.dirs.entry(parent.to_path_buf()).or_default();
            }
        }

        if self.permission {
            let (files, any_dirs) = catalog::permission_targets(&self.dirs);
            for dir in any_dirs {
                if !self.perm_marked_dirs.contains(&dir) && Self::mark(group, &dir, MaskFlags::FAN_OPEN_PERM | MaskFlags::FAN_EVENT_ON_CHILD) {
                    self.perm_marked_dirs.insert(dir);
                }
            }
            // Re-marked on every rescan, not just once: a file replaced by
            // a new inode (SQLite, editors) lost its mark with the old one.
            // Adding a mark twice is harmless.
            let mut current = HashSet::new();
            for file in files.into_iter().chain(self.decoys.iter().cloned()) {
                if Self::mark(group, &file, MaskFlags::FAN_OPEN_PERM) {
                    current.insert(file);
                }
            }
            self.perm_marked_files = current;
        }

        let notify_dirs: Vec<PathBuf> = self.dirs.keys().filter(|d| !self.perm_marked_dirs.contains(*d)).cloned().collect();
        for dir in notify_dirs {
            if !self.notify_marked.contains(&dir) && Self::mark(group, &dir, MaskFlags::FAN_OPEN | MaskFlags::FAN_EVENT_ON_CHILD) {
                self.notify_marked.insert(dir);
            }
        }
        let dirs = &self.dirs;
        self.notify_marked.retain(|d| dirs.contains_key(d) && d.is_dir());
        self.perm_marked_dirs.retain(|d| dirs.contains_key(d) && d.is_dir());
        debug!(notify_dirs = self.notify_marked.len(), perm_dirs = self.perm_marked_dirs.len(), perm_files = self.perm_marked_files.len(), "credential store watches refreshed");
    }

    /// Whether this open is also covered by a permission mark: the
    /// notification twin from the parent directory's mark is then ignored,
    /// so one open is never handled twice.
    fn covered_by_permission(&self, path: &Path) -> bool {
        self.permission && (self.perm_marked_files.contains(path) || path.parent().is_some_and(|p| self.perm_marked_dirs.contains(p)))
    }

    /// Whether `pid` may open `store` without counting toward an alert.
    fn is_trusted(&self, pid: i32, exe: Option<&Path>, store: Option<&Store>) -> bool {
        if warden_common::exceptions::is_exempt_pid(pid) {
            return true;
        }
        let Some(exe) = exe else { return false };
        if !catalog::is_trusted_location(exe) {
            return false;
        }
        let Some(name) = exe.file_name().and_then(|n| n.to_str()) else { return false };
        if catalog::is_interpreter(name) {
            return false;
        }
        catalog::GLOBAL_TRUSTED_EXES.contains(&name) || store.is_some_and(|s| s.trusted_exes.contains(&name))
    }

    fn enforcing(&self) -> bool {
        self.mode == Mode::Enforce
    }

    fn is_blocked(&mut self, pid: i32, pgid: i32) -> bool {
        let now = Instant::now();
        self.blocked.retain(|_, since| now.duration_since(*since) < BLOCK_FOR);
        self.blocked.contains_key(&pid) || self.blocked.contains_key(&pgid)
    }

    /// Reports, and in enforce mode freezes (SIGSTOP, right now, on this
    /// thread) every involved process plus the job driving them, remembers
    /// them as blocked, and hands the kill/quarantine to the responder.
    /// What to quarantine is worked out here, before anything dies: `exe`
    /// and `cmdline` disappear with the process.
    fn act(&mut self, severity: Severity, summary: String, detail: String, pids: Vec<i32>, files: Vec<PathBuf>) {
        warn!(module = MODULE, summary, detail, ?pids, "infostealer behaviour detected");
        let trigger = pids.first().copied();
        let enforce = self.enforcing();

        // Only the protected user's own processes are ever stopped: another
        // account's (or root's) process opening these files is reported -
        // and, in prevention mode, refused - but never killed by this module.
        let mut unique: Vec<i32> = Vec::new();
        for pid in pids {
            let owner = std::fs::metadata(format!("/proc/{pid}")).map(|m| m.uid()).ok();
            if pid > 1 && pid != self.own_pid && owner == Some(self.target_uid) && !unique.contains(&pid) {
                unique.push(pid);
            }
        }

        let mut to_quarantine = Vec::new();
        let mut frozen = Vec::new();
        if enforce {
            let now = Instant::now();
            for &pid in &unique {
                // `/proc/<pid>/exe` needs ptrace-level access (CAP_SYS_PTRACE,
                // granted by the unit); `cmdline` is world-readable, so an
                // interpreter's script is still found through argv[0].
                let candidate = match procinfo::exe_of(pid) {
                    Some(exe) => {
                        let name = exe.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
                        if catalog::is_interpreter(&name) { procinfo::script_of(pid) } else { Some(exe) }
                    }
                    None => {
                        let argv0 = procinfo::cmdline_of(pid).into_iter().next().unwrap_or_default();
                        let name = Path::new(&argv0).file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
                        if catalog::is_interpreter(&name) { procinfo::script_of(pid) } else { None }
                    }
                };
                if let Some(c) = candidate {
                    if procinfo::is_user_writable_location(&c, &self.home) && !to_quarantine.contains(&c) {
                        to_quarantine.push(c);
                    }
                }
                self.blocked.insert(pid, now);
                // The whole process group is only blocked when it is the
                // stealer's own job (its leader is the job driver being
                // stopped): a group shared with unrelated processes - one
                // started without job control - must not have every one of
                // them refused access for the next two minutes (found by
                // the end-to-end suite).
                if let Some(pgid) = procinfo::pgid_of(pid) {
                    if job_leader_to_kill(pgid, &self.home, self.target_uid).is_some() {
                        self.blocked.insert(pgid, now);
                    }
                }
                frozen.push(warden_common::process::freeze(pid));
            }
        }

        let _ = self.jobs.send(ResponseJob { severity, summary, detail, trigger, frozen, to_quarantine, files, enforce });
    }

    /// One open of a watched credential file. Returns what to answer the
    /// kernel when it is a permission event (ignored otherwise).
    fn handle_open(&mut self, pid: i32, path: PathBuf) -> Decision {
        if pid == self.own_pid || pid <= 0 {
            return Decision::Allow;
        }
        let deny_if_enforcing = if self.enforcing() && self.permission { Decision::Deny } else { Decision::Allow };

        let is_decoy = self.decoys.contains(&path);
        let store_idx = catalog::classify(&self.dirs, &path);
        if !is_decoy && store_idx.is_none() {
            return Decision::Allow;
        }
        let pgid = procinfo::pgid_of(pid).unwrap_or(pid);
        if self.is_blocked(pid, pgid) {
            debug!(pid, path = %path.display(), "credential store open by an already-flagged job");
            return deny_if_enforcing;
        }

        if is_decoy {
            if warden_common::exceptions::is_exempt_pid(pid) {
                return Decision::Allow;
            }
            let exe = procinfo::exe_of(pid);
            let summary = format!("infostealer decoy opened: {} by {} (pid {pid})", path.display(), exe.as_deref().map(|p| p.display().to_string()).unwrap_or_else(|| "<exited>".into()));
            let mut pids = vec![pid];
            pids.extend(job_leader_to_kill(pgid, &self.home, self.target_uid));
            let blocked_note = if deny_if_enforcing == Decision::Deny { "; the open was refused" } else { "" };
            self.act(
                Severity::Critical,
                summary,
                format!("a decoy wallet nothing legitimate on this machine knows about was opened - credential theft in progress{blocked_note}"),
                pids,
                vec![path],
            );
            return deny_if_enforcing;
        }

        let Some(store_idx) = store_idx else { return Decision::Allow };
        let exe = procinfo::exe_of(pid);
        if self.is_trusted(pid, exe.as_deref(), Some(&self.catalog[store_idx])) {
            return Decision::Allow;
        }
        let store_id = self.catalog[store_idx].id;
        debug!(pid, store = store_id, category = self.catalog[store_idx].category.label(), path = %path.display(), exe = ?exe, "untrusted process opened a credential store");

        match self.scorer.observe(Instant::now(), pgid, pid, store_id, path) {
            Verdict::Alert { scope, mut pids, stores, files } => {
                let scope_text = match scope {
                    Scope::ProcessGroup(g) => {
                        pids.extend(job_leader_to_kill(g, &self.home, self.target_uid));
                        format!("one job (process group {g})")
                    }
                    Scope::Global => "several unrelated processes".to_string(),
                };
                let severity = if stores.len() >= 5 { Severity::Critical } else { Severity::High };
                let who = exe.as_deref().map(|p| p.display().to_string()).unwrap_or_else(|| "<exited>".into());
                let summary = format!("possible infostealer: {} credential stores read by {scope_text} (last: {who}, pid {pid})", stores.len());
                let shown: Vec<String> = files.iter().take(10).map(|f| f.display().to_string()).collect();
                let blocked_note = if deny_if_enforcing == Decision::Deny { "; the open that crossed the threshold was refused" } else { "" };
                let detail = format!("stores: {}; files: {}{blocked_note}", stores.join(", "), shown.join(", "));
                // The triggering pid first: it is reported as the trigger.
                pids.retain(|p| *p != pid);
                pids.insert(0, pid);
                self.act(severity, summary, detail, pids, files);
                deny_if_enforcing
            }
            Verdict::Clean => Decision::Allow,
        }
    }

    /// One keyring read reported by the desktop helper (Secret Service /
    /// KWallet over D-Bus). The report is untrusted input (the helper runs
    /// as the desktop user): only PIDs owned by that user are considered,
    /// and everything else about them is re-read here from /proc.
    fn handle_secret(&mut self, access: SecretAccess) {
        let owner = std::fs::metadata(format!("/proc/{}", access.pid)).map(|m| m.uid()).ok();
        if access.pid <= 1 || owner != Some(self.target_uid) {
            debug!(?access, ?owner, "keyring report ignored (process gone or not owned by the protected user)");
            return;
        }
        let pid = access.pid;
        let exe = procinfo::exe_of(pid);
        let pgid = procinfo::pgid_of(pid).unwrap_or(pid);
        match access.kind {
            SecretKind::BrowserKey => {
                let app = access.app.clone().unwrap_or_else(|| "chrome".to_string());
                let store_idx = self.catalog.iter().position(|s| s.id == app).or_else(|| self.catalog.iter().position(|s| s.id == "chrome"));
                if self.is_trusted(pid, exe.as_deref(), store_idx.map(|i| &self.catalog[i])) {
                    return;
                }
                if self.is_blocked(pid, pgid) {
                    return;
                }
                let who = exe.as_deref().map(|p| p.display().to_string()).unwrap_or_else(|| "<unknown>".into());
                let summary = format!("browser master key requested from the desktop keyring: {app} key, by {who} (pid {pid})");
                let detail = format!("{app}'s \"Safe Storage\" key decrypts its saved passwords and cookies; nothing but {app} itself needs it ({} over D-Bus)", access.method);
                let mut pids = vec![pid];
                pids.extend(job_leader_to_kill(pgid, &self.home, self.target_uid));
                self.act(Severity::High, summary, detail, pids, Vec::new());
            }
            SecretKind::Generic => {
                // Generic keyring reads are what the API is for: only an
                // interpreter or a program outside the system locations
                // counts, as one more distinct store in the score.
                let system_program = exe.as_deref().is_some_and(|e| catalog::is_trusted_location(e) && !e.file_name().and_then(|n| n.to_str()).is_some_and(catalog::is_interpreter));
                if system_program || warden_common::exceptions::is_exempt_pid(pid) || self.is_blocked(pid, pgid) {
                    return;
                }
                let marker = PathBuf::from(format!("keyring:{}", access.method));
                if let Verdict::Alert { mut pids, stores, .. } = self.scorer.observe(Instant::now(), pgid, pid, catalog::KEYRING_API_STORE_ID, marker) {
                    pids.extend(job_leader_to_kill(pgid, &self.home, self.target_uid));
                    let who = exe.as_deref().map(|p| p.display().to_string()).unwrap_or_else(|| "<unknown>".into());
                    let summary = format!("possible infostealer: {} credential stores read, including the desktop keyring (last: {who}, pid {pid})", stores.len());
                    self.act(Severity::High, summary, format!("stores: {}", stores.join(", ")), pids, Vec::new());
                }
            }
        }
    }
}

/// See `warden_common::process::is_killable_job_driver`.
fn job_leader_to_kill(pgid: i32, home: &Path, owner_uid: u32) -> Option<i32> {
    warden_common::process::is_killable_job_driver(pgid, home, owner_uid).then_some(pgid)
}

/// `kernel.yama.ptrace_scope = 0` lets any process attach to the user's
/// browser and read decrypted secrets straight out of its memory, without
/// opening a single watched file. With `harden` (enforce mode +
/// `harden_ptrace`) it is raised to 1 - only a parent may then attach;
/// otherwise it is reported once.
fn ptrace_posture(event_tx: &tokio::sync::mpsc::UnboundedSender<DetectionEvent>, harden: bool) {
    const PATH: &str = "/proc/sys/kernel/yama/ptrace_scope";
    let Ok(v) = std::fs::read_to_string(PATH) else { return };
    if v.trim() != "0" {
        return;
    }
    if harden {
        match std::fs::write(PATH, "1") {
            Ok(()) => {
                info!("raised kernel.yama.ptrace_scope from 0 to 1 (other processes can no longer read the browser's memory)");
                let _ = event_tx.send(DetectionEvent::new(
                    MODULE,
                    Severity::Low,
                    "system hardened: kernel.yama.ptrace_scope raised from 0 to 1",
                    "in-memory credential theft (attaching to the browser) is now refused to non-parent processes; set infostealer.harden_ptrace = false to keep 0",
                ));
                return;
            }
            Err(e) => warn!(error = %e, "could not raise kernel.yama.ptrace_scope"),
        }
    }
    warn!("kernel.yama.ptrace_scope = 0: any process can read other processes' memory (browser secrets included) - set it to 1 or higher");
    let _ = event_tx.send(DetectionEvent::new(
        MODULE,
        Severity::Low,
        "weak system posture: kernel.yama.ptrace_scope = 0",
        "any process of the same user can attach to the browser and read decrypted credentials from memory; set kernel.yama.ptrace_scope=1 (sysctl)",
    ));
}

/// Permission-class group (prevention) when asked for and supported,
/// notification-only otherwise. Returns the group and whether it is a
/// permission group.
fn init_group(want_permission: bool) -> Result<(Fanotify, bool)> {
    let common = InitFlags::FAN_CLOEXEC | InitFlags::FAN_NONBLOCK;
    let event_flags = EventFFlags::O_RDONLY | EventFFlags::O_LARGEFILE;
    if want_permission {
        match Fanotify::init(InitFlags::FAN_CLASS_CONTENT | common, event_flags) {
            Ok(g) => return Ok((g, true)),
            Err(e) => warn!(error = %e, "fanotify permission events unavailable - infostealer protection falls back to detect-and-kill"),
        }
    }
    let g = Fanotify::init(InitFlags::FAN_CLASS_NOTIF | common, event_flags).context("fanotify_init failed (need CAP_SYS_ADMIN, i.e. run as root)")?;
    Ok((g, false))
}

#[allow(clippy::too_many_arguments)]
pub fn run(
    cfg: InfostealerConfig,
    home: &Path,
    mode: Mode,
    target_uid: u32,
    target_gid: u32,
    event_tx: tokio::sync::mpsc::UnboundedSender<DetectionEvent>,
    ready_tx: tokio::sync::oneshot::Sender<std::result::Result<(), String>>,
    heartbeat: Heartbeat,
    secrets: Option<SecretSource>,
) -> Result<()> {
    let init = || -> Result<(Fanotify, bool, Quarantine, PathBuf)> {
        let home = home.canonicalize().with_context(|| format!("resolving home {}", home.display()))?;
        let (group, permission) = init_group(mode == Mode::Enforce && cfg.prevention)?;
        let quarantine = Quarantine::new(Path::new("/var/lib/warden/quarantine"))?;
        Ok((group, permission, quarantine, home))
    };
    let (group, permission, quarantine, home) = match init() {
        Ok(v) => v,
        Err(e) => {
            let _ = ready_tx.send(Err(e.to_string()));
            return Err(e);
        }
    };

    let (jobs_tx, jobs_rx) = std::sync::mpsc::channel::<ResponseJob>();
    let responder = Responder { quarantine, event_tx: event_tx.clone() };
    if let Err(e) = std::thread::Builder::new().name("warden-stealer-rsp".into()).spawn(move || {
        for job in jobs_rx {
            responder.respond(job);
        }
    }) {
        let _ = ready_tx.send(Err(e.to_string()));
        return Err(e).context("spawning the infostealer responder thread");
    }

    let decoys = if cfg.decoys { decoys::provision(&home, target_uid, target_gid) } else { HashSet::new() };
    let mut m = Monitor {
        mode,
        permission,
        home,
        target_uid,
        catalog: catalog::default_catalog(),
        dirs: HashMap::new(),
        notify_marked: HashSet::new(),
        perm_marked_files: HashSet::new(),
        perm_marked_dirs: HashSet::new(),
        decoys,
        scorer: Scorer::new(Duration::from_secs(cfg.window_secs.max(1)), cfg.group_store_threshold, cfg.global_store_threshold),
        blocked: HashMap::new(),
        jobs: jobs_tx,
        own_pid: std::process::id() as i32,
    };
    m.refresh_marks(&group);

    let _ = ready_tx.send(Ok(()));
    info!(
        ?mode,
        prevention = m.permission,
        store_dirs = m.notify_marked.len() + m.perm_marked_dirs.len(),
        protected_files = m.perm_marked_files.len(),
        decoys = m.decoys.len(),
        keyring_sensor = secrets.is_some(),
        "infostealer monitor loop started"
    );
    ptrace_posture(&event_tx, mode == Mode::Enforce && cfg.harden_ptrace);

    let mut last_rescan = Instant::now();
    const MAX_CONSECUTIVE_READ_FAILURES: u32 = 20;
    let mut consecutive_failures = 0u32;

    loop {
        heartbeat.beat();
        if last_rescan.elapsed() >= RESCAN_INTERVAL {
            m.refresh_marks(&group);
            m.scorer.prune(Instant::now());
            last_rescan = Instant::now();
        }

        let (group_ready, secrets_ready) = {
            let mut fds = vec![PollFd::new(group.as_fd(), PollFlags::POLLIN)];
            if let Some(s) = &secrets {
                fds.push(PollFd::new(s.wake.as_fd(), PollFlags::POLLIN));
            }
            match nix::poll::poll(&mut fds, warden_common::health::poll_timeout()) {
                Ok(0) | Err(nix::errno::Errno::EINTR) => (false, false),
                Ok(_) => {
                    let ready = |f: &PollFd| f.revents().is_some_and(|r| r.intersects(PollFlags::POLLIN | PollFlags::POLLERR | PollFlags::POLLHUP));
                    (ready(&fds[0]), fds.get(1).is_some_and(ready))
                }
                Err(e) => {
                    warn!(error = %e, "poll failed");
                    (false, false)
                }
            }
        };

        if secrets_ready {
            if let Some(s) = &secrets {
                for access in s.drain() {
                    m.handle_secret(access);
                }
            }
        }
        if !group_ready {
            continue;
        }

        let events = match group.read_events() {
            Ok(ev) => {
                consecutive_failures = 0;
                ev
            }
            Err(nix::errno::Errno::EAGAIN) => continue,
            Err(e) => {
                consecutive_failures += 1;
                if consecutive_failures >= MAX_CONSECUTIVE_READ_FAILURES {
                    return Err(e).context(format!("fanotify read_events failed {consecutive_failures} times in a row, giving up"));
                }
                warn!(error = %e, consecutive_failures, "fanotify read_events failed, retrying");
                std::thread::sleep(Duration::from_millis(200 * consecutive_failures.min(10) as u64));
                continue;
            }
        };

        for event in events {
            let pid = event.pid();
            let Some(fd) = event.fd() else {
                warn!("fanotify event queue overflowed; some credential-store opens were not observed");
                continue;
            };
            let is_permission = event.mask().contains(MaskFlags::FAN_OPEN_PERM);
            let path = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok();

            let decision = match path {
                Some(path) if is_permission || !m.covered_by_permission(&path) => m.handle_open(pid, path),
                _ => Decision::Allow,
            };

            if is_permission {
                // Every permission event MUST be answered (the opener waits
                // until it is); an unreadable path or any doubt means Allow.
                let response = if decision == Decision::Deny { Response::FAN_DENY } else { Response::FAN_ALLOW };
                if let Err(e) = group.write_response(FanotifyResponse::new(fd, response)) {
                    warn!(error = %e, "failed to answer a fanotify permission event");
                }
            }
        }
    }
}
