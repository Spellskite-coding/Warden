use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify, WatchDescriptor};
use tracing::{info, warn};
use warden_common::event::{DetectionEvent, Mode};
use warden_common::health::Heartbeat;
use warden_common::quarantine::Quarantine;
use warden_common::response;

use crate::diff;
use crate::heuristics;
use crate::targets::{self, DirWatch, Rule, TargetKind};

const MODULE: &str = "persistence";

/// Every watch uses the same mask: `inotify_add_watch` on a path that is
/// already watched *replaces* that watch's mask, and one directory can be
/// both a target (its children are diffed) and the nearest existing
/// ancestor of a not-yet-existing target (its new subdirectories matter).
fn watch_flags() -> AddWatchFlags {
    AddWatchFlags::IN_CREATE
        | AddWatchFlags::IN_MODIFY
        | AddWatchFlags::IN_CLOSE_WRITE
        | AddWatchFlags::IN_MOVED_TO
        | AddWatchFlags::IN_DELETE_SELF
        | AddWatchFlags::IN_MOVE_SELF
}

#[derive(Default)]
struct Entry {
    /// Set when this watch is a target directory whose children are diffed.
    target: Option<DirWatch>,
    /// Set when this watch is the nearest existing ancestor of at least one
    /// target that does not exist yet.
    ancestor: bool,
}

/// Everything the loop needs, so the helpers below don't take ten
/// parameters each.
struct Watcher {
    inotify: Inotify,
    entries: HashMap<WatchDescriptor, Entry>,
    /// Targets whose directory does not exist (yet). A review found these
    /// used to be silently dropped at startup: `~/.config/autostart` and
    /// `~/.config/systemd/user` don't exist on many fresh desktops, and
    /// malware creating one of them and dropping an entry inside was never
    /// seen at all.
    pending: Vec<DirWatch>,
    baseline: HashMap<PathBuf, Vec<String>>,
    quarantine: Quarantine,
    mode: Mode,
    event_tx: tokio::sync::mpsc::UnboundedSender<DetectionEvent>,
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

fn nearest_existing_ancestor(dir: &Path) -> Option<PathBuf> {
    let mut cur = dir.parent();
    while let Some(p) = cur {
        if is_real_dir(p) {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

impl Watcher {
    fn add(&mut self, dir: &Path) -> Option<WatchDescriptor> {
        match self.inotify.add_watch(dir, watch_flags()) {
            Ok(wd) => Some(wd),
            Err(e) => {
                warn!(dir = %dir.display(), error = %e, "failed to add inotify watch");
                None
            }
        }
    }

    /// Starts watching a target directory that exists. Returns whether it
    /// is now being watched.
    fn activate(&mut self, dw: DirWatch) -> bool {
        let Some(wd) = self.add(&dw.dir) else { return false };
        info!(dir = %dw.dir.display(), rules = dw.rules.len(), "watching");
        let has_dropin_rule = dw.rules.iter().any(|r| r.kind == TargetKind::DropinOverrideDir);
        let dir = dw.dir.clone();
        self.entries.entry(wd).or_default().target = Some(dw);
        // Already-existing `*.d` override directories under a systemd unit
        // directory get their own watch, so a new `override.conf` dropped
        // into an EXISTING drop-in directory (redefining a unit's
        // ExecStart) is seen too - previously only the appearance of a
        // brand new `*.d` directory was.
        if has_dropin_rule {
            for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let path = entry.path();
                if path.extension() == Some(OsStr::new("d")) && is_real_dir(&path) {
                    self.watch_dropin_contents(&path);
                }
            }
        }
        true
    }

    fn watch_dropin_contents(&mut self, dropin_dir: &Path) {
        let already = self.entries.values().any(|e| e.target.as_ref().is_some_and(|t| t.dir == dropin_dir));
        if !already {
            self.activate(DirWatch { dir: dropin_dir.to_path_buf(), rules: vec![targets::dropin_conf_rule()] });
            self.snapshot_dir(dropin_dir);
        }
    }

    /// Records the current content of every matching file directly in
    /// `dir` as known-good baseline.
    fn snapshot_dir(&mut self, dir: &Path) {
        let Some(dw) = self.entries.values().filter_map(|e| e.target.as_ref()).find(|t| t.dir == dir).cloned() else { return };
        for entry in std::fs::read_dir(&dw.dir).into_iter().flatten().flatten() {
            let name = entry.file_name();
            if dw.matching_rule(&name).is_some_and(|r| r.kind != TargetKind::DropinOverrideDir) {
                let path = dw.dir.join(&name);
                if let Some(lines) = diff::read_lines(&path) {
                    self.baseline.insert(path, lines);
                }
            }
        }
    }

    /// Re-evaluates every pending target: activates (and immediately
    /// inspects the contents of) any whose directory now exists, and moves
    /// the ancestor watch of the others as deep as currently possible.
    fn refresh_pending(&mut self) {
        let pending = std::mem::take(&mut self.pending);
        for dw in pending {
            if is_real_dir(&dw.dir) {
                let dir = dw.dir.clone();
                if self.activate(dw.clone()) {
                    // Anything created between the directory appearing and
                    // this watch being added would otherwise never produce
                    // an event: inspect what is already inside, as new.
                    self.inspect_existing_contents(&dir);
                    continue;
                }
            }
            if let Some(anc) = nearest_existing_ancestor(&dw.dir) {
                if let Some(wd) = self.add(&anc) {
                    self.entries.entry(wd).or_default().ancestor = true;
                }
            }
            self.pending.push(dw);
        }
    }

    fn inspect_existing_contents(&mut self, dir: &Path) {
        let Some(dw) = self.entries.values().filter_map(|e| e.target.as_ref()).find(|t| t.dir == dir).cloned() else { return };
        for entry in std::fs::read_dir(&dw.dir).into_iter().flatten().flatten() {
            let name = entry.file_name();
            if let Some(rule) = dw.matching_rule(&name).cloned() {
                self.handle_path(&dw, &rule, &dw.dir.join(&name), &mut HashSet::new());
            }
        }
    }

    /// A watched target directory was deleted or moved away: forget the
    /// watch and put the target back in the pending list, so a recreated
    /// directory is picked up again.
    fn deactivate(&mut self, wd: WatchDescriptor) {
        if let Some(entry) = self.entries.remove(&wd) {
            if let Some(dw) = entry.target {
                if targets::is_dropin_contents_watch(&dw) {
                    return; // recreated drop-in dirs are rediscovered by their parent
                }
                warn!(dir = %dw.dir.display(), "watched directory disappeared, waiting for it to come back");
                self.pending.push(dw);
            }
        }
        self.refresh_pending();
    }

    /// Kernel queue overflowed: some events were lost, so re-inspect every
    /// watched directory against the baseline instead of trusting that
    /// nothing changed in the gap.
    fn rescan_everything(&mut self) {
        warn!("inotify queue overflowed - rescanning every watched directory");
        let targets: Vec<DirWatch> = self.entries.values().filter_map(|e| e.target.clone()).collect();
        for dw in targets {
            for entry in std::fs::read_dir(&dw.dir).into_iter().flatten().flatten() {
                let name = entry.file_name();
                if let Some(rule) = dw.matching_rule(&name).cloned() {
                    self.handle_path(&dw, &rule, &dw.dir.join(&name), &mut HashSet::new());
                }
            }
        }
        self.refresh_pending();
    }

    fn send(&self, evt: DetectionEvent) {
        let _ = self.event_tx.send(evt);
    }

    fn handle_path(&mut self, _dw: &DirWatch, rule: &Rule, full_path: &Path, seen_this_batch: &mut HashSet<PathBuf>) {
        let meta = std::fs::symlink_metadata(full_path).ok();

        if rule.kind == TargetKind::DropinOverrideDir {
            if meta.as_ref().is_some_and(|m| m.is_dir()) && seen_this_batch.insert(full_path.to_path_buf()) {
                let summary = format!("new {} appeared: {}", rule.label, full_path.display());
                let base_detail = "a new *.d override directory next to an existing unit can silently redefine its ExecStart - review its contents";

                // Report-only unconditionally (a directory, and possibly a
                // legitimate `systemctl edit`); the exception/package
                // manager cases are annotated, never silently swallowed.
                let evt = if warden_common::exceptions::is_exempt(full_path) {
                    DetectionEvent::new(MODULE, rule.base_severity, &summary, format!("{base_detail} (exempted path)"))
                } else if warden_common::package_manager::is_active() {
                    DetectionEvent::new(MODULE, rule.base_severity, &summary, format!("{base_detail} (package manager active, likely legitimate)"))
                } else {
                    warn!(module = MODULE, path = %full_path.display(), "systemd drop-in override directory appeared (report-only)");
                    DetectionEvent::new(MODULE, rule.base_severity, &summary, base_detail)
                };
                self.send(evt);
                // Its future contents matter as much as its appearance.
                self.watch_dropin_contents(full_path);
                self.inspect_existing_contents(full_path);
            }
            return;
        }

        // Only regular files are diffed. `symlink_metadata`, not `is_dir()`
        // (which follows symlinks); FIFOs, sockets and symlinks are
        // refused by `read_lines` itself.
        if meta.as_ref().is_some_and(|m| m.is_dir()) {
            return;
        }
        if !seen_this_batch.insert(full_path.to_path_buf()) {
            return;
        }

        let old_lines = self.baseline.get(full_path).cloned().unwrap_or_default();
        let is_new_file = !self.baseline.contains_key(full_path);

        let Some(new_lines) = diff::read_lines(full_path) else {
            // Vanished again, unreadable, not a regular file, a symlink,
            // or over the size cap. A symlink or FIFO dropped into a unit
            // directory is itself worth reporting.
            if let Some(m) = meta {
                let ft = m.file_type();
                if !ft.is_file() && !ft.is_dir() {
                    let summary = format!("unexpected non-regular file in {} location: {}", rule.label, full_path.display());
                    self.send(DetectionEvent::new(MODULE, rule.base_severity, summary, "symlink, FIFO, socket or device where a regular configuration file is expected - not followed or read; review manually"));
                }
            }
            return;
        };

        let added = diff::added_lines(&old_lines, &new_lines);

        // An empty first sighting is not committed to the baseline (see the
        // original reasoning: `printf > f` fires IN_CREATE before content
        // lands, and committing empty would make the real write look like
        // an edit, skipping Enforce-mode quarantine).
        if !new_lines.is_empty() || !is_new_file {
            self.baseline.insert(full_path.to_path_buf(), new_lines);
        }

        if added.is_empty() {
            return;
        }

        let (severity, mut reasons) =
            heuristics::score_added_lines(&added).map(|(s, r)| (s.max(rule.base_severity), r)).unwrap_or((rule.base_severity, Vec::new()));

        let summary = if is_new_file { format!("new {} appeared: {}", rule.label, full_path.display()) } else { format!("{} changed: {}", rule.label, full_path.display()) };

        if reasons.is_empty() {
            reasons.push(format!("{} new line(s) added, no specific pattern matched - review recommended", added.len()));
        }
        let detail = reasons.join("; ");

        let evt = if rule.kind == TargetKind::UnitDir && is_new_file && warden_common::exceptions::is_exempt(full_path) {
            info!(module = MODULE, path = %full_path.display(), "path is in the exceptions list, leaving file untouched");
            DetectionEvent::new(MODULE, severity, &summary, format!("{detail} (exempted: file left untouched)"))
        } else if rule.kind == TargetKind::UnitDir && is_new_file && warden_common::package_manager::is_active() {
            // A trusted installer legitimately drops cron jobs, sudoers
            // grants, units and autostart entries; only this new-file
            // quarantine is suppressed while one runs.
            info!(module = MODULE, path = %full_path.display(), "package manager active, leaving file untouched");
            DetectionEvent::new(MODULE, severity, &summary, format!("{detail} (package manager active: file left untouched, review recommended)"))
        } else if rule.kind == TargetKind::UnitDir && is_new_file {
            let evt = response::handle_file_only_detection(self.mode, MODULE, severity, &summary, &detail, full_path, &self.quarantine);
            if evt.action_taken {
                self.baseline.remove(full_path);
            }
            evt
        } else {
            warn!(module = MODULE, path = %full_path.display(), severity = %severity, detail = %detail, "persistence change observed (report-only)");
            DetectionEvent::new(MODULE, severity, &summary, &detail)
        };
        self.send(evt);
    }
}

/// inotify read/dispatch loop - see `warden_ransomware::fanotify_monitor::run`
/// for the readiness-gating and retry-backoff pattern this mirrors. Meant
/// to run on a dedicated blocking thread.
pub fn run(
    home: PathBuf,
    target_user: String,
    mode: Mode,
    event_tx: tokio::sync::mpsc::UnboundedSender<DetectionEvent>,
    ready_tx: tokio::sync::oneshot::Sender<std::result::Result<(), String>>,
    heartbeat: Heartbeat,
) -> Result<()> {
    let candidates = targets::default_dir_watches(&home, &target_user);

    let inotify = match Inotify::init(InitFlags::IN_CLOEXEC | InitFlags::IN_NONBLOCK).context("inotify_init failed") {
        Ok(i) => i,
        Err(e) => {
            let _ = ready_tx.send(Err(e.to_string()));
            return Err(e);
        }
    };
    let quarantine = match Quarantine::new(Path::new("/var/lib/warden/quarantine")).context("initializing quarantine") {
        Ok(q) => q,
        Err(e) => {
            let _ = ready_tx.send(Err(e.to_string()));
            return Err(e);
        }
    };

    let mut w = Watcher { inotify, entries: HashMap::new(), pending: Vec::new(), baseline: HashMap::new(), quarantine, mode, event_tx };

    for dw in candidates {
        if is_real_dir(&dw.dir) {
            let dir = dw.dir.clone();
            if w.activate(dw) {
                w.snapshot_dir(&dir);
            }
        } else {
            w.pending.push(dw);
        }
    }
    w.refresh_pending();

    if w.entries.is_empty() {
        let e = anyhow::anyhow!("failed to establish any inotify watch (all candidate directories rejected)");
        let _ = ready_tx.send(Err(e.to_string()));
        return Err(e);
    }

    let _ = ready_tx.send(Ok(()));
    info!(?mode, watched_dirs = w.entries.len(), pending_dirs = w.pending.len(), baseline_files = w.baseline.len(), "persistence monitor loop started");

    const MAX_CONSECUTIVE_READ_FAILURES: u32 = 20;
    let mut consecutive_failures = 0u32;

    loop {
        heartbeat.beat();
        match warden_common::health::wait_readable(w.inotify.as_fd()) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => warn!(error = %e, "poll on inotify fd failed"),
        }
        let events = match w.inotify.read_events() {
            Ok(ev) => {
                consecutive_failures = 0;
                ev
            }
            Err(nix::errno::Errno::EAGAIN) => continue,
            Err(e) => {
                consecutive_failures += 1;
                if consecutive_failures >= MAX_CONSECUTIVE_READ_FAILURES {
                    return Err(e).context(format!("inotify read_events failed {consecutive_failures} times in a row, giving up"));
                }
                warn!(error = %e, consecutive_failures, "inotify read_events failed, retrying");
                std::thread::sleep(std::time::Duration::from_millis(200 * consecutive_failures.min(10) as u64));
                continue;
            }
        };

        let mut seen_this_batch = HashSet::new();
        let mut needs_pending_refresh = false;

        for event in events {
            if event.mask.contains(AddWatchFlags::IN_Q_OVERFLOW) {
                w.rescan_everything();
                continue;
            }
            if event.mask.intersects(AddWatchFlags::IN_IGNORED | AddWatchFlags::IN_DELETE_SELF | AddWatchFlags::IN_MOVE_SELF) {
                if event.mask.contains(AddWatchFlags::IN_IGNORED) {
                    w.deactivate(event.wd);
                }
                continue;
            }
            let Some(entry) = w.entries.get(&event.wd) else { continue };
            let Some(name) = event.name.as_ref() else { continue };

            if entry.ancestor && event.mask.contains(AddWatchFlags::IN_ISDIR) && event.mask.intersects(AddWatchFlags::IN_CREATE | AddWatchFlags::IN_MOVED_TO) {
                needs_pending_refresh = true;
            }

            let Some(dw) = entry.target.clone() else { continue };
            let Some(rule) = dw.matching_rule(name.as_ref()).cloned() else { continue };
            let full_path = dw.dir.join(name);
            w.handle_path(&dw, &rule, &full_path, &mut seen_this_batch);
        }

        if needs_pending_refresh {
            w.refresh_pending();
        }
    }
}
