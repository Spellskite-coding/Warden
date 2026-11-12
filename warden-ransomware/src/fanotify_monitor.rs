use std::collections::HashSet;
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use nix::sys::fanotify::{EventFFlags, Fanotify, InitFlags, MarkFlags, MaskFlags};
use tracing::{debug, info, warn};
use warden_common::event::{Mode, Severity};
use warden_common::quarantine::Quarantine;
use warden_common::response;

use crate::baseline;
use crate::config::RansomwareConfig;
use crate::container_formats::is_known_container_format;
use crate::detector::{Detector, Verdict};
use crate::entropy::shannon_entropy;
use crate::honeypot;
use crate::trust::TrustStore;

const MODULE: &str = "ransomware";

// FAN_CLOSE_WRITE only - confirmed via live testing on a real kernel that
// OR'ing in FAN_MODIFY (as this used to) breaks event delivery entirely:
// the fanotify_mark() call succeeds with no error, but zero events ever
// arrive on the group afterward. warden-yara's fanotify listener, in the
// same process, uses FAN_CLOSE_WRITE alone and reliably receives events -
// that comparison is what isolated this. CLOSE_WRITE is also the more
// correct choice on its own merits: it fires once content is finalized,
// so entropy sampling never sees a partial in-progress write the way
// MODIFY (which can fire mid-write) could.
const WATCHED_EVENTS: MaskFlags = MaskFlags::FAN_CLOSE_WRITE;

/// One-time setup: initialize the fanotify group, mark the filesystem(s)
/// backing the watched directories, and seed the plaintext-directory
/// baseline.
///
/// Unlike a server where the watched data lives on its own dedicated mount,
/// a workstation's `$HOME` almost always sits on the same root filesystem
/// as the rest of the OS. `FAN_MARK_FILESYSTEM` marks the *entire*
/// filesystem a given path belongs to, so marking e.g. `~/Documents` this
/// way on a single-partition system means the kernel will report events for
/// all of `/` - not just the user's data. Rather than lose the ability to
/// watch recursively (the only alternative, per-directory marks, cannot
/// see into newly created subdirectories without separately tracking every
/// `mkdir`), we accept the wider kernel-side scope and filter in
/// `is_under_watch_dirs` before doing any expensive work (reading the file,
/// computing entropy) on an event outside the directories we actually
/// care about.
fn init(cfg: &RansomwareConfig) -> Result<(Fanotify, Detector, Arc<Quarantine>)> {
    let group = Fanotify::init(
        InitFlags::FAN_CLASS_NOTIF | InitFlags::FAN_CLOEXEC | InitFlags::FAN_UNLIMITED_QUEUE,
        EventFFlags::O_RDONLY,
    )
    .context("fanotify_init failed (need CAP_SYS_ADMIN, i.e. run as root)")?;

    let mut marked_devices: HashSet<u64> = HashSet::new();
    for dir in &cfg.watch_dirs {
        let handle = std::fs::File::open(dir).with_context(|| format!("opening watch dir {}", dir.display()))?;
        let dev = handle.metadata().map(|m| m.dev()).unwrap_or(0);
        if !marked_devices.insert(dev) {
            debug!(dir = %dir.display(), "filesystem already marked via another watch dir, skipping duplicate mark");
            continue;
        }

        group
            .mark(MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_FILESYSTEM, WATCHED_EVENTS, &handle, None::<&Path>)
            .with_context(|| format!("fanotify_mark failed for {}", dir.display()))?;
        info!(dir = %dir.display(), "watching (filesystem-wide mark, filtered to configured directories)");
    }

    let mut detector = Detector::new(cfg);
    let quarantine = Arc::new(Quarantine::new(Path::new("/var/lib/warden/quarantine"))?);

    for dir in &cfg.watch_dirs {
        baseline::seed(&mut detector, dir, cfg.sample_bytes, cfg.entropy_threshold);
    }

    Ok((group, detector, quarantine))
}

fn is_under_watch_dirs(path: &Path, watch_dirs: &[PathBuf]) -> bool {
    watch_dirs.iter().any(|w| path.starts_with(w))
}

/// Number of spread-out sample points taken across the file - see
/// `sample_entropy_via_fd`'s doc comment for why sampling only the start
/// (the previous behavior) is bypassable.
const SAMPLE_POINTS: usize = 3;

/// Samples up to `max_bytes` total, split across `SAMPLE_POINTS` chunks
/// spread across the file (start, middle, end rather than just offset 0),
/// via a `dup(2)`'d copy of `fd` - the exact fd the kernel handed back
/// with the `FAN_CLOSE_WRITE` event - instead of reopening the file by
/// path afterward. Same TOCTOU reasoning as
/// `warden_yara::fanotify_monitor::read_via_fd`: reopening by path
/// between the event firing and the read would let an attacker with
/// write access to the watched directory swap the content (or replace it
/// with a symlink) before it gets scored.
///
/// Returns the HIGHEST entropy seen across the sampled chunks, not an
/// average and not just the first chunk, alongside the first (offset 0)
/// chunk's raw bytes for the caller's separate container-format magic-
/// byte sniff (always checked at the start of the file, regardless of
/// which sampled chunk had the highest entropy). A single sample from
/// offset 0 is trivially bypassed: ransomware that prefixes every
/// encrypted file with a small low-entropy header (or leaves the first
/// few KiB of the original plaintext in place before encrypting the
/// rest) reads as low-entropy on every single write, staying under
/// `entropy_threshold` on every sample - and worse, each such write then
/// calls `note_plaintext_activity`, actively poisoning the directory's
/// baseline in the ransomware's favor. Taking the max (not the average,
/// which the same attack would also defeat by diluting a genuinely
/// high-entropy region with enough low-entropy padding elsewhere) means
/// every sampled region has to be individually low-entropy for a write
/// to pass as plaintext - padding only one region no longer helps.
/// Returns `Ok(None)` for a file with nothing readable (e.g. empty).
/// What one write looks like, from the sampled chunks of the closed file.
struct Sample {
    /// Highest Shannon entropy over the sampled chunks.
    entropy: f64,
    /// Highest share of random-looking 256-byte sub-blocks over the chunks
    /// (see `entropy::random_block_fraction`).
    random_fraction: f64,
    first_chunk: Vec<u8>,
    last_chunk: Vec<u8>,
    /// The inode was born within `fresh_within` (statx birth time): a new
    /// file rather than a rewrite of an existing one. `false` when the
    /// filesystem doesn't report a birth time (the conservative answer).
    newly_created: bool,
}

impl Sample {
    /// Encrypted-looking: a chunk over the entropy threshold, or - for
    /// anything but machine code - enough random-looking sub-blocks to be
    /// intermittent encryption.
    fn looks_encrypted(&self, entropy_threshold: f64) -> bool {
        self.entropy >= entropy_threshold
            || (self.random_fraction >= crate::entropy::RANDOM_BLOCK_FRACTION_THRESHOLD && !crate::container_formats::is_code_object(&self.first_chunk))
    }
}

fn sample_entropy_via_fd(fd: BorrowedFd, max_bytes: usize, fresh_within: std::time::Duration) -> std::io::Result<Option<Sample>> {
    // SAFETY: see `warden_yara::fanotify_monitor::read_via_fd` - same
    // dup(2)-on-a-valid-fd precondition, same guarantee.
    let dup_fd = unsafe { libc::dup(fd.as_raw_fd()) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };
    let mut file = std::fs::File::from(owned);
    let meta = file.metadata()?;
    let file_size = meta.len();
    let newly_created = meta.created().ok().and_then(|born| std::time::SystemTime::now().duration_since(born).ok()).is_some_and(|age| age <= fresh_within);

    let chunk_bytes = (max_bytes / SAMPLE_POINTS).max(1) as u64;
    let last_start = file_size.saturating_sub(chunk_bytes);
    let mid_start = (file_size / 2).saturating_sub(chunk_bytes / 2).min(last_start);
    let offsets = [0u64, mid_start, last_start];

    let mut max_entropy: Option<f64> = None;
    let mut max_random = 0.0f64;
    let mut first_chunk: Option<Vec<u8>> = None;
    let mut last_chunk: Option<Vec<u8>> = None;
    let mut seen_offsets = HashSet::new();
    for &offset in &offsets {
        // A file smaller than one chunk produces the same offset (0) more
        // than once - skip the duplicate rather than re-scoring it.
        if !seen_offsets.insert(offset) {
            if offset == last_start && last_chunk.is_none() {
                last_chunk = first_chunk.clone();
            }
            continue;
        }
        file.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; chunk_bytes as usize];
        let n = file.read(&mut buf)?;
        if n == 0 {
            continue;
        }
        buf.truncate(n);
        let entropy = shannon_entropy(&buf);
        max_entropy = Some(max_entropy.map_or(entropy, |m: f64| m.max(entropy)));
        max_random = max_random.max(crate::entropy::random_block_fraction(&buf));
        if offset == last_start {
            last_chunk = Some(buf.clone());
        }
        if offset == 0 {
            first_chunk = Some(buf);
        }
    }

    Ok(max_entropy.map(|e| Sample {
        entropy: e,
        random_fraction: max_random,
        last_chunk: last_chunk.or_else(|| first_chunk.clone()).unwrap_or_default(),
        first_chunk: first_chunk.unwrap_or_default(),
        newly_created,
    }))
}

/// Who wrote recently: `(when, pid, ppid, pgid)`, captured at event time
/// while the writer (or its not-yet-reaped zombie) is still in `/proc`.
type RecentWriters = std::collections::VecDeque<(std::time::Instant, i32, i32, i32)>;

const MAX_RECENT_WRITERS: usize = 4096;

/// `(ppid, pgid)` of every writer in a freshly read batch of events,
/// captured *before* any per-event work (entropy sampling reads file
/// content): a short-lived child that wrote one file and exited is often
/// reaped by its parent within microseconds, and once it is gone from
/// `/proc` the script driving it can no longer be identified.
type EarlyIds = std::collections::HashMap<i32, (i32, i32)>;

fn capture_writer_ids(pids: impl Iterator<Item = i32>) -> EarlyIds {
    let mut ids = EarlyIds::new();
    for pid in pids {
        if pid > 0 && !ids.contains_key(&pid) {
            if let Some((ppid, pgid, _, _)) = warden_common::process::stat_ids(pid) {
                ids.insert(pid, (ppid, pgid));
            }
        }
    }
    ids
}

fn note_writer(writers: &mut RecentWriters, pid: i32, early: &EarlyIds, window: std::time::Duration) {
    let now = std::time::Instant::now();
    while writers.front().is_some_and(|(t, ..)| now.duration_since(*t) > window) || writers.len() >= MAX_RECENT_WRITERS {
        writers.pop_front();
    }
    let ids = early.get(&pid).copied().or_else(|| warden_common::process::stat_ids(pid).map(|(ppid, pgid, _, _)| (ppid, pgid)));
    if let Some((ppid, pgid)) = ids {
        writers.push_back((now, pid, ppid, pgid));
    }
}

/// Finishes a burst/honeypot response: in Enforce mode, also stops the
/// program *driving* the writes. A review of the response path found that
/// only the PID of the triggering write was ever killed - for ransomware
/// that encrypts one file per short-lived child (a shell loop over
/// `openssl enc`, `gpg -c`, ...) that PID has already exited, and the
/// script spawning the children kept going. The parents and process-group
/// leaders of recent writers are stopped when they are the job driver
/// (see `warden_common::process::is_killable_job_driver` for exactly which
/// processes qualify - never a terminal shell, a root process or an
/// installed application).
fn stop_job_drivers(mode: Mode, evt: &mut warden_common::event::DetectionEvent, writers: &RecentWriters, home: &Path, owner_uid: u32) {
    if mode != Mode::Enforce {
        return;
    }
    let mut candidates: Vec<i32> = Vec::new();
    for &(_, pid, ppid, pgid) in writers.iter().rev() {
        for c in [pid, ppid, pgid] {
            if !candidates.contains(&c) {
                candidates.push(c);
            }
        }
    }
    let mut stopped = 0usize;
    for c in candidates {
        if warden_common::process::is_killable_job_driver(c, home, owner_uid) && warden_common::process::stop_then_kill(c).is_ok() {
            stopped += 1;
        }
    }
    if stopped > 0 {
        evt.detail.push_str(&format!("; {stopped} driving process(es) stopped"));
        evt.action_taken = true;
    }
}

/// Blocking fanotify read/dispatch loop. Meant to run on a dedicated
/// (blocking) thread: `Fanotify::read_events` blocks the calling thread
/// until events are available.
///
/// `ready_tx` is signaled exactly once, right after initialization
/// succeeds or fails, so the caller can gate systemd `READY=1` (and thus
/// `Restart=on-failure` semantics) on monitoring having actually come up.
#[allow(clippy::too_many_arguments)]
pub fn run(
    cfg: RansomwareConfig,
    home: &Path,
    mode: Mode,
    target_uid: u32,
    target_gid: u32,
    event_tx: tokio::sync::mpsc::UnboundedSender<warden_common::event::DetectionEvent>,
    ready_tx: tokio::sync::oneshot::Sender<std::result::Result<(), String>>,
    heartbeat: warden_common::health::Heartbeat,
) -> Result<()> {
    let cfg = cfg.resolve_defaults(home);
    if cfg.watch_dirs.is_empty() {
        let e = anyhow::anyhow!("no watch directories resolved (none of the default $HOME subdirectories exist, and none were configured)");
        let _ = ready_tx.send(Err(e.to_string()));
        return Err(e);
    }

    let sample_bytes = cfg.sample_bytes;
    let watch_dirs = cfg.watch_dirs.clone();

    let honeypots = match honeypot::provision(&cfg.honeypots, target_uid, target_gid) {
        Ok(h) => h,
        Err(e) => {
            let _ = ready_tx.send(Err(e.to_string()));
            return Err(e);
        }
    };

    let (group, mut detector, quarantine) = match init(&cfg) {
        Ok(v) => {
            let _ = ready_tx.send(Ok(()));
            v
        }
        Err(e) => {
            let _ = ready_tx.send(Err(e.to_string()));
            return Err(e);
        }
    };

    let own_pid = std::process::id() as i32;
    let mut trust = TrustStore::new();
    let mut writers: RecentWriters = RecentWriters::new();
    let burst_window = std::time::Duration::from_secs(cfg.burst_window_secs);
    info!(?mode, watch_dirs = ?watch_dirs, "ransomware monitor loop started");

    const MAX_CONSECUTIVE_READ_FAILURES: u32 = 20;
    let mut consecutive_failures = 0u32;

    // `Detector::prune_expired` reclaims the per-PID/per-directory outer
    // map entries that `record_and_check` alone never removes (see its
    // doc comment - a real unbounded-memory finding on a long-lived
    // daemon). Throttled to at most once per burst window rather than run
    // on every event batch: a full sweep is O(tracked pids + dirs), and
    // this only needs to run often enough to bound worst-case growth, not
    // on every wakeup.
    let mut last_prune = std::time::Instant::now();
    let prune_interval = std::time::Duration::from_secs(cfg.burst_window_secs);

    loop {
        if last_prune.elapsed() >= prune_interval {
            detector.prune_expired(std::time::Instant::now());
            last_prune = std::time::Instant::now();
        }

        heartbeat.beat();
        match warden_common::health::wait_readable(group.as_fd()) {
            Ok(true) => {}
            Ok(false) => continue,
            Err(e) => warn!(error = %e, "poll on fanotify group failed"),
        }
        let events = match group.read_events() {
            Ok(ev) => {
                consecutive_failures = 0;
                ev
            }
            Err(e) => {
                consecutive_failures += 1;
                if consecutive_failures >= MAX_CONSECUTIVE_READ_FAILURES {
                    return Err(e).context(format!("fanotify read_events failed {consecutive_failures} times in a row, giving up"));
                }
                warn!(error = %e, consecutive_failures, "fanotify read_events failed, retrying");
                std::thread::sleep(std::time::Duration::from_millis(200 * consecutive_failures.min(10) as u64));
                continue;
            }
        };

        let early_ids = capture_writer_ids(events.iter().map(|e| e.pid()).filter(|p| *p != own_pid));

        for event in events {
            let pid = event.pid();
            if pid == own_pid || pid <= 0 {
                continue;
            }

            let Some(fd) = event.fd() else {
                warn!("fanotify event queue overflowed; some events were dropped");
                continue;
            };

            let path = std::fs::read_link(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&fd)))
                .unwrap_or_else(|_| PathBuf::from("<unknown>"));

            if !is_under_watch_dirs(&path, &watch_dirs) {
                continue;
            }

            if honeypot::is_honeypot(&honeypots, &path) {
                note_writer(&mut writers, pid, &early_ids, burst_window);
                let mut affected = detector.files_for_pid(pid);
                affected.push(path.clone());
                let mut evt = response::handle_detection(
                    mode,
                    MODULE,
                    Severity::Critical,
                    pid,
                    &format!("honeypot touched: {}", path.display()),
                    affected,
                    &quarantine,
                );
                stop_job_drivers(mode, &mut evt, &writers, home, target_uid);
                let _ = event_tx.send(evt);
                detector.reset_after_burst();
                writers.clear();
                continue;
            }

            let sample = match sample_entropy_via_fd(fd, sample_bytes, burst_window * 2) {
                Ok(Some(v)) => v,
                Ok(None) => continue, // nothing readable (e.g. empty file)
                Err(e) => {
                    debug!(pid, path = %path.display(), error = %e, "reading fanotify event's fd failed, skipping this event");
                    continue;
                }
            };

            debug!(pid, path = %path.display(), entropy = sample.entropy, random_fraction = sample.random_fraction, newly_created = sample.newly_created, "file write observed");

            if !sample.looks_encrypted(cfg.entropy_threshold) {
                detector.note_plaintext_activity(&path);
            } else if trust.is_trusted(pid) {
                debug!(pid, path = %path.display(), "high-entropy write from a trusted executable, not counting toward burst");
            } else if is_known_container_format(&sample.first_chunk)
                && sample.newly_created
                && crate::container_formats::is_structurally_complete(&sample.first_chunk, &sample.last_chunk)
            {
                // A brand new, structurally complete JPEG/PNG/ZIP/PDF: an
                // import, a download, an unpacked archive - not a rewrite
                // of anything that existed. Counting these made copying a
                // camera card into Pictures look like an encryption burst
                // (measured: 60 photos -> alert; in enforce mode the copy
                // would have been killed and the photos quarantined).
                // Ransomware destroys existing files: an in-place rewrite
                // keeps the old inode (not "new"), and a bare forged magic
                // number over ciphertext is not "complete" - both still
                // count below. Known residual: an attacker writing NEW
                // files that forge both a format's head and its tail,
                // then deleting the originals separately.
                debug!(pid, path = %path.display(), "new, structurally complete container file - import/download, not counted");
            } else if is_known_container_format(&sample.first_chunk) {
                // Starts with a recognized ZIP/PDF/JPEG/... header - could
                // be a legitimate Office document/archive/image rewrite,
                // but the signature alone proves nothing: it's a 4-8 byte
                // prefix, trivial to forge over real ciphertext, and now
                // that this project is open source the exact bytes are
                // public. Not fully exempted - held to a separate, higher
                // threshold instead (see `Detector::observe_container_format_write`)
                // so bulk legitimate saves still pass but blanket
                // signature-forgery across many files doesn't.
                note_writer(&mut writers, pid, &early_ids, burst_window);
                if let Verdict::Burst { affected } = detector.observe_container_format_write(pid, &path) {
                    let mut evt = response::handle_detection(
                        mode,
                        MODULE,
                        Severity::Critical,
                        pid,
                        &format!(
                            "{} high-entropy file rewrites (matching known container-format signatures) within {}s (last: {})",
                            affected.len(),
                            cfg.burst_window_secs,
                            path.display()
                        ),
                        affected,
                        &quarantine,
                    );
                    stop_job_drivers(mode, &mut evt, &writers, home, target_uid);
                    let _ = event_tx.send(evt);
                    detector.reset_after_burst();
                    writers.clear();
                } else {
                    debug!(pid, path = %path.display(), "high-entropy write recognized as a known container format, tracked but not yet over threshold");
                }
            } else if let Verdict::Burst { affected } = {
                note_writer(&mut writers, pid, &early_ids, burst_window);
                detector.observe_high_entropy_write(pid, &path)
            } {
                let mut evt = response::handle_detection(
                    mode,
                    MODULE,
                    Severity::Critical,
                    pid,
                    &format!("{} high-entropy file rewrites within {}s (last: {})", affected.len(), cfg.burst_window_secs, path.display()),
                    affected,
                    &quarantine,
                );
                stop_job_drivers(mode, &mut evt, &writers, home, target_uid);
                let _ = event_tx.send(evt);
                detector.reset_after_burst();
                writers.clear();
            }
        }
    }
}
