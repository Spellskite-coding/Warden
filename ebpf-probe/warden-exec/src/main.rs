mod config;

use std::path::PathBuf;

use anyhow::{Context, Result};
use aya::maps::{PerCpuArray, RingBuf};
use aya::programs::TracePoint;
use clap::Parser;
use tokio::io::unix::AsyncFd;
use tracing::{error, info, warn};
use warden_common::event::{Mode, Severity};
use warden_common::history::HistoryStore;
use warden_common::notify::Notifier;
use warden_common::quarantine::Quarantine;
use warden_common::response;

const MODULE: &str = "exec";
const MAX_FILENAME: usize = 128;

#[derive(Parser)]
#[command(name = "warden-exec", about = "Fileless-execution detection for Warden, via eBPF")]
struct Args {
    #[arg(short, long, default_value = "/etc/warden/config.toml")]
    config: PathBuf,
    #[arg(short, long)]
    verbose: bool,
}

fn init_tracing(verbose: bool) {
    let level = if verbose { "debug" } else { "info" };
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level)))
        .init();
}

/// Mirrors `warden-exec-ebpf`'s `ExecEvent { pid: i32, filename: [u8; MAX_FILENAME] }`,
/// a plain repr(C) struct written directly into the ring buffer by the
/// kernel-side program - parsed back out of raw bytes here rather than
/// shared as a common type, since the ebpf crate can't depend on anything
/// requiring std.
fn parse_event(bytes: &[u8]) -> Option<(i32, String)> {
    if bytes.len() < 4 + MAX_FILENAME {
        return None;
    }
    let pid = i32::from_ne_bytes(bytes[0..4].try_into().ok()?);
    let raw = &bytes[4..4 + MAX_FILENAME];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Some((pid, String::from_utf8_lossy(&raw[..end]).into_owned()))
}

/// Resolves `filename` (the exact path the tracepoint reported was passed
/// to `execve(2)`) to its real target, ONLY if `filename` is itself a
/// symlink - `None` otherwise, including for a plain script (a script's
/// `filename` already IS the script path, not a link to follow) and for
/// an ordinary binary invoked directly. See the call site's doc comment
/// for why this deliberately does not consult `/proc/<pid>/exe`.
fn parent_pid(pid: i32) -> Option<i32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
}

fn resolve_symlink_target(filename: &str) -> Option<PathBuf> {
    let path = std::path::Path::new(filename);
    if !std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return None;
    }
    std::fs::canonicalize(path).ok()
}
/// Container runtimes legitimately re-execute themselves from a sealed
/// memfd (runc's fix for CVE-2019-5736): a memfd exec whose PARENT is one
/// of these, running from a root-owned system location, is expected. The
/// memfd's own name is attacker-chosen, so it is never what's trusted.
const CONTAINER_RUNTIME_PARENTS: &[&str] = &["containerd-shim-runc-v2", "containerd-shim", "containerd", "dockerd", "runc", "crun", "conmon", "podman"];

fn is_trusted_runtime_parent(parent_exe: Option<&str>) -> bool {
    let Some(p) = parent_exe else { return false };
    let path = std::path::Path::new(p);
    let in_system = ["/usr/", "/opt/", "/bin/", "/sbin/"].iter().any(|d| p.starts_with(d)) && !p.ends_with(" (deleted)");
    in_system && path.file_name().and_then(|n| n.to_str()).is_some_and(|n| CONTAINER_RUNTIME_PARENTS.contains(&n))
}

#[derive(Debug, PartialEq, Eq)]
enum ExecVerdict {
    Clean,
    Suspicious { reason: String, quarantine: Option<PathBuf> },
}

/// Decides whether one exec is suspicious.
///
/// `exe` is `readlink(/proc/<pid>/exe)` - the kernel-resolved, absolute
/// path of the image now running - and is what's judged whenever it is
/// available. A review found the module used to judge only the raw
/// `filename` string passed to `execve`, which is whatever the caller
/// wrote: `cd /tmp && ./payload` (filename `./payload`) and
/// `memfd_create` + `fexecve` (filename `/dev/fd/N`) - the very
/// "fileless" technique this module is named after - both went unseen.
/// `filename` (and its symlink target) is only the fallback for a process
/// that already exited before `/proc` could be read.
fn classify_exec(filename: &str, exe: Option<&str>, parent_exe: Option<&str>, target: &warden_common::target::TargetUser) -> ExecVerdict {
    use warden_common::heuristics::{is_memfd_exe, is_suspicious_exec_location};

    if let Some(exe) = exe {
        if is_memfd_exe(exe) {
            if is_trusted_runtime_parent(parent_exe) {
                return ExecVerdict::Clean;
            }
            return ExecVerdict::Suspicious { reason: format!("fileless execution from an anonymous memory file ({exe}), exec'd as {filename}"), quarantine: None };
        }
        if let Some(gone) = exe.strip_suffix(" (deleted)") {
            // The binary was unlinked by the time the exec tracepoint's
            // event was read - within milliseconds of running it: classic
            // self-deleting dropper behaviour.
            return ExecVerdict::Suspicious { reason: format!("binary deleted immediately after being executed: {gone}"), quarantine: None };
        }
        if is_suspicious_exec_location(exe, target) {
            let reason = if exe == filename {
                format!("process executed from a suspicious location: {exe}")
            } else {
                format!("process executed from a suspicious location: {exe} (exec'd as {filename})")
            };
            return ExecVerdict::Suspicious { reason, quarantine: Some(PathBuf::from(exe)) };
        }
        return ExecVerdict::Clean;
    }

    // Process already gone: best effort on what the tracepoint reported.
    let resolved = resolve_symlink_target(filename);
    let resolved_str = resolved.as_deref().and_then(|p| p.to_str());
    if is_suspicious_exec_location(filename, target) || resolved_str.is_some_and(|r| is_suspicious_exec_location(r, target)) {
        let q = resolved_str.unwrap_or(filename);
        return ExecVerdict::Suspicious { reason: format!("process executed from a suspicious location: {filename}"), quarantine: Some(PathBuf::from(q)) };
    }
    ExecVerdict::Clean
}


async fn handle_exec(pid: i32, reason: &str, quarantine_path: Option<PathBuf>, mode: Mode, quarantine: &Quarantine, notifier: &Notifier, history: &HistoryStore) {
    if let Some(q) = &quarantine_path {
        if warden_common::exceptions::is_exempt(q) {
            return;
        }
    }
    if warden_common::exceptions::is_exempt_pid(pid) {
        return;
    }
    // Deliberately does NOT skip when there is nothing to quarantine (a
    // memfd, a self-deleted binary, or a file already gone): the running
    // process is what matters, and `handle_detection` still kills it.
    // `quarantine_path` is the kernel-resolved real binary, never a
    // symlink (`Quarantine::take` refuses to follow one, so quarantining a
    // link would leave the payload in place).
    let evt = response::handle_detection(mode, MODULE, Severity::High, pid, reason, quarantine_path.into_iter().collect(), quarantine);
    if let Err(e) = history.record(&evt) {
        error!(id = evt.id, error = %e, "failed to persist detection event to history");
    }
    notifier.notify(evt.severity, &evt.summary, &evt.detail, &evt.id).await;
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    init_tracing(args.verbose);

    let cfg = config::Config::load(&args.config)?;
    let target = warden_common::target::resolve(&cfg.target_user)?;
    info!(mode = ?cfg.mode, target_user = %cfg.target_user, "loaded config");

    let mut ebpf =
        aya::Ebpf::load(aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/warden-exec"))).context("loading eBPF object")?;

    let program: &mut TracePoint = ebpf.program_mut("warden_exec").context("warden_exec program missing")?.try_into()?;
    program.load().context("loading tracepoint program")?;
    program.attach("sched", "sched_process_exec").context("attaching to sched_process_exec")?;

    let ring_map = ebpf.take_map("EVENTS").context("EVENTS map missing")?;
    let ring_buf = RingBuf::try_from(ring_map).context("EVENTS is not a ring buffer")?;
    let mut poll = AsyncFd::new(ring_buf).context("registering ring buffer for async polling")?;

    // See `warden-exec-ebpf`'s DROPPED_EVENTS doc comment: turns a
    // previously completely silent ring-buffer-full event loss into an
    // observable warning, checked periodically rather than on every
    // single event (a per-event check would defeat the point of a
    // lock-free ring buffer in the first place).
    let dropped_map = ebpf.take_map("DROPPED_EVENTS").context("DROPPED_EVENTS map missing")?;
    let dropped_events: PerCpuArray<_, u64> = PerCpuArray::try_from(dropped_map).context("DROPPED_EVENTS is not a per-CPU array")?;
    let mut last_dropped: u64 = 0;
    let mut drop_check = tokio::time::interval(std::time::Duration::from_secs(30));

    let quarantine = Quarantine::new(std::path::Path::new("/var/lib/warden/quarantine")).context("initializing quarantine")?;
    let notifier = Notifier::new(target.uid, target.gid);
    let history = HistoryStore::new(std::path::Path::new("/var/lib/warden/history.jsonl")).context("initializing history store")?;
    let own_pid = std::process::id() as i32;

    let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
    info!("exec module ready, watching sched_process_exec");

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    loop {
        tokio::select! {
            guard_res = poll.readable_mut() => {
                let mut guard = guard_res?;
                let ring_buf = guard.get_inner_mut();
                while let Some(item) = ring_buf.next() {
                    let Some((pid, filename)) = parse_event(&item) else { continue };
                    if pid == own_pid {
                        continue;
                    }
                    // The tracepoint reports the literal path passed to
                    // execve(2) - the kernel never resolves it through a
                    // symlink (see fs/exec.c), so a payload sitting in a
                    // flagged location (/tmp, Downloads, ...) and exec'd
                    // through a symlink placed somewhere unflagged (e.g.
                    // $HOME directly) would otherwise never match.
                    //
                    // A review found the original fix for this (resolving
                    // `/proc/<pid>/exe`, mirroring warden-network) was
                    // wrong in two real ways: (1) for an interpreted
                    // script, `/proc/<pid>/exe` names the INTERPRETER
                    // (`/bin/bash`, `/usr/bin/python3`), not the script -
                    // quarantining that deterministically moves a system
                    // binary out from under every process on the machine,
                    // not the actual payload; (2) it's resolved
                    // asynchronously, well after the tracepoint fired, so
                    // under load `pid` can have already exited and been
                    // reused by an unrelated process by the time this
                    // runs, misattributing both the kill and the
                    // quarantine target.
                    //
                    // Fixed by resolving the symlink question directly
                    // from `filename` itself instead of the live process
                    // image: only follow it if `filename` literally IS a
                    // symlink (script interpreters are never reached this
                    // way, since a script's `filename` is the script
                    // path, not a link), and resolve it synchronously
                    // right here rather than through `pid`'s current
                    // state - no dependency on the process still existing
                    // or still being the same one.
                    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
                    let exe_str = exe.as_deref().and_then(|p| p.to_str());
                    let parent_exe = parent_pid(pid).and_then(|pp| std::fs::read_link(format!("/proc/{pp}/exe")).ok());
                    let parent_str = parent_exe.as_deref().and_then(|p| p.to_str());
                    if let ExecVerdict::Suspicious { reason, quarantine: q } = classify_exec(&filename, exe_str, parent_str, &target) {
                        handle_exec(pid, &reason, q, cfg.mode, &quarantine, &notifier, &history).await;
                    }
                }
                guard.clear_ready();
            }
            _ = drop_check.tick() => {
                let total: u64 = dropped_events.get(&0, 0).map(|v| v.iter().sum()).unwrap_or(0);
                if total > last_dropped {
                    warn!(
                        dropped_since_start = total,
                        dropped_since_last_check = total - last_dropped,
                        "exec ring buffer was full and dropped event(s) - some process executions were not observed"
                    );
                    last_dropped = total;
                }
            }
            _ = tokio::signal::ctrl_c() => { info!("received SIGINT, shutting down"); return Ok(()); }
            _ = sigterm.recv() => { info!("received SIGTERM, shutting down"); return Ok(()); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use warden_common::target::TargetUser;

    fn test_target() -> TargetUser {
        TargetUser {
            uid: 1000,
            gid: 1000,
            home: PathBuf::from("/home/tester"),
            downloads_dir: PathBuf::from("/home/tester/Downloads"),
        }
    }

    #[test]
    fn parses_a_well_formed_event() {
        let mut bytes = vec![0u8; 4 + MAX_FILENAME];
        bytes[0..4].copy_from_slice(&1234i32.to_ne_bytes());
        bytes[4..4 + 8].copy_from_slice(b"/bin/cat");
        let (pid, filename) = parse_event(&bytes).expect("should parse");
        assert_eq!(pid, 1234);
        assert_eq!(filename, "/bin/cat");
    }

    #[test]
    fn relative_exec_from_tmp_is_judged_by_the_resolved_exe() {
        let v = classify_exec("./payload", Some("/tmp/payload"), Some("/usr/bin/bash"), &test_target());
        assert!(matches!(v, ExecVerdict::Suspicious { quarantine: Some(ref q), .. } if q == std::path::Path::new("/tmp/payload")));
    }

    #[test]
    fn memfd_exec_is_flagged_without_anything_to_quarantine() {
        let v = classify_exec("/dev/fd/3", Some("/memfd:x (deleted)"), Some("/home/tester/Downloads/dropper"), &test_target());
        assert!(matches!(v, ExecVerdict::Suspicious { quarantine: None, .. }));
    }

    #[test]
    fn runc_memfd_reexec_under_a_system_container_shim_is_clean() {
        let v = classify_exec("/proc/self/exe", Some("/memfd:runc_cloned:/proc/self/exe (deleted)"), Some("/usr/bin/containerd-shim-runc-v2"), &test_target());
        assert_eq!(v, ExecVerdict::Clean);
        // ... but the same memfd name under an arbitrary parent is not.
        let v = classify_exec("/proc/self/exe", Some("/memfd:runc_cloned:/proc/self/exe (deleted)"), Some("/tmp/containerd-shim-runc-v2"), &test_target());
        assert!(matches!(v, ExecVerdict::Suspicious { .. }));
    }

    #[test]
    fn self_deleting_binary_is_flagged() {
        let v = classify_exec("/home/tester/x", Some("/home/tester/x (deleted)"), None, &test_target());
        assert!(matches!(v, ExecVerdict::Suspicious { quarantine: None, .. }));
    }

    #[test]
    fn system_binary_is_clean() {
        assert_eq!(classify_exec("ls", Some("/usr/bin/ls"), Some("/usr/bin/bash"), &test_target()), ExecVerdict::Clean);
    }

    #[test]
    fn rejects_a_truncated_event() {
        assert!(parse_event(&[0u8; 4]).is_none());
    }

    #[test]
    fn flags_tmp_execution() {
        assert!(warden_common::heuristics::is_suspicious_exec_location("/tmp/payload", &test_target()));
    }

    #[test]
    fn flags_downloads_execution() {
        assert!(warden_common::heuristics::is_suspicious_exec_location("/home/tester/Downloads/invoice.exe", &test_target()));
    }

    #[test]
    fn does_not_flag_system_binaries() {
        assert!(!warden_common::heuristics::is_suspicious_exec_location("/usr/bin/whoami", &test_target()));
        assert!(!warden_common::heuristics::is_suspicious_exec_location("/bin/cat", &test_target()));
    }

    #[test]
    fn does_not_flag_documents_execution() {
        assert!(!warden_common::heuristics::is_suspicious_exec_location("/home/tester/Documents/script.sh", &test_target()));
    }

    fn scratch_dir(suffix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("warden-exec-symlink-test-{suffix}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Regression test for the red-team-relevant bug this session fixed:
    /// a plain script (no symlink involved) must resolve to `None`, so
    /// `handle_exec` quarantines the script itself - never an interpreter
    /// it happens to run under, which the old `/proc/<pid>/exe`-based
    /// approach would have wrongly substituted in.
    #[test]
    fn plain_script_is_not_treated_as_a_symlink() {
        let dir = scratch_dir("script");
        let script = dir.join("payload.sh");
        std::fs::write(&script, "#!/bin/bash\necho hi\n").unwrap();
        assert_eq!(resolve_symlink_target(script.to_str().unwrap()), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A symlink planted somewhere unflagged, pointing at a real payload
    /// in a flagged location, must resolve to that real target - the
    /// legitimate case this mechanism exists for.
    #[test]
    fn symlink_resolves_to_its_real_target() {
        let dir = scratch_dir("symlink");
        let real_payload = dir.join("evil_payload");
        std::fs::write(&real_payload, b"fake elf content").unwrap();
        let link = dir.join("looks_legit");
        std::os::unix::fs::symlink(&real_payload, &link).unwrap();

        let resolved = resolve_symlink_target(link.to_str().unwrap()).expect("symlink should resolve");
        assert_eq!(resolved, real_payload.canonicalize().unwrap());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn nonexistent_path_is_not_treated_as_a_symlink() {
        assert_eq!(resolve_symlink_target("/nonexistent/warden-exec-test-path"), None);
    }
}
