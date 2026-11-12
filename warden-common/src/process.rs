use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use anyhow::Result;
use nix::sys::signal::Signal;
use tracing::{error, info, warn};

/// Opens a pidfd for `pid` via the `pidfd_open(2)` syscall - not exposed
/// by the pinned `nix` 0.31 (no `pidfd` module in this version; later
/// ones add one), so called directly through `libc::syscall` using the
/// x86_64 syscall numbers `libc` 0.2 already defines. A pidfd stays
/// bound to the exact process instance it names for as long as the fd
/// itself is held open, even after that PID number is freed and reused
/// by a completely unrelated process - see `stop_then_kill`'s doc
/// comment for why that matters here.
fn pidfd_open(pid: i32) -> std::io::Result<OwnedFd> {
    // SAFETY: SYS_pidfd_open takes a pid_t and a flags word (0 here - no
    // special behavior requested) and returns either a new, valid fd or
    // -1/errno on failure - no other preconditions to uphold.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a non-negative return from pidfd_open is a freshly opened
    // fd this call uniquely owns - exactly what OwnedFd::from_raw_fd
    // requires.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

/// Sends `signal` to whatever process `pidfd` was opened against, via
/// `pidfd_send_signal(2)`. Unlike `kill(2)` by raw PID number, this
/// targets the exact process instance the fd names: if that process has
/// already exited, whether or not its PID number has since been reused,
/// the kernel returns `ESRCH` rather than silently signaling whatever
/// unrelated process now happens to hold that number.
fn pidfd_send_signal(pidfd: &OwnedFd, signal: Signal) -> std::io::Result<()> {
    // SAFETY: SYS_pidfd_send_signal takes an open fd, a signal number, a
    // nullable siginfo_t pointer (null = kernel-synthesized info, same
    // as plain kill(2)), and a flags word (0 here). `pidfd` is a valid,
    // live fd for the entire call (borrowed, not consumed by it).
    let ret = unsafe { libc::syscall(libc::SYS_pidfd_send_signal, pidfd.as_raw_fd(), signal as i32, std::ptr::null::<u8>(), 0) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Neutralizes a suspect process: SIGSTOP first so it cannot act again
/// (write more files, fork, escalate) while the caller quarantines evidence,
/// then SIGKILL. Mirrors the two-step approach proven in RansomShield -
/// stopping before killing closes the window where a process could still
/// do damage between detection and termination.
///
/// Opens a `pidfd` once, right here, and sends BOTH signals through it,
/// not by raw PID number on each call. A plain `kill(pid, sig)` targets
/// whatever process CURRENTLY holds that PID number, not necessarily the
/// one that was actually detected: the kernel recycles PIDs, and under a
/// high fork/exit rate (which an attacker can deliberately induce to
/// widen exactly this window) the detected process can already be gone,
/// its number reassigned to an unrelated one, by the time this runs,
/// particularly between the SIGSTOP and SIGKILL calls a moment apart,
/// where two separate raw-PID `kill()`s could each independently race a
/// PID reuse and end up targeting two DIFFERENT processes without either
/// call ever failing. A pidfd stays bound to the exact process instance
/// for as long as it's held open regardless of PID reuse in the
/// meantime, so both signals here are guaranteed to land on the same
/// process this function opened, or fail cleanly with `ESRCH` rather
/// than ever risking a different, unrelated process that happens to
/// share the old PID number. This does not (and cannot) close every
/// window: the moment between the calling module first observing `pid`
/// (via fanotify or the eBPF ring buffer) and this function's own
/// `pidfd_open` call is inherent to any PID-based detection source and
/// isn't something a pidfd opened only once execution reaches here can
/// retroactively fix - but it does eliminate the previously-real risk of
/// the SIGSTOP and SIGKILL steps drifting onto two different processes.
/// Sends `signal` to `pid` the old-fashioned way, by raw PID number
/// (`kill(2)`) rather than through a pidfd. Only ever used as a fallback
/// when `pidfd_open` itself fails - a review found that `stop_then_kill`
/// used to treat *any* `pidfd_open` failure as fatal and send no signal
/// at all, a real regression from the plain `kill(pid)` best-effort
/// behavior this code had before pidfds were introduced. `pidfd_open` can
/// fail for reasons that have nothing to do with the process already
/// being gone - `EMFILE`/`ENFILE` (this process or the system out of file
/// descriptors), a syscall that's filtered by a seccomp profile, an
/// unsupported kernel - and in every one of those cases the target
/// process is very much still alive and worth signaling anyway. Weaker
/// than the pidfd path (vulnerable to the PID being reused between this
/// call and a subsequent one, the exact race pidfds exist to close), but
/// strictly better than the alternative of silently doing nothing.
fn raw_kill(pid: i32, signal: Signal) -> std::io::Result<()> {
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), signal).map_err(std::io::Error::from)
}

pub fn stop_then_kill(pid: i32) -> Result<()> {
    let pidfd = match pidfd_open(pid) {
        Ok(fd) => Some(fd),
        Err(e) => {
            warn!(pid, error = %e, "pidfd_open failed, falling back to raw kill(pid) by PID number (weaker: vulnerable to PID reuse, but still better than sending no signal at all)");
            None
        }
    };

    match &pidfd {
        Some(pidfd) => {
            if let Err(e) = pidfd_send_signal(pidfd, Signal::SIGSTOP) {
                error!(pid, error = %e, "failed to SIGSTOP suspect process via pidfd (may have already exited)");
            }
        }
        None => {
            if let Err(e) = raw_kill(pid, Signal::SIGSTOP) {
                error!(pid, error = %e, "failed to SIGSTOP suspect process via fallback raw kill (may have already exited)");
            }
        }
    }

    let kill_result = match &pidfd {
        Some(pidfd) => pidfd_send_signal(pidfd, Signal::SIGKILL),
        None => raw_kill(pid, Signal::SIGKILL),
    };
    match kill_result {
        Ok(()) => {
            info!(pid, via_pidfd = pidfd.is_some(), "killed suspect process");
            Ok(())
        }
        Err(e) => {
            error!(pid, via_pidfd = pidfd.is_some(), error = %e, "failed to SIGKILL suspect process");
            Err(e.into())
        }
    }
}

/// A process stopped with `SIGSTOP` through a pidfd, to be killed later
/// through the SAME pidfd (immune to PID reuse in between). Used where the
/// decision to act is taken on a latency-critical thread (a fanotify
/// permission event: the kernel is holding the opener until we answer)
/// while the slower part of the response - killing, quarantining - runs
/// elsewhere: the process can't do anything further in the meantime.
pub struct Frozen {
    pub pid: i32,
    pidfd: Option<OwnedFd>,
}

pub fn freeze(pid: i32) -> Frozen {
    let pidfd = pidfd_open(pid).ok();
    let stopped = match &pidfd {
        Some(fd) => pidfd_send_signal(fd, Signal::SIGSTOP).is_ok(),
        None => raw_kill(pid, Signal::SIGSTOP).is_ok(),
    };
    if !stopped {
        warn!(pid, "could not SIGSTOP process (may have already exited)");
    }
    Frozen { pid, pidfd }
}

impl Frozen {
    /// SIGKILLs the frozen process; `true` if the signal was delivered.
    pub fn kill(self) -> bool {
        let result = match &self.pidfd {
            Some(fd) => pidfd_send_signal(fd, Signal::SIGKILL),
            None => raw_kill(self.pid, Signal::SIGKILL),
        };
        match result {
            Ok(()) => {
                info!(pid = self.pid, "killed suspect process");
                true
            }
            Err(e) => {
                warn!(pid = self.pid, error = %e, "failed to SIGKILL frozen process (may have already exited)");
                false
            }
        }
    }

    /// Resumes a frozen process that turned out not to need killing.
    pub fn thaw(self) {
        let _ = match &self.pidfd {
            Some(fd) => pidfd_send_signal(fd, Signal::SIGCONT),
            None => raw_kill(self.pid, Signal::SIGCONT),
        };
    }
}

/// `(ppid, pgid, sid, tty_nr)` of a process, from `/proc/<pid>/stat`
/// (parsed after the last `)`: comm may contain spaces or parentheses).
/// Still readable for a zombie that hasn't been reaped yet.
pub fn stat_ids(pid: i32) -> Option<(i32, i32, i32, i64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let f: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    Some((f.get(1)?.parse().ok()?, f.get(2)?.parse().ok()?, f.get(3)?.parse().ok()?, f.get(4)?.parse().ok()?))
}

/// Script interpreters - a process running one of these is "the script",
/// whatever its own binary's location.
pub const INTERPRETERS: &[&str] = &["python3", "python", "perl", "ruby", "node", "bash", "sh", "dash", "zsh", "php", "lua", "ksh", "fish"];

pub fn is_interpreter(exe_name: &str) -> bool {
    INTERPRETERS.contains(&exe_name) || exe_name.starts_with("python3.") || exe_name.starts_with("python2")
}

/// Root-owned locations an installed application runs from.
pub const SYSTEM_EXE_PREFIXES: &[&str] = &["/usr/", "/opt/", "/snap/", "/var/lib/flatpak/", "/app/", "/nix/store/", "/bin/", "/sbin/", "/lib/", "/lib64/"];

pub fn is_system_location(exe: &std::path::Path) -> bool {
    let s = exe.as_os_str().to_string_lossy();
    !s.ends_with(" (deleted)") && !s.contains("/memfd:") && SYSTEM_EXE_PREFIXES.iter().any(|p| s.starts_with(p))
}

/// Locations an unprivileged user can drop an executable into.
pub fn is_user_writable_location(path: &std::path::Path, home: &std::path::Path) -> bool {
    path.starts_with(home) || ["/tmp", "/var/tmp", "/dev/shm", "/run/user"].iter().any(|d| path.starts_with(d))
}

const SHELLS: &[&str] = &["bash", "zsh", "fish", "sh", "dash", "ksh", "tcsh"];

/// Whether `pid` is the *program behind a job* that is safe to stop as part
/// of a detection response: a script interpreter, or an executable that
/// lives somewhere the user can write / no longer exists on disk / runs
/// from memory - and only when it belongs to `owner_uid`, the protected
/// user. Never init, never root, never ANOTHER user's process (a review of
/// a live run found the group leader of a test job could be another
/// account's shell: a process group can span a `sudo`/`setpriv` identity
/// change), never an interactive shell attached to a terminal (the user's
/// own terminal session), never an application installed in a system
/// location.
///
/// Used for the "one short-lived process per file" pattern (a script
/// looping `openssl enc`/`cat` over files): the processes that actually
/// touched the files have already exited when the detection fires, and
/// only stopping the script driving them actually ends the attack.
pub fn is_killable_job_driver(pid: i32, home: &std::path::Path, owner_uid: u32) -> bool {
    if pid <= 1 || pid == std::process::id() as i32 || owner_uid == 0 {
        return false;
    }
    let Ok(meta) = std::fs::metadata(format!("/proc/{pid}")) else { return false };
    if std::os::unix::fs::MetadataExt::uid(&meta) != owner_uid {
        return false;
    }
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok();
    let name = exe.as_deref().and_then(|e| e.file_name()).and_then(|n| n.to_str()).unwrap_or_default().to_string();
    if let Some((_, _, sid, tty)) = stat_ids(pid) {
        if sid == pid && tty != 0 && SHELLS.contains(&name.as_str()) {
            return false;
        }
    }
    match exe.as_deref() {
        None => true,
        Some(e) => is_interpreter(&name) || is_user_writable_location(e, home) || !is_system_location(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pidfd_open_succeeds_for_a_live_process() {
        assert!(pidfd_open(std::process::id() as i32).is_ok());
    }

    #[test]
    fn pidfd_open_fails_for_a_pid_that_does_not_exist() {
        assert!(pidfd_open(i32::MAX).is_err());
    }

    /// Regression test for the confirmed regression: when `pidfd_open`
    /// fails, `stop_then_kill` must still send SIGSTOP/SIGKILL via the
    /// `raw_kill` fallback rather than silently doing nothing. Exercises
    /// `raw_kill` directly (there's no portable way to force a real
    /// `pidfd_open` failure against a genuinely live process from a unit
    /// test), the same way the existing `pidfd_open_*` tests already
    /// isolate the primary path.
    #[test]
    fn raw_kill_fallback_actually_terminates_a_real_child_process() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().expect("failed to spawn test child");
        let pid = child.id() as i32;

        raw_kill(pid, Signal::SIGSTOP).expect("raw_kill(SIGSTOP) should succeed on our own live child");
        raw_kill(pid, Signal::SIGKILL).expect("raw_kill(SIGKILL) should succeed on our own live child");

        let status = child.wait().expect("waiting on killed child should succeed");
        assert!(!status.success(), "a SIGKILLed child must not report success");
    }

    #[test]
    fn freeze_then_kill_terminates_a_real_child() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let frozen = freeze(child.id() as i32);
        std::thread::sleep(std::time::Duration::from_millis(100));
        let state = std::fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap();
        assert!(state.rsplit_once(')').unwrap().1.trim_start().starts_with('T'), "process must be stopped after freeze()");
        assert!(frozen.kill());
        assert!(!child.wait().unwrap().success());
    }

    #[test]
    fn job_driver_rules() {
        let me = nix::unistd::getuid().as_raw();
        assert!(!is_killable_job_driver(1, std::path::Path::new("/home/x"), me), "never init");
        assert!(!is_killable_job_driver(std::process::id() as i32, std::path::Path::new("/home/x"), me), "never ourselves");
        // A real child of ours, a shell interpreter: killable for its own
        // uid, never on behalf of a different protected user.
        let mut child = std::process::Command::new("sh").arg("-c").arg("sleep 5").spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(100));
        let pid = child.id() as i32;
        if me != 0 {
            assert!(is_killable_job_driver(pid, std::path::Path::new("/home/x"), me));
        }
        assert!(!is_killable_job_driver(pid, std::path::Path::new("/home/x"), me.wrapping_add(4242)), "never another user's process");
        child.kill().ok();
        child.wait().ok();
        assert!(is_interpreter("python3.13") && is_interpreter("bash") && !is_interpreter("firefox"));
        assert!(is_system_location(std::path::Path::new("/usr/bin/openssl")));
        assert!(!is_system_location(std::path::Path::new("/home/u/x")));
        assert!(stat_ids(std::process::id() as i32).is_some());
    }

    #[test]
    fn stop_then_kill_actually_terminates_a_real_child_process() {
        let mut child = std::process::Command::new("sleep").arg("30").spawn().expect("failed to spawn test child");
        let pid = child.id() as i32;

        stop_then_kill(pid).expect("stop_then_kill should succeed on our own live child");

        let status = child.wait().expect("waiting on killed child should succeed");
        assert!(!status.success(), "a SIGKILLed child must not report success");
    }
}
