//! Liveness tracking for detection-module loops, consumed by the systemd
//! watchdog ping in `warden-core`.
//!
//! The watchdog used to be pinged from an independent tokio task that knew
//! nothing about the modules: a module thread wedged forever (blocked on a
//! FIFO it tried to read, a full pipe, a hung network filesystem) left the
//! ping going and systemd never restarted anything - the opposite of what
//! `WatchdogSec=` is there for. Every module loop now calls `beat()` at
//! least every `MAX_LOOP_WAIT`, including when it has no events to process
//! (each loop waits with `poll(2)` and a timeout instead of an unbounded
//! blocking read), and the watchdog stops pinging as soon as any module's
//! last beat is older than `STALE_AFTER`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Longest a module loop may wait for events before looping (and beating).
pub const MAX_LOOP_WAIT: Duration = Duration::from_secs(5);

/// A module that has not beaten for this long is considered wedged.
/// Generous on purpose: a legitimately long operation (quarantining a
/// large burst, a slow safety sweep) beats as it goes, but must never be
/// mistaken for a hang.
pub const STALE_AFTER: Duration = Duration::from_secs(120);

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[derive(Clone, Debug)]
pub struct Heartbeat {
    name: &'static str,
    last: Arc<AtomicU64>,
}

impl Heartbeat {
    pub fn new(name: &'static str) -> Self {
        Self { name, last: Arc::new(AtomicU64::new(now_secs())) }
    }

    pub fn beat(&self) {
        self.last.store(now_secs(), Ordering::Relaxed);
    }

    pub fn name(&self) -> &'static str {
        self.name
    }

    /// Seconds since the last beat.
    pub fn age_secs(&self) -> u64 {
        now_secs().saturating_sub(self.last.load(Ordering::Relaxed))
    }

    pub fn is_stale(&self) -> bool {
        self.age_secs() > STALE_AFTER.as_secs()
    }
}

/// Converts `MAX_LOOP_WAIT` to the `poll(2)` timeout type.
pub fn poll_timeout() -> nix::poll::PollTimeout {
    nix::poll::PollTimeout::try_from(MAX_LOOP_WAIT.as_millis() as i32).unwrap_or(nix::poll::PollTimeout::NONE)
}

/// Waits until `fd` is readable or `MAX_LOOP_WAIT` elapses. Returns
/// whether it is readable. `EINTR` counts as "not readable yet".
pub fn wait_readable(fd: std::os::fd::BorrowedFd<'_>) -> std::io::Result<bool> {
    let mut fds = [nix::poll::PollFd::new(fd, nix::poll::PollFlags::POLLIN)];
    match nix::poll::poll(&mut fds, poll_timeout()) {
        Ok(0) => Ok(false),
        Ok(_) => Ok(fds[0].revents().is_some_and(|r| r.intersects(nix::poll::PollFlags::POLLIN | nix::poll::PollFlags::POLLERR | nix::poll::PollFlags::POLLHUP))),
        Err(nix::errno::Errno::EINTR) => Ok(false),
        Err(e) => Err(std::io::Error::from_raw_os_error(e as i32)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_heartbeat_is_not_stale() {
        let h = Heartbeat::new("test");
        h.beat();
        assert!(!h.is_stale());
        assert!(h.age_secs() <= 1);
    }

    #[test]
    fn old_heartbeat_is_stale() {
        let h = Heartbeat::new("test");
        h.last.store(now_secs() - STALE_AFTER.as_secs() - 5, Ordering::Relaxed);
        assert!(h.is_stale());
    }

    #[test]
    fn wait_readable_times_out_on_an_idle_pipe() {
        let (r, _w) = nix::unistd::pipe().unwrap();
        use std::os::fd::AsFd;
        let start = std::time::Instant::now();
        assert!(!wait_readable(r.as_fd()).unwrap());
        assert!(start.elapsed() >= MAX_LOOP_WAIT - Duration::from_millis(100));
    }
}
