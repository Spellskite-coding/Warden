//! Behavioural scoring: how many *distinct* credential stores did one
//! job (process group) - or the system as a whole - open from untrusted
//! processes within a short window?
//!
//! Same shape as the ransomware burst detector, for the same reasons:
//!
//! - **Per process group** (PGID): one shell job = one group, so a
//!   stealer written as a script that spawns `cat`/`cp` once per file
//!   (each child a fresh PID, each touching one store) is still counted as
//!   one actor. A per-PID count would be bypassed by exactly that.
//! - **Global**: a stealer that deliberately puts every child in its own
//!   process group (`setpgid`/`setsid`) escapes the per-group count, so all
//!   untrusted opens are also counted together, at a higher threshold.
//!
//! One store opened by an untrusted process is normal (`cat ~/.ssh/id_rsa`,
//! a Python CLI reading `~/.aws/credentials`). Several *different*
//! applications' secrets in a few seconds is what credential theft looks
//! like.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const MAX_FILES_KEPT: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    Alert { scope: Scope, pids: Vec<i32>, stores: Vec<&'static str>, files: Vec<PathBuf> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    ProcessGroup(i32),
    Global,
}

#[derive(Default)]
struct Window {
    stores: HashMap<&'static str, Instant>,
    pids: HashMap<i32, Instant>,
    files: Vec<(Instant, PathBuf)>,
}

impl Window {
    fn record(&mut self, now: Instant, pid: i32, store: &'static str, file: PathBuf) {
        self.stores.insert(store, now);
        self.pids.insert(pid, now);
        if self.files.len() >= MAX_FILES_KEPT {
            self.files.remove(0);
        }
        self.files.push((now, file));
    }

    fn prune(&mut self, now: Instant, window: Duration) {
        self.stores.retain(|_, t| now.duration_since(*t) <= window);
        self.pids.retain(|_, t| now.duration_since(*t) <= window);
        self.files.retain(|(t, _)| now.duration_since(*t) <= window);
    }

    fn is_empty(&self) -> bool {
        self.stores.is_empty()
    }

    fn alert(&self, scope: Scope) -> Verdict {
        let mut stores: Vec<&'static str> = self.stores.keys().copied().collect();
        stores.sort_unstable();
        let mut pids: Vec<i32> = self.pids.keys().copied().collect();
        pids.sort_unstable();
        let mut seen = HashSet::new();
        let files = self.files.iter().filter(|(_, f)| seen.insert(f.clone())).map(|(_, f)| f.clone()).collect();
        Verdict::Alert { scope, pids, stores, files }
    }
}

pub struct Scorer {
    window: Duration,
    group_threshold: usize,
    global_threshold: usize,
    groups: HashMap<i32, Window>,
    global: Window,
}

impl Scorer {
    pub fn new(window: Duration, group_threshold: usize, global_threshold: usize) -> Self {
        Self { window, group_threshold: group_threshold.max(2), global_threshold: global_threshold.max(2), groups: HashMap::new(), global: Window::default() }
    }

    /// Records one open of `store` by an untrusted process.
    pub fn observe(&mut self, now: Instant, pgid: i32, pid: i32, store: &'static str, file: PathBuf) -> Verdict {
        let window = self.window;

        let group = self.groups.entry(pgid).or_default();
        group.prune(now, window);
        group.record(now, pid, store, file.clone());
        if group.stores.len() >= self.group_threshold {
            let verdict = group.alert(Scope::ProcessGroup(pgid));
            self.groups.remove(&pgid);
            // The same activity must not immediately re-trigger globally.
            self.global = Window::default();
            return verdict;
        }

        self.global.prune(now, window);
        self.global.record(now, pid, store, file);
        if self.global.stores.len() >= self.global_threshold {
            let verdict = self.global.alert(Scope::Global);
            self.global = Window::default();
            self.groups.clear();
            return verdict;
        }
        Verdict::Clean
    }

    /// Drops expired state; called periodically so groups that never come
    /// back don't accumulate.
    pub fn prune(&mut self, now: Instant) {
        let window = self.window;
        self.groups.retain(|_, g| {
            g.prune(now, window);
            !g.is_empty()
        });
        self.global.prune(now, window);
    }

    #[cfg(test)]
    fn tracked_groups(&self) -> usize {
        self.groups.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scorer() -> Scorer {
        Scorer::new(Duration::from_secs(30), 3, 5)
    }

    #[test]
    fn one_store_read_by_a_shell_command_is_not_an_alert() {
        let mut s = scorer();
        let now = Instant::now();
        assert_eq!(s.observe(now, 100, 100, "ssh-keys", "/h/.ssh/id_rsa".into()), Verdict::Clean);
        assert_eq!(s.observe(now, 100, 100, "ssh-keys", "/h/.ssh/id_ed25519".into()), Verdict::Clean, "several files of the SAME store stay one store");
    }

    #[test]
    fn three_distinct_stores_from_one_job_alert() {
        let mut s = scorer();
        let now = Instant::now();
        assert_eq!(s.observe(now, 200, 201, "firefox", "/h/ff/logins.json".into()), Verdict::Clean);
        assert_eq!(s.observe(now, 200, 202, "chrome", "/h/c/Login Data".into()), Verdict::Clean);
        match s.observe(now, 200, 203, "ssh-keys", "/h/.ssh/id_rsa".into()) {
            Verdict::Alert { scope, pids, stores, files } => {
                assert_eq!(scope, Scope::ProcessGroup(200));
                assert_eq!(pids, vec![201, 202, 203], "fork-per-file children of one job are all attributed");
                assert_eq!(stores.len(), 3);
                assert_eq!(files.len(), 3);
            }
            v => panic!("expected an alert, got {v:?}"),
        }
    }

    #[test]
    fn spreading_across_process_groups_is_caught_globally() {
        let mut s = scorer();
        let now = Instant::now();
        let stores = ["firefox", "chrome", "brave", "ssh-keys", "electrum"];
        let mut last = Verdict::Clean;
        for (i, st) in stores.iter().enumerate() {
            // each access from its own process group, 2 stores max per group never reached
            last = s.observe(now, 1000 + i as i32, 1000 + i as i32, st, format!("/h/{st}").into());
        }
        assert!(matches!(last, Verdict::Alert { scope: Scope::Global, .. }));
    }

    #[test]
    fn accesses_outside_the_window_do_not_add_up() {
        let mut s = scorer();
        let t0 = Instant::now();
        s.observe(t0, 300, 300, "firefox", "/a".into());
        s.observe(t0 + Duration::from_secs(31), 300, 300, "chrome", "/b".into());
        assert_eq!(s.observe(t0 + Duration::from_secs(62), 300, 300, "ssh-keys", "/c".into()), Verdict::Clean);
    }

    #[test]
    fn prune_drops_idle_groups() {
        let mut s = scorer();
        let t0 = Instant::now();
        for g in 0..100 {
            s.observe(t0, g, g, "aws", "/x".into());
        }
        s.prune(t0 + Duration::from_secs(60));
        assert_eq!(s.tracked_groups(), 0);
    }
}
