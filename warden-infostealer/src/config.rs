use serde::Deserialize;

/// `[infostealer]` section of `config.toml`. Every field is optional.
#[derive(Debug, Clone, Deserialize)]
pub struct InfostealerConfig {
    /// Turns the whole module off.
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Rolling window, in seconds, over which distinct credential stores
    /// are counted.
    #[serde(default = "default_window_secs")]
    pub window_secs: u64,

    /// Distinct stores opened by one process group (one shell job) from
    /// untrusted processes within the window that raise an alert.
    #[serde(default = "default_group_threshold")]
    pub group_store_threshold: usize,

    /// Same, counted across every untrusted process on the machine - the
    /// backstop for a stealer that spreads its reads over many process
    /// groups. Deliberately higher than the per-group threshold.
    #[serde(default = "default_global_threshold")]
    pub global_store_threshold: usize,

    /// Plant decoy wallet files where the corresponding application is not
    /// installed (see `decoys`). Any open of a decoy is a near-certain
    /// signal: nothing legitimate on this machine knows they exist.
    #[serde(default = "default_true")]
    pub decoys: bool,

    /// Enforce mode only: block the opening of a credential store *before*
    /// it is read (fanotify permission events, answered `EPERM`) once a
    /// job crosses the alert threshold, and every decoy open - instead of
    /// only killing the stealer after the fact. Falls back to detection
    /// alone if the kernel lacks `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`.
    #[serde(default = "default_true")]
    pub prevention: bool,

    /// Enforce mode only: raise `kernel.yama.ptrace_scope` from 0 to 1 at
    /// startup, so a process can no longer attach to (or read the memory
    /// of) the user's browser and lift decrypted secrets without touching
    /// a single file. Never lowers a stricter value.
    #[serde(default = "default_true")]
    pub harden_ptrace: bool,
}

fn default_true() -> bool {
    true
}
fn default_window_secs() -> u64 {
    30
}
fn default_group_threshold() -> usize {
    3
}
fn default_global_threshold() -> usize {
    5
}

// Hand-written, not derived: a derived Default would give 0/false for every
// field (see the identical, live-confirmed pitfall documented on
// `RansomwareConfig`'s Default impl).
impl Default for InfostealerConfig {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            window_secs: default_window_secs(),
            group_store_threshold: default_group_threshold(),
            global_store_threshold: default_global_threshold(),
            decoys: default_true(),
            prevention: default_true(),
            harden_ptrace: default_true(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_section_gets_real_defaults() {
        let cfg: InfostealerConfig = toml_like_empty();
        assert!(cfg.enabled);
        assert_eq!(cfg.window_secs, 30);
        assert_eq!(cfg.group_store_threshold, 3);
        assert_eq!(cfg.global_store_threshold, 5);
        assert!(cfg.decoys);
        assert!(cfg.prevention);
        assert!(cfg.harden_ptrace);
    }

    fn toml_like_empty() -> InfostealerConfig {
        serde_json::from_str("{}").unwrap()
    }
}
