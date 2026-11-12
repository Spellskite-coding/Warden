use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::Mutex;
use tracing::{error, info, warn};

use crate::event::Severity;

/// Pops a desktop notification via the standard freedesktop D-Bus
/// Notifications service (GNOME Shell, dunst, mako, KDE Plasma, ...), and
/// listens for the user clicking it.
///
/// Warden runs as root, but the notification has to land on a logged-in
/// user's desktop session - not root's, and *not* reachable by simply
/// connecting to the target user's session bus as root either: a root
/// process can open `/run/user/<uid>/bus` regardless of its 0700
/// permissions (DAC checks don't apply to root), but dbus-daemon accepts
/// the SASL handshake from a foreign uid and then silently drops the
/// connection right as it would process the client's `Hello` call,
/// without ever replying - confirmed by strace on two different
/// dbus-daemon versions, so this is deliberate hardening, not a bug to
/// route around inside zbus. The only thing that reliably works is
/// connecting *as* the target uid, so this instead spawns
/// `warden-notify-helper` with its privileges dropped to the target
/// user's uid/gid, and talks to it over stdin/stdout as
/// newline-delimited JSON.
pub struct Notifier {
    target_uid: u32,
    target_gid: u32,
    child: Arc<Mutex<Option<ChildHandle>>>,
    /// Where the helper's keyring-access reports go (the infostealer
    /// module), if anywhere.
    secret_sink: Option<Arc<SecretSink>>,
    /// Unix time of the last line received from the helper (it sends one
    /// at least every `HELPER_ALIVE_INTERVAL`).
    last_heard: Arc<AtomicU64>,
}

/// What kind of secret a process asked the desktop keyring for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    /// A Chromium-family browser's master key ("Chrome Safe Storage" and
    /// friends): the key that decrypts that browser's saved passwords and
    /// cookies. Anything other than the browser itself asking for it is
    /// what a credential stealer does.
    BrowserKey,
    /// Any other secret read through the Secret Service / KWallet API.
    Generic,
}

/// One keyring read observed by `warden-notify-helper` on the desktop
/// user's session bus (which root cannot watch itself - see `Notifier`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SecretAccess {
    /// PID of the D-Bus client that made the request, as reported by the
    /// bus (`GetConnectionUnixProcessID`). Untrusted input: it comes from
    /// a process running as the desktop user, so consumers must re-check
    /// everything about it themselves (owner, executable) from `/proc`.
    pub pid: i32,
    pub kind: SecretKind,
    /// For `BrowserKey`: which browser's key (`chrome`, `chromium`,
    /// `brave`, ...), as named in the request.
    pub app: Option<String>,
    /// D-Bus method observed (`SearchItems`, `GetSecrets`, `readPassword`...).
    pub method: String,
}

/// Lines `warden-notify-helper` writes on its stdout.
#[derive(serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum HelperLine {
    Action { incident_id: String, action: String },
    SecretAccess(SecretAccess),
    Alive,
}

/// Sending half of the keyring-access channel: a plain channel plus a
/// self-pipe, so the consumer (a thread blocked in `poll(2)` on its
/// fanotify group) wakes up immediately instead of at its next timeout.
pub struct SecretSink {
    tx: std::sync::mpsc::Sender<SecretAccess>,
    wake: OwnedFd,
}

impl SecretSink {
    pub fn send(&self, access: SecretAccess) {
        if self.tx.send(access).is_ok() {
            let _ = nix::unistd::write(&self.wake, &[1u8]);
        }
    }
}

/// Receiving half: drain `rx` whenever `wake` is readable (and empty `wake`).
pub struct SecretSource {
    pub rx: std::sync::mpsc::Receiver<SecretAccess>,
    pub wake: OwnedFd,
}

impl SecretSource {
    /// Empties the wake pipe and returns every pending report.
    pub fn drain(&self) -> Vec<SecretAccess> {
        let mut buf = [0u8; 64];
        while matches!(nix::unistd::read(&self.wake, &mut buf), Ok(n) if n > 0) {}
        self.rx.try_iter().collect()
    }
}

pub fn secret_channel() -> std::io::Result<(SecretSink, SecretSource)> {
    let (r, w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_NONBLOCK | nix::fcntl::OFlag::O_CLOEXEC).map_err(|e| std::io::Error::from_raw_os_error(e as i32))?;
    let (tx, rx) = std::sync::mpsc::channel();
    Ok((SecretSink { tx, wake: w }, SecretSource { rx, wake: r }))
}

/// The helper says something at least this often (an `alive` line when it
/// has nothing else to report); `Notifier::start`'s supervisor restarts a
/// helper silent for `HELPER_SILENT_LIMIT` - it runs as the desktop user,
/// so anything running as that user can kill or `SIGSTOP` it to blind the
/// keyring sensor, and that must not last.
pub const HELPER_ALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15);
const HELPER_SILENT_LIMIT: std::time::Duration = std::time::Duration::from_secs(45);

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

struct ChildHandle {
    stdin: tokio::process::ChildStdin,
    /// Signals the background reaper task (spawned in `spawn_helper`) to
    /// kill and wait on the child. A `oneshot::Sender` rather than keeping
    /// the `Child` here directly: the `Child` itself lives inside that
    /// task instead, so it is *always* under an active `wait()`/`select!`
    /// and therefore always reaped the moment it exits - whether that's
    /// because the parent asked it to die (this channel) or because it
    /// died on its own (killed externally, crashed, ...). Keeping the
    /// `Child` here and only calling `wait()` on the narrow "we detected a
    /// broken pipe" path would leave it unreaped for as long as no further
    /// notification happens to be sent afterward.
    kill_tx: tokio::sync::oneshot::Sender<()>,
}

#[derive(serde::Serialize)]
struct NotifyRequest<'a> {
    urgency: u8,
    title: &'a str,
    body: &'a str,
    incident_id: &'a str,
}


/// Locates `warden-notify-helper`: next to the currently running binary
/// (the layout every Warden binary is installed in), else the standard
/// install location. Never a bare name resolved through `PATH`: this is a
/// root process choosing what to execute, and a `PATH` lookup is one more
/// thing that could be steered.
fn helper_path() -> std::path::PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.join("warden-notify-helper")))
        .filter(|p| p.exists())
        .unwrap_or_else(|| std::path::PathBuf::from("/usr/local/bin/warden-notify-helper"))
}

/// How long a single notification may take to hand to the helper. The
/// helper runs as the desktop user, so anything running as that user can
/// stop it (`SIGSTOP`) and let its stdin pipe fill up; without a bound,
/// the write below would then block the notification task forever.
const HELPER_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

fn spawn_helper(target_uid: u32, target_gid: u32, sink: Option<Arc<SecretSink>>, last_heard: Arc<AtomicU64>) -> Result<ChildHandle> {
    // All three of setgroups/setgid/setuid happen in a single `pre_exec`
    // closure, in that exact order, rather than mixing `.uid()`/`.gid()`
    // (which handle the primary identity) with a separate `pre_exec` for
    // groups (which used to only call `setgroups`): live testing hit
    // `EPERM` from this, root-caused to ordering - `setgroups`/`setgid`
    // both need `CAP_SETGID` in the *effective* set, which is only
    // guaranteed to still be there before the uid is dropped from root.
    // `.uid()`'s own internal ordering relative to a separately-attached
    // `pre_exec` isn't something to rely on; doing all three explicitly,
    // in the one closure, in the well-known-correct order (groups, then
    // gid, then uid - reversing the last two is the classic way to
    // silently keep the*old* gid), removes the ambiguity entirely.
    // `pre_exec` runs in the child between fork and exec, single-
    // threaded at that point, so plain syscalls here are safe despite
    // the `unsafe` on the API.
    let mut command = Command::new(helper_path());
    // systemd sets NOTIFY_SOCKET in this (root) process's own environment
    // for `sd_notify(3)`-based readiness signaling (see main.rs's
    // `READY=1` gating). `Command::spawn` inherits the parent's
    // environment by default, so without this the child - about to have
    // its privileges dropped to the target *user* - would otherwise
    // inherit a live path to systemd's notification socket for this
    // root-owned unit. An unprivileged process holding that would be
    // able to send this service's systemd unit spoofed `WATCHDOG=1`/
    // `READY=1`/`STOPPING=1` datagrams - e.g. defeating a watchdog timer
    // meant to catch this same daemon hanging. `warden-notify-helper`
    // itself never needs it (it never calls sd_notify), and stripping it
    // here also means nothing it in turn execs (`warden-gui`) ever sees
    // it either.
    command.env_remove("NOTIFY_SOCKET");
    unsafe {
        command.as_std_mut().pre_exec(move || {
            nix::unistd::setgroups(&[nix::unistd::Gid::from_raw(target_gid)]).map_err(std::io::Error::from)?;
            nix::unistd::setgid(nix::unistd::Gid::from_raw(target_gid)).map_err(std::io::Error::from)?;
            nix::unistd::setuid(nix::unistd::Uid::from_raw(target_uid)).map_err(std::io::Error::from)?;
            Ok(())
        });
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .context("spawning warden-notify-helper")?;

    let stdin = child.stdin.take().context("helper has no stdin")?;
    let stdout = child.stdout.take().context("helper has no stdout")?;
    last_heard.store(unix_now(), Ordering::Relaxed);
    tokio::spawn(read_helper_lines(stdout, sink, last_heard));

    // A review found this daemon spawns `warden-notify-helper` but never
    // unconditionally reaps it - only when a subsequent `notify()` call
    // happened to detect a broken stdin pipe, which never happens at all
    // if nothing gets detected again afterward. This root daemon must
    // never leave a child process it spawned as a zombie, independent of
    // its own later activity - so `child` moves into its own task here,
    // which owns it for its entire remaining lifetime and reaps it either
    // when it exits on its own or when asked to via `kill_tx`.
    let (kill_tx, kill_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        tokio::select! {
            status = child.wait() => match status {
                Ok(status) => info!(%status, "warden-notify-helper exited"),
                Err(e) => warn!(error = %e, "waiting on warden-notify-helper failed"),
            },
            _ = kill_rx => {
                let _ = child.start_kill();
                let _ = child.wait().await;
            }
        }
    });

    Ok(ChildHandle { stdin, kill_tx })
}

/// Reads the helper's stdout for as long as it lives: notification clicks
/// (logged), keyring-access reports (forwarded to the infostealer module)
/// and keep-alives. Every line refreshes `last_heard`.
async fn read_helper_lines(stdout: tokio::process::ChildStdout, sink: Option<Arc<SecretSink>>, last_heard: Arc<AtomicU64>) {
    let mut lines = BufReader::new(stdout).lines();
    loop {
        match lines.next_line().await {
            Ok(Some(line)) => {
                last_heard.store(unix_now(), Ordering::Relaxed);
                match serde_json::from_str::<HelperLine>(&line) {
                    Ok(HelperLine::Action { incident_id, action }) => {
                        // warden-notify-helper already launched warden-gui
                        // itself (it runs as the target user, unlike this
                        // root process) - this is purely for observability.
                        info!(incident_id, action, "notification clicked");
                    }
                    Ok(HelperLine::SecretAccess(access)) => match &sink {
                        Some(sink) => sink.send(access),
                        None => tracing::debug!(?access, "keyring access reported but no consumer configured"),
                    },
                    Ok(HelperLine::Alive) => {}
                    Err(e) => warn!(error = %e, "failed to parse a line from warden-notify-helper"),
                }
            }
            Ok(None) => break, // helper exited
            Err(e) => {
                error!(error = %e, "reading from warden-notify-helper stdout");
                break;
            }
        }
    }
}

impl Notifier {
    pub fn new(target_uid: u32, target_gid: u32) -> Self {
        Self { target_uid, target_gid, child: Arc::new(Mutex::new(None)), secret_sink: None, last_heard: Arc::new(AtomicU64::new(0)) }
    }

    /// Routes the helper's keyring-access reports to `sink`.
    pub fn with_secret_sink(mut self, sink: SecretSink) -> Self {
        self.secret_sink = Some(Arc::new(sink));
        self
    }

    async fn ensure_helper(&self, guard: &mut Option<ChildHandle>) -> bool {
        if guard.is_some() {
            return true;
        }
        match spawn_helper(self.target_uid, self.target_gid, self.secret_sink.clone(), self.last_heard.clone()) {
            Ok(handle) => {
                *guard = Some(handle);
                true
            }
            Err(e) => {
                // `{:#}`: the full context chain, including the OS error.
                warn!(error = format!("{e:#}"), uid = self.target_uid, "failed to spawn warden-notify-helper");
                false
            }
        }
    }

    /// Starts the helper now (rather than lazily on the first notification:
    /// it also carries the keyring sensor, which has to be watching before
    /// anything happens) and keeps it running: a helper that exits or goes
    /// silent for `HELPER_SILENT_LIMIT` is killed and replaced.
    pub fn start(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                {
                    let mut guard = me.child.lock().await;
                    let silent_for = unix_now().saturating_sub(me.last_heard.load(Ordering::Relaxed));
                    if guard.is_some() && silent_for > HELPER_SILENT_LIMIT.as_secs() {
                        warn!(silent_for, "warden-notify-helper silent (exited, stopped or wedged) - restarting it; the keyring sensor was blind meanwhile");
                        if let Some(handle) = guard.take() {
                            let _ = handle.kill_tx.send(());
                        }
                    }
                    me.ensure_helper(&mut guard).await;
                }
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            }
        });
    }

    /// Best-effort: a user who is not currently logged into a graphical
    /// session (the helper can't reach a session bus yet, or no
    /// notification daemon is registered on it) must never take the
    /// agent down over this, so failures are only logged. `incident_id`
    /// should be a `DetectionEvent::id` - clicking the notification's
    /// "View details" action is correlated back to it (inside the
    /// helper) so a future GUI can jump straight to that incident
    /// instead of just its home screen.
    pub async fn notify(&self, severity: Severity, summary: &str, body: &str, incident_id: &str) {
        let urgency: u8 = match severity {
            Severity::Info | Severity::Low => 0,
            Severity::Medium => 1,
            Severity::High | Severity::Critical => 2,
        };
        let title = format!("Warden — {severity}: {summary}");
        let req = NotifyRequest { urgency, title: &title, body, incident_id };
        let mut line = match serde_json::to_string(&req) {
            Ok(l) => l,
            Err(e) => {
                warn!(error = %e, "failed to serialize notify request");
                return;
            }
        };
        line.push('\n');

        let mut guard = self.child.lock().await;
        if !self.ensure_helper(&mut guard).await {
            return;
        }

        let Some(handle) = guard.as_mut() else { return };
        let failure = match tokio::time::timeout(HELPER_WRITE_TIMEOUT, handle.stdin.write_all(line.as_bytes())).await {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(format!("pipe broken: {e}")),
            Err(_) => Some(format!("helper did not accept the notification within {}s (stopped or wedged)", HELPER_WRITE_TIMEOUT.as_secs())),
        };
        if let Some(reason) = failure {
            warn!(reason, uid = self.target_uid, "killing warden-notify-helper, will respawn on next notification");
            if let Some(handle) = guard.take() {
                let _ = handle.kill_tx.send(());
            }
        }
    }
}
