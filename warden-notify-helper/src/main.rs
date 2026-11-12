use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tracing::{debug, info, warn};
use zbus::zvariant::Value;
use zbus::{Connection, ConnectionBuilder, Proxy};

/// Unprivileged helper spawned by the root `warden` daemon, with its
/// privileges dropped to the target desktop user's uid/gid before exec
/// (see `warden_common::notify::Notifier::new`). It exists because a
/// root process cannot complete a D-Bus session-bus handshake with a
/// bus it does not own: dbus-daemon accepts the SASL `AUTH EXTERNAL`
/// from a foreign uid (root can open the 0700 socket regardless of
/// filesystem permissions) but then silently drops the connection right
/// as it would process the client's `Hello` call, without ever
/// replying - confirmed by side-by-side strace comparison against a
/// same-uid connection on two different dbus-daemon versions, so this
/// is deliberate hardening in dbus-daemon, not a bug to work around in
/// zbus. Running this binary *as* the target uid sidesteps it entirely.
///
/// Talks to its parent over stdin/stdout as newline-delimited JSON:
/// reads `NotifyRequest`s on stdin, writes `ActionInvoked`s to stdout
/// whenever the user clicks a notification this process raised.
const CORRELATION_TTL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Deserialize)]
struct NotifyRequest {
    urgency: u8,
    title: String,
    body: String,
    incident_id: String,
}

#[derive(Debug, Serialize)]
#[serde(tag = "type", rename = "action")]
struct ActionInvoked {
    incident_id: String,
    action: String,
}

/// One line written to the parent daemon. All writers go through a single
/// channel drained by `run_writer`, so concurrent tasks never interleave
/// partial lines on stdout.
type Out = tokio::sync::mpsc::Sender<String>;

async fn emit<T: Serialize>(out: &Out, value: &T) {
    if let Ok(mut line) = serde_json::to_string(value) {
        line.push('\n');
        let _ = out.send(line).await;
    }
}

async fn run_writer(mut rx: tokio::sync::mpsc::Receiver<String>) {
    let mut stdout = tokio::io::stdout();
    while let Some(line) = rx.recv().await {
        if stdout.write_all(line.as_bytes()).await.is_err() || stdout.flush().await.is_err() {
            break; // parent gone
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename = "alive")]
struct Alive {}

/// Keep-alive for the daemon's supervisor (`Notifier::start`): a helper
/// that stops talking is assumed killed or stopped and gets replaced.
async fn run_alive(out: Out) {
    loop {
        emit(&out, &Alive {}).await;
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(tag = "type", rename = "secret_access")]
struct SecretAccessLine {
    pid: i32,
    kind: &'static str,
    app: Option<String>,
    method: String,
}

/// Chromium-family browser named by a libsecret `application` attribute or
/// a KWallet "<Name> Safe Storage" key.
fn browser_from_name(name: &str) -> Option<&'static str> {
    let n = name.to_ascii_lowercase();
    [("brave", "brave"), ("edge", "edge"), ("vivaldi", "vivaldi"), ("opera", "opera"), ("chromium", "chromium"), ("chrome", "chrome")]
        .iter()
        .find(|(needle, _)| n.contains(needle))
        .map(|(_, id)| *id)
}

/// Turns one observed keyring method call into a report, or `None` when it
/// isn't a secret read. Pure function over (interface, member, body) so it
/// is unit-testable without a bus.
fn classify_keyring_call(interface: &str, member: &str, body: &zbus::message::Body) -> Option<(&'static str, Option<String>)> {
    match (interface, member) {
        // libsecret's lookup for a Chromium-family browser: SearchItems with
        // the browser's os_crypt schema / application attribute. Searching
        // is how the master key is found; the matching GetSecrets follows.
        ("org.freedesktop.Secret.Service" | "org.freedesktop.Secret.Collection", "SearchItems") => {
            let attrs: HashMap<String, String> = body.deserialize().ok()?;
            let is_browser_key = attrs.get("xdg:schema").is_some_and(|s| s.starts_with("chrome_libsecret_os_crypt"))
                || attrs.get("application").and_then(|a| browser_from_name(a)).is_some();
            if is_browser_key {
                let app = attrs.get("application").and_then(|a| browser_from_name(a)).unwrap_or("chrome");
                Some(("browser_key", Some(app.to_string())))
            } else {
                None
            }
        }
        ("org.freedesktop.Secret.Service", "GetSecrets") | ("org.freedesktop.Secret.Item", "GetSecret") => Some(("generic", None)),
        // KWallet (KDE): Chromium stores its key as "<Browser> Safe Storage"
        // in the "<Browser> Keys" folder.
        ("org.kde.KWallet", "readPassword" | "readEntry" | "readPasswordList" | "readEntryList" | "readMap" | "readMapList") => {
            let key = body.deserialize::<(i32, String, String, String)>().ok().map(|(_, _folder, key, _app)| key);
            match key.as_deref() {
                Some(k) if k.ends_with("Safe Storage") => Some(("browser_key", browser_from_name(k).map(str::to_string))),
                _ => Some(("generic", None)),
            }
        }
        _ => None,
    }
}

const KEYRING_MATCH_RULES: &[&str] = &[
    "type='method_call',interface='org.freedesktop.Secret.Service'",
    "type='method_call',interface='org.freedesktop.Secret.Collection'",
    "type='method_call',interface='org.freedesktop.Secret.Item'",
    "type='method_call',interface='org.kde.KWallet'",
];

/// Passive monitor of keyring reads on the user's own session bus
/// (`BecomeMonitor` - allowed for the bus owner; a monitor connection can
/// only listen, never send). Root can't do this itself: dbus-daemon drops
/// foreign-uid connections (see warden_common::notify). Reports go to the
/// root daemon, which re-checks the reported PID from /proc before acting.
async fn run_keyring_monitor(out: Out) {
    loop {
        if let Err(e) = keyring_monitor_once(&out).await {
            debug!(error = %e, "keyring monitor disconnected, retrying");
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

async fn keyring_monitor_once(out: &Out) -> Result<()> {
    use futures_util::TryStreamExt;
    let query = connect().await?;
    let monitor = connect().await?;
    monitor
        .call_method(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", Some("org.freedesktop.DBus.Monitoring"), "BecomeMonitor", &(KEYRING_MATCH_RULES, 0u32))
        .await
        .context("BecomeMonitor")?;
    info!("watching keyring (Secret Service / KWallet) reads on the session bus");

    let mut stream = zbus::MessageStream::from(monitor);
    while let Some(msg) = stream.try_next().await? {
        let header = msg.header();
        if header.message_type() != zbus::message::Type::MethodCall {
            continue;
        }
        let (Some(interface), Some(member), Some(sender)) = (header.interface(), header.member(), header.sender()) else { continue };
        let Some((kind, app)) = classify_keyring_call(interface.as_str(), member.as_str(), &msg.body()) else { continue };
        let pid = match query
            .call_method(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", Some("org.freedesktop.DBus"), "GetConnectionUnixProcessID", &(sender.as_str(),))
            .await
            .and_then(|reply| reply.body().deserialize::<u32>())
        {
            Ok(pid) => pid as i32,
            Err(e) => {
                debug!(error = %e, sender = sender.as_str(), "keyring caller already gone, cannot attribute");
                continue;
            }
        };
        emit(out, &SecretAccessLine { pid, kind, app, method: member.as_str().to_string() }).await;
    }
    Ok(())
}

fn init_tracing() {
    // stdout is the click-correlation protocol channel to the parent -
    // logs must never land there.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")))
        .init();
}

async fn connect() -> Result<Connection> {
    let uid = nix::unistd::getuid().as_raw();
    let address = format!("unix:path=/run/user/{uid}/bus");
    ConnectionBuilder::address(address.as_str())?.build().await.context("connecting to own session D-Bus")
}

async fn send_notification(connection: &Connection, req: &NotifyRequest) -> Result<u32> {
    let expire_ms: i32 = if req.urgency == 2 { 0 } else { 10_000 };
    let mut hints: HashMap<&str, Value> = HashMap::new();
    hints.insert("urgency", Value::from(req.urgency));
    // A review found that Critical detections (`urgency == 2` above) never
    // auto-expire by design (a security alert silently vanishing on its
    // own would be worse than one that lingers) - but with no visible
    // "just close this" affordance, the only way to make one go away used
    // to be invoking the "default" action, which launches the GUI. Under
    // a burst of many detections (confirmed live: Docker temporarily
    // exposing container image setuid binaries under a
    // `containerd-mount*` bind mount, flagged by `privesc`), that meant
    // clicking through dozens of notifications just to clear them off
    // screen, leaking one `warden-gui` process per click (see
    // `launch_gui`'s fix). `dismiss`/`dismiss-all` give a way to close a
    // notification (or every currently open one) without ever launching
    // anything.
    let actions = vec!["default", "View details", "dismiss", "Dismiss", "dismiss-all", "Dismiss all"];

    let reply = connection
        .call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &("Warden EDR", 0u32, "security-high-symbolic", req.title.as_str(), req.body.as_str(), actions, hints, expire_ms),
        )
        .await
        .context("calling Notify over D-Bus")?;
    reply.body().deserialize().context("parsing Notify reply")
}

/// Owns the send-side connection: reads one `NotifyRequest` per stdin
/// line, sends it, and records the notification id -> incident id
/// correlation for the listener task to resolve later. Reconnects
/// lazily (on the next request) if the cached connection has gone bad,
/// rather than failing the whole process over a transient disconnect
/// (e.g. the user logs out and back in).
async fn run_sender(correlations: Arc<Mutex<HashMap<u32, (String, Instant)>>>) -> Result<()> {
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let mut connection: Option<Connection> = None;

    while let Some(line) = lines.next_line().await.context("reading request from stdin")? {
        if line.trim().is_empty() {
            continue;
        }
        let req: NotifyRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "failed to parse notify request from parent");
                continue;
            }
        };

        if connection.is_none() {
            connection = connect().await.map_err(|e| warn!(error = %e, "reconnecting to session D-Bus")).ok();
        }
        let Some(conn) = connection.as_ref() else { continue };

        match send_notification(conn, &req).await {
            Ok(notif_id) => {
                if let Ok(mut map) = correlations.lock() {
                    let now = Instant::now();
                    map.retain(|_, (_, added)| now.duration_since(*added) < CORRELATION_TTL);
                    map.insert(notif_id, (req.incident_id.clone(), now));
                }
            }
            Err(e) => {
                warn!(error = %e, "failed to show desktop notification, dropping cached connection");
                connection = None;
            }
        }
    }
    Ok(())
}

/// Background task: keeps a persistent connection to listen for
/// `ActionInvoked` (the user clicked a notification), reconnecting with
/// a fixed backoff on any failure - mirrors the retry loop this
/// replaced in `warden_common::notify`, just now running at the right
/// uid to actually succeed.
async fn run_listener(correlations: Arc<Mutex<HashMap<u32, (String, Instant)>>>, out: Out) {
    loop {
        if let Err(e) = run_listener_once(&correlations, &out).await {
            debug!(error = %e, "notification action listener disconnected, retrying");
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

/// `CloseNotification` is the only reliable, daemon-independent way to
/// make a popup go away on command - relying on the notification daemon
/// to auto-close on any action invocation is common but not something
/// the freedesktop spec actually guarantees, and it would leave
/// `dismiss-all` (which has to close notifications *other than* the one
/// the user actually clicked) with nothing to do at all.
async fn close_notification(connection: &Connection, id: u32) {
    let _ = connection
        .call_method(Some("org.freedesktop.Notifications"), "/org/freedesktop/Notifications", Some("org.freedesktop.Notifications"), "CloseNotification", &(id,))
        .await;
}

async fn run_listener_once(correlations: &Arc<Mutex<HashMap<u32, (String, Instant)>>>, out: &Out) -> Result<()> {
    let connection = connect().await?;
    let proxy = Proxy::new(
        &connection,
        "org.freedesktop.Notifications",
        "/org/freedesktop/Notifications",
        "org.freedesktop.Notifications",
    )
    .await
    .context("building Notifications proxy")?;

    let mut stream = proxy.receive_signal("ActionInvoked").await.context("subscribing to ActionInvoked")?;
    info!("listening for desktop notification clicks");

    while let Some(msg) = stream.next().await {
        let Ok((notif_id, action)) = msg.body().deserialize::<(u32, String)>() else { continue };

        if action == "dismiss-all" {
            let ids: Vec<u32> = correlations.lock().ok().map(|mut m| std::mem::take(&mut *m).into_keys().collect()).unwrap_or_default();
            for id in ids {
                close_notification(&connection, id).await;
            }
            continue;
        }
        if action == "dismiss" {
            correlations.lock().ok().and_then(|mut m| m.remove(&notif_id));
            close_notification(&connection, notif_id).await;
            continue;
        }

        let incident = correlations.lock().ok().and_then(|mut map| map.remove(&notif_id));
        let Some((incident_id, _)) = incident else { continue };

        launch_gui(&incident_id);

        emit(out, &ActionInvoked { incident_id, action }).await;
    }
    Ok(())
}

/// Locates `warden-gui` the same way `warden-common::notify` locates this
/// helper: next to the currently running binary, falling back to `PATH`.
fn gui_path() -> std::path::PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.join("warden-gui")))
        .filter(|p| p.exists())
        .unwrap_or_else(|| std::path::PathBuf::from("warden-gui"))
}

/// Scans `/proc` for an already-running process owned by this same uid
/// that has graphical-session environment variables set, and returns
/// whatever it finds. This helper's own process (spawned by the root
/// daemon, whose environment has none of this - it's a systemd service,
/// not a desktop session) never has `DISPLAY`/`WAYLAND_DISPLAY` set on
/// its own, unlike a process actually started *within* the target
/// user's desktop session. A standard technique for launching a GUI app
/// from outside a session context, needed here for the same underlying
/// reason `connect()` above hardcodes the D-Bus session bus path instead
/// of trusting an inherited `DBUS_SESSION_BUS_ADDRESS`. Without this,
/// `warden-gui` inherits none of it and GTK panics immediately trying to
/// connect to a display that, as far as its own environment says,
/// doesn't exist - confirmed live: the spawned process showed up as an
/// instant zombie, no window ever appeared, and the daemon's "launched
/// warden-gui" log line gave no hint anything was wrong.
fn session_environment() -> Vec<(String, String)> {
    const WANTED: &[&str] = &["DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS"];
    let my_uid = nix::unistd::getuid().as_raw();

    let Ok(entries) = std::fs::read_dir("/proc") else { return Vec::new() };
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        let Ok(meta) = entry.metadata() else { continue };
        if std::os::unix::fs::MetadataExt::uid(&meta) != my_uid {
            continue;
        }
        let Ok(environ) = std::fs::read(entry.path().join("environ")) else { continue };
        let found: Vec<(String, String)> = environ
            .split(|&b| b == 0)
            .filter_map(|var| std::str::from_utf8(var).ok())
            .filter_map(|s| s.split_once('='))
            .filter(|(key, _)| WANTED.contains(key))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        if found.iter().any(|(k, _)| k == "DISPLAY" || k == "WAYLAND_DISPLAY") {
            return found;
        }
    }
    Vec::new()
}

/// Spawns the GUI jumped straight to this incident's detail view. This
/// helper is already running as the target desktop user (that's its
/// entire purpose - see `warden_common::notify`), so no privilege
/// juggling is needed here, unlike if the root daemon tried to do this
/// itself. Best-effort: a user who hasn't installed the GUI yet, or
/// whose desktop session can't launch it for some reason, must never
/// take this listener down over it.
///
/// Uses `tokio::process::Command`, not `std::process::Command`: a review
/// found the previous code called `.spawn()` and immediately dropped the
/// returned `Child`, which means nothing ever calls `wait()`/`waitpid()`
/// on it - the OS keeps every exited `warden-gui` around as a zombie
/// until *something* reaps it, and dropping a `std::process::Child`
/// never does. Confirmed live: closing (or a notification daemon
/// auto-invoking the "default" action on) a burst of alerts left
/// hundreds of `[warden-gui] <defunct>` entries behind. Spawning the
/// reap itself as its own task (rather than awaiting it inline) matters
/// too - this function must return immediately either way, since
/// `warden-gui` normally stays open until the user closes it, and this
/// is called from the single-threaded click-listener loop that must keep
/// handling further clicks in the meantime.
fn launch_gui(incident_id: &str) {
    let mut command = tokio::process::Command::new(gui_path());
    command.arg("--incident").arg(incident_id);
    for (key, value) in session_environment() {
        command.env(key, value);
    }
    match command.spawn() {
        Ok(mut child) => {
            info!(incident_id, "launched warden-gui for clicked notification");
            tokio::spawn(async move {
                let _ = child.wait().await;
            });
        }
        Err(e) => warn!(incident_id, error = %e, "failed to launch warden-gui"),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let (out, out_rx) = tokio::sync::mpsc::channel::<String>(256);
    tokio::spawn(run_writer(out_rx));
    tokio::spawn(run_alive(out.clone()));
    tokio::spawn(run_keyring_monitor(out.clone()));
    let correlations: Arc<Mutex<HashMap<u32, (String, Instant)>>> = Arc::new(Mutex::new(HashMap::new()));
    tokio::spawn(run_listener(correlations.clone(), out));
    run_sender(correlations).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body_of<T: serde::Serialize + zbus::zvariant::DynamicType>(member: &str, interface: &str, value: &T) -> zbus::message::Body {
        let msg = zbus::Message::method("/org/freedesktop/secrets", member)
            .unwrap()
            .interface(interface)
            .unwrap()
            .build(value)
            .unwrap();
        msg.body()
    }

    #[test]
    fn chrome_master_key_lookup_is_a_browser_key_read() {
        let mut attrs = HashMap::new();
        attrs.insert("application".to_string(), "chrome".to_string());
        attrs.insert("xdg:schema".to_string(), "chrome_libsecret_os_crypt_password_v2".to_string());
        let body = body_of("SearchItems", "org.freedesktop.Secret.Service", &attrs);
        assert_eq!(classify_keyring_call("org.freedesktop.Secret.Service", "SearchItems", &body), Some(("browser_key", Some("chrome".to_string()))));
    }

    #[test]
    fn brave_key_lookup_names_brave() {
        let mut attrs = HashMap::new();
        attrs.insert("application".to_string(), "brave".to_string());
        let body = body_of("SearchItems", "org.freedesktop.Secret.Service", &attrs);
        assert_eq!(classify_keyring_call("org.freedesktop.Secret.Service", "SearchItems", &body), Some(("browser_key", Some("brave".to_string()))));
    }

    #[test]
    fn an_unrelated_search_is_not_reported() {
        let mut attrs = HashMap::new();
        attrs.insert("service".to_string(), "evolution-data-server".to_string());
        let body = body_of("SearchItems", "org.freedesktop.Secret.Service", &attrs);
        assert_eq!(classify_keyring_call("org.freedesktop.Secret.Service", "SearchItems", &body), None);
    }

    #[test]
    fn kwallet_safe_storage_read_is_a_browser_key_read() {
        let body = body_of("readPassword", "org.kde.KWallet", &(7i32, "Chromium Keys", "Chromium Safe Storage", "stealer"));
        assert_eq!(classify_keyring_call("org.kde.KWallet", "readPassword", &body), Some(("browser_key", Some("chromium".to_string()))));
    }

    #[test]
    fn secret_reads_are_generic() {
        let body = body_of("GetSecret", "org.freedesktop.Secret.Item", &(zbus::zvariant::ObjectPath::try_from("/org/freedesktop/secrets/session/1").unwrap(),));
        assert_eq!(classify_keyring_call("org.freedesktop.Secret.Item", "GetSecret", &body), Some(("generic", None)));
    }
}
