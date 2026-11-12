use std::time::{Duration, Instant};

use tracing::{error, warn};
use warden_common::event::DetectionEvent;
use warden_common::history::HistoryStore;
use warden_common::notify::Notifier;
use warden_common::Severity;

/// How many notifications may be queued for the desktop helper before new
/// ones are dropped (and counted). History is never subject to this.
const NOTIFY_QUEUE_CAPACITY: usize = 64;

/// At most this many desktop popups per `NOTIFY_RATE_WINDOW`; past that,
/// detections are still logged and recorded in history, and a single
/// summary popup tells the user how many were held back. A burst of
/// detections (a worm dropping hundreds of files, a mis-tuned rule) used
/// to produce one popup per event - hundreds of windows to close by hand.
const NOTIFY_RATE_MAX: usize = 5;
const NOTIFY_RATE_WINDOW: Duration = Duration::from_secs(60);

struct Notification {
    severity: Severity,
    summary: String,
    detail: String,
    id: String,
}

/// Consumes `DetectionEvent`s from every detection module and fans them out
/// to a log line, a persisted history record, and (Medium and above) a
/// desktop notification. Response (kill/quarantine) already happened inside
/// the module before the event reached this channel.
///
/// History and notifications run on separate tasks. They used to share
/// this one loop, so a desktop helper that stopped reading its stdin -
/// trivially arranged by anything running as the desktop user, since the
/// helper runs as that user and can be `SIGSTOP`ped - blocked the loop on
/// a full pipe, and from then on no detection was recorded to history at
/// all while the unbounded channel feeding this loop grew without limit.
/// Now history is written first, synchronously, and notifications are
/// handed off with a non-blocking `try_send` into a bounded queue.
pub async fn run(mut rx: tokio::sync::mpsc::UnboundedReceiver<DetectionEvent>, notifier: std::sync::Arc<Notifier>, history: HistoryStore) {
    let (notify_tx, notify_rx) = tokio::sync::mpsc::channel::<Notification>(NOTIFY_QUEUE_CAPACITY);
    tokio::spawn(notification_loop(notify_rx, notifier));
    let mut dropped_notifications = 0u64;

    while let Some(evt) = rx.recv().await {
        match evt.severity {
            Severity::Critical | Severity::High => warn!(
                id = evt.id,
                module = evt.module,
                severity = %evt.severity,
                pid = evt.pid,
                action_taken = evt.action_taken,
                affected = evt.affected_paths.len(),
                "{}",
                evt.summary
            ),
            _ => tracing::info!(id = evt.id, module = evt.module, severity = %evt.severity, "{}", evt.summary),
        }

        // History append is a short, local file write under a flock -
        // done off the async worker so a slow disk can't stall the runtime.
        let h = history.clone();
        let record = evt.clone();
        match tokio::task::spawn_blocking(move || h.record(&record)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => error!(id = evt.id, error = %e, "failed to persist detection event to history"),
            Err(e) => error!(id = evt.id, error = %e, "history writer task failed"),
        }

        if evt.severity >= Severity::Medium {
            let n = Notification { severity: evt.severity, summary: evt.summary.clone(), detail: evt.detail.clone(), id: evt.id.clone() };
            if notify_tx.try_send(n).is_err() {
                dropped_notifications += 1;
                warn!(dropped_notifications, "desktop notification queue full - notification dropped (the detection itself is recorded in history)");
            }
        }
    }
}

async fn notification_loop(mut rx: tokio::sync::mpsc::Receiver<Notification>, notifier: std::sync::Arc<Notifier>) {
    let mut sent_in_window: Vec<Instant> = Vec::new();
    let mut suppressed = 0usize;
    let mut summary_deadline: Option<Instant> = None;

    loop {
        let next = match summary_deadline {
            Some(deadline) => match tokio::time::timeout_at(deadline.into(), rx.recv()).await {
                Ok(n) => n,
                Err(_) => {
                    // Window over: tell the user what was held back, once.
                    if suppressed > 0 {
                        let body = format!("{suppressed} further detection(s) in the last minute were not shown individually - open the Warden dashboard to review them.");
                        notifier.notify(Severity::High, "multiple detections", &body, "").await;
                        suppressed = 0;
                    }
                    summary_deadline = None;
                    continue;
                }
            },
            None => rx.recv().await,
        };
        let Some(n) = next else { return };

        let now = Instant::now();
        sent_in_window.retain(|t| now.duration_since(*t) < NOTIFY_RATE_WINDOW);
        if sent_in_window.len() >= NOTIFY_RATE_MAX {
            suppressed += 1;
            if summary_deadline.is_none() {
                let oldest = sent_in_window.first().copied().unwrap_or(now);
                summary_deadline = Some(oldest + NOTIFY_RATE_WINDOW);
            }
            continue;
        }
        sent_in_window.push(now);
        notifier.notify(n.severity, &n.summary, &n.detail, &n.id).await;
    }
}

// Compile-time sanity check on the tuning constants above.
const _: () = assert!(NOTIFY_RATE_MAX >= 1 && NOTIFY_QUEUE_CAPACITY >= NOTIFY_RATE_MAX);
