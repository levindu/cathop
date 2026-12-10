use arboard::Clipboard;
use cathop_ipc::AppIdent;
use cathop_proto::ClipboardEvent;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio::task::spawn_blocking;
use tokio::time::interval;

use crate::frontmost_app;
use thiserror::Error;

/// Shared, mutable suppression list. Service owns the canonical
/// `Arc<Mutex<HashSet<AppIdent>>>` and clones the handle into each
/// freshly-spawned [`ClipboardMonitor`]; mutations from
/// `Add/RemoveSuppressedApp` requests take effect immediately on
/// the next clipboard poll.
pub type SuppressionList = Arc<Mutex<HashSet<AppIdent>>>;

/// A single clipboard read must not outlive this. A Wayland data-transfer
/// pipe can stay open forever when the clipboard owner disappears, and the
/// poll loop awaits each read inline, so an unbounded wait would silently
/// stop clipboard sync until the daemon is restarted.
const POLL_TIMEOUT: Duration = Duration::from_secs(2);

/// Await `poll` for at most `timeout`, returning its output or `None` when
/// it did not finish. Extracted so the bounded-wait contract is testable
/// without a live compositor.
async fn bounded_poll<F, T>(timeout: Duration, poll: F) -> Option<T>
where
    F: std::future::Future<Output = T>,
{
    tokio::time::timeout(timeout, poll).await.ok()
}

/// A read that timed out keeps running, because a blocking call cannot be
/// cancelled. Cap how many may pile up: past this, the loop skips ticks
/// instead of spawning a thread every 500 ms forever.
const MAX_IN_FLIGHT_READS: usize = 4;

/// Whether another clipboard read may be started with `in_flight` reads
/// already outstanding.
fn can_start_poll(in_flight: usize) -> bool {
    in_flight < MAX_IN_FLIGHT_READS
}

/// Decrements the in-flight counter when a blocking read finishes, however
/// it finishes. Dropped by the read itself, so a timed-out read that is
/// still running keeps its slot until the underlying call returns.
struct InFlightGuard(Arc<AtomicUsize>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Stuck conditions (outstanding reads, wedged clipboard writes) repeat on
/// every tick or every inbound frame; warn at most once per window while
/// one holds.
const WARN_COOLDOWN: Duration = Duration::from_secs(60);

/// Rate limiter for warnings that would otherwise fire on every tick while
/// a stuck condition holds. Pure decision logic — callers pass `now`, so
/// the once-per-window contract is testable without sleeping. Mirrors
/// `connection::SendFailureLog`.
pub(crate) struct WarnLimiter {
    last: Option<Instant>,
    window: Duration,
}

impl WarnLimiter {
    pub(crate) const fn new(window: Duration) -> Self {
        Self { last: None, window }
    }

    /// `true` when `now` is at least `window` past the previous allowed
    /// warning (always `true` the first time); records `now` when allowing.
    pub(crate) fn allow(&mut self, now: Instant) -> bool {
        if self
            .last
            .is_some_and(|at| now.duration_since(at) < self.window)
        {
            return false;
        }
        self.last = Some(now);
        true
    }
}

/// Errors constructing a [`ClipboardMonitor`].
#[derive(Debug, Error)]
pub enum ClipboardMonitorError {
    #[error("failed to start clipboard monitor task: {0}")]
    SpawnFailed(String),
}

/// Clipboard monitor that watches for clipboard changes
pub struct ClipboardMonitor {
    event_rx: Receiver<ClipboardEvent>,
    _event_tx: Sender<ClipboardEvent>,
    last_content: Arc<Mutex<Option<String>>>,
    last_change: Arc<Mutex<Option<Instant>>>,
    enabled: Arc<Mutex<bool>>,
}

impl ClipboardMonitor {
    /// Construct without app-source suppression. Equivalent to
    /// `with_suppression(Default::default())` — provided as a
    /// convenience for callers that don't care about suppression
    /// (CLI smoke tests, future per-platform unit tests).
    pub fn new() -> Result<Self, ClipboardMonitorError> {
        Self::with_suppression(SuppressionList::default())
    }

    /// Construct a monitor that consults `suppression` on every
    /// detected clipboard change and skips both the emit AND the
    /// `last_content` update when [`frontmost_app::frontmost_app()`]
    /// reports an app whose [`AppIdent`] is in the list. Skipping
    /// the `last_content` update is intentional: it keeps the
    /// monitor "blind" to the suppressed content so a later non-
    /// suppressed copy of the same string still emits normally.
    pub fn with_suppression(suppression: SuppressionList) -> Result<Self, ClipboardMonitorError> {
        let (event_tx, event_rx) = mpsc::channel(16);
        let last_content: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let last_change: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let enabled = Arc::new(Mutex::new(true));

        let last_content_clone = last_content.clone();
        let last_change_clone = last_change.clone();
        let enabled_clone = enabled.clone();
        let event_tx_clone = event_tx.clone();
        let suppression_clone = suppression.clone();
        let in_flight = Arc::new(AtomicUsize::new(0));

        // Spawn monitoring task. Cadence: 100 ms on macOS (cheap
        // because `pasteboard_change_count_advanced` short-circuits
        // 99% of ticks via a single integer compare); 500 ms
        // elsewhere (no cheap precheck, full content read every
        // tick). Tighter cadence on macOS shrinks the
        // frontmost-app suppression race window from 500 ms →
        // 100 ms — the user would have to Cmd+Tab faster than
        // human reaction time after copying to defeat the check.
        #[cfg(target_os = "macos")]
        const POLL_MS: u64 = 100;
        #[cfg(not(target_os = "macos"))]
        const POLL_MS: u64 = 500;

        tokio::spawn(async move {
            let mut check_interval = interval(Duration::from_millis(POLL_MS));
            // Rate-limit the "cap reached" warning and remember when the
            // cap first held, so the log says how long reads have been
            // stuck instead of repeating a bare line every 500 ms.
            let mut cap_warn = WarnLimiter::new(WARN_COOLDOWN);
            let mut cap_stuck_since: Option<Instant> = None;

            loop {
                check_interval.tick().await;

                // Check if enabled
                let is_enabled = {
                    let enabled = enabled_clone.lock().unwrap();
                    *enabled
                };

                if !is_enabled {
                    continue;
                }

                // macOS: skip the expensive content-read entirely
                // when NSPasteboard.changeCount hasn't advanced
                // since last tick. This is the canonical clipboard-
                // monitor optimization (Maccy / Alfred / Paste all
                // do it). Single integer compare per idle tick.
                #[cfg(target_os = "macos")]
                if !pasteboard_change_count_advanced() {
                    continue;
                }

                // Read clipboard in blocking task
                let last_content_clone2 = last_content_clone.clone();
                let last_change_clone2 = last_change_clone.clone();
                let event_tx_clone2 = event_tx_clone.clone();
                let suppression_clone2 = suppression_clone.clone();

                // A read that timed out is still holding its thread. Keep
                // polling so a fresh connection can still see the
                // clipboard, but stop adding stuck reads to the pile.
                if !can_start_poll(in_flight.load(Ordering::Relaxed)) {
                    let now = Instant::now();
                    let since = *cap_stuck_since.get_or_insert(now);
                    let stuck_for = now.duration_since(since);
                    // This branch runs on every tick while the cap holds;
                    // warn at most once per window (the very first capped
                    // tick has nothing to report yet — the duration is 0).
                    if !stuck_for.is_zero() && cap_warn.allow(now) {
                        log::warn!(
                            "{MAX_IN_FLIGHT_READS} clipboard reads are still outstanding \
                             for {stuck_for:?}; skipping this tick"
                        );
                    }
                    continue;
                }
                cap_stuck_since = None;
                in_flight.fetch_add(1, Ordering::Relaxed);
                let guard = InFlightGuard(in_flight.clone());

                if bounded_poll(
                    POLL_TIMEOUT,
                    spawn_blocking(move || {
                        let _guard = guard;
                        // Create clipboard instance
                        let mut clipboard = match Clipboard::new() {
                            Ok(c) => c,
                            Err(e) => {
                                log::debug!("Failed to create clipboard: {e}");
                                return;
                            }
                        };

                        // Get current clipboard text
                        let current_text = match clipboard.get_text() {
                            Ok(text) => {
                                log::trace!("Clipboard text read: {} bytes", text.len());
                                text
                            }
                            Err(e) => {
                                // Clipboard might be empty or contain non-text data
                                log::trace!("Failed to get clipboard text: {e}");
                                return;
                            }
                        };

                        // Check if content changed. Two-phase so the
                        // frontmost-app lookup (which can shell out to
                        // swaymsg/hyprctl/osascript) never runs while
                        // `last_content`/`last_change` are held: an
                        // inbound `update_last_content` from the service
                        // task must not block behind the subprocess.
                        let (decision, concealed, suppressed) = decide_and_store(
                            &current_text,
                            &last_content_clone2,
                            &last_change_clone2,
                            || {
                                // App-source suppression: probes run only
                                // after we've decided the content might
                                // emit (see PollDecision::classify).
                                let concealed = is_concealed_clipboard();
                                let suppressed = if concealed {
                                    None
                                } else {
                                    is_suppressed(&suppression_clone2)
                                };
                                (concealed, suppressed)
                            },
                        );
                        match decision {
                            PollDecision::Unchanged => {}
                            PollDecision::Debounced => {
                                log::trace!("Clipboard changed but debounced (too recent)");
                            }
                            PollDecision::Suppressed if concealed => {
                                log::debug!(
                                    "clipboard change suppressed (concealed pasteboard type)"
                                );
                            }
                            PollDecision::Suppressed => {
                                if let Some(app) = suppressed.as_ref() {
                                    log::debug!(
                                        "clipboard change suppressed (frontmost app `{}`)",
                                        app.label()
                                    );
                                }
                            }
                            PollDecision::Emit => {
                                log::info!(
                                    "Clipboard changed, length: {} bytes",
                                    current_text.len()
                                );
                                let event = ClipboardEvent::Text(current_text);
                                let _ = event_tx_clone2.blocking_send(event);
                            }
                        }
                    }),
                )
                .await
                .is_none()
                {
                    // The blocking read is left behind: a Wayland
                    // data-transfer pipe can stay open forever when the
                    // clipboard source goes away, and Rust cannot cancel
                    // a blocking call. Skip this tick and keep polling so
                    // one stuck read cannot stop clipboard sync forever.
                    log::warn!(
                        "clipboard poll did not finish within {POLL_TIMEOUT:?}; skipping this tick"
                    );
                }
            }
        });

        Ok(Self {
            event_rx,
            _event_tx: event_tx,
            last_content,
            last_change,
            enabled,
        })
    }

    /// Receive the next clipboard event
    pub async fn recv(&mut self) -> Option<ClipboardEvent> {
        self.event_rx.recv().await
    }

    /// Enable clipboard monitoring
    pub fn enable(&self) {
        let mut enabled = self.enabled.lock().unwrap();
        *enabled = true;
        log::info!("Clipboard monitoring enabled");
    }

    /// Disable clipboard monitoring
    pub fn disable(&self) {
        let mut enabled = self.enabled.lock().unwrap();
        *enabled = false;
        log::info!("Clipboard monitoring disabled");
    }

    /// Update the last known clipboard content (called when we set the clipboard)
    /// This prevents detecting our own clipboard changes as external changes
    pub fn update_last_content(&self, content: String) {
        let mut last_content = self.last_content.lock().unwrap();
        let mut last_change = self.last_change.lock().unwrap();
        *last_content = Some(content);
        *last_change = Some(Instant::now());
    }
}

/// macOS password managers stamp `org.nspasteboard.ConcealedType`
/// on the general pasteboard so cooperating apps skip syncing
/// passwords. Returns `true` when that UTI is present on the
/// current pasteboard contents. Always `false` on non-macOS.
///
/// This is the standard "nspasteboard.com" convention — see
/// <https://nspasteboard.org/>.
#[cfg(target_os = "macos")]
fn is_concealed_clipboard() -> bool {
    use objc2_app_kit::NSPasteboard;
    use objc2_foundation::NSString;

    let pasteboard = NSPasteboard::generalPasteboard();
    let Some(types) = pasteboard.types() else {
        return false;
    };
    let concealed = NSString::from_str("org.nspasteboard.ConcealedType");
    types.iter().any(|t| t.isEqualToString(&concealed))
}

#[cfg(not(target_os = "macos"))]
fn is_concealed_clipboard() -> bool {
    false
}

/// If [`frontmost_app::frontmost_app()`] reports an app whose ident
/// is in the suppression list, return that ident. Otherwise return
/// `None`. Snapshotting the lock guard short keeps us from holding
/// the mutex across the platform call (which on Linux can shell
/// out to hyprctl/swaymsg).
fn is_suppressed(list: &SuppressionList) -> Option<AppIdent> {
    let snapshot: Vec<AppIdent> = {
        let Ok(guard) = list.lock() else {
            log::debug!("clipboard suppression: lock poisoned");
            return None;
        };
        if guard.is_empty() {
            log::debug!("clipboard suppression: list is empty");
            return None;
        }
        guard.iter().cloned().collect()
    };
    let active = frontmost_app::frontmost_app();
    log::debug!("clipboard suppression check: list={snapshot:?} active={active:?}");
    let active = active?;
    snapshot.into_iter().find(|s| s.matches(&active))
}

/// One poll cycle's decision. Phase 1 snapshots the shared state under
/// short locks and runs the suppression probes with NO locks held; phase 2
/// re-locks only to compare against the live state and store a
/// state-changing result.
///
/// Splitting the lock scope matters: [`is_suppressed`] can shell out to
/// `swaymsg`/`hyprctl`/`osascript` and wait, while the service task's
/// `update_last_content` takes these same mutexes on every inbound frame —
/// holding the locks across the subprocess stalled IPC and fan-out for its
/// whole duration.
///
/// The probes are gated on the phase-1 snapshot but classified against the
/// phase-2 live state; that is safe because the only other writer
/// (`update_last_content`) stamps `last_change = now`, so any state change
/// between the phases lands inside the 200 ms debounce window and
/// [`PollDecision::classify`] returns `Debounced` (or `Unchanged`) before
/// the probe inputs can matter.
///
/// Always advance `last_content` after a state-changing decision
/// (Suppressed or Emit), regardless of which suppression branch fired. The
/// earlier "blind to suppressed value" approach left `last_content` at the
/// previous emitted value, which made every subsequent 500ms poll see the
/// SAME suppressed content as "changed" and re-run the suppression check.
/// Any focus shift between polls (user alt-tabs after copying a password)
/// would then find a non-suppressed frontmost and leak the password.
/// `PollDecision::advances_state` pins this contract — see the unit tests
/// at the bottom of this file.
fn decide_and_store(
    current_text: &str,
    last_content: &Mutex<Option<String>>,
    last_change: &Mutex<Option<Instant>>,
    probes: impl FnOnce() -> (bool, Option<AppIdent>),
) -> (PollDecision, bool, Option<AppIdent>) {
    // Phase 1: consistent snapshot; guards drop at the end of this block,
    // before any (possibly slow) probe runs.
    let needs_decision = {
        let content = last_content.lock().unwrap();
        let change = last_change.lock().unwrap();
        let elapsed = change.as_ref().map(|t| t.elapsed());
        PollDecision::content_might_emit(current_text, content.as_deref(), elapsed)
    };
    let (concealed, suppressed) = if needs_decision {
        probes()
    } else {
        (false, None)
    };

    // Phase 2: lock only to compare and store.
    let mut content = last_content.lock().unwrap();
    let mut change = last_change.lock().unwrap();
    let last_change_elapsed = change.as_ref().map(|t| t.elapsed());
    let decision = PollDecision::classify(
        current_text,
        content.as_deref(),
        last_change_elapsed,
        concealed,
        suppressed.is_some(),
    );
    if decision.advances_state() {
        *content = Some(current_text.to_owned());
        *change = Some(Instant::now());
    }
    (decision, concealed, suppressed)
}

/// Returns `true` the first time it's called, and on every later
/// call where `NSPasteboard.generalPasteboard.changeCount` has
/// advanced since the previous call. Used as a cheap precheck so
/// the polling loop only invokes `arboard::Clipboard::get_text`
/// (which round-trips through `pboardd` via XPC) on ticks where
/// the pasteboard actually mutated.
///
/// `changeCount` reads are an Apple-blessed background-thread
/// operation — the property is designed for exactly this kind of
/// polling. No autorelease pool needed: the return value is a
/// primitive `NSInteger`, not an Objective-C object.
#[cfg(target_os = "macos")]
fn pasteboard_change_count_advanced() -> bool {
    use objc2_app_kit::NSPasteboard;
    use std::sync::atomic::{AtomicI64, Ordering};

    // Initial sentinel `i64::MIN` ensures the first call always
    // returns `true` so we read once at startup to seed the
    // diff-against-`last_content` machinery downstream.
    static LAST: AtomicI64 = AtomicI64::new(i64::MIN);

    let pb = NSPasteboard::generalPasteboard();
    let now = pb.changeCount() as i64;
    let prev = LAST.swap(now, Ordering::Relaxed);
    prev != now
}

/// Outcome of a single clipboard-poll cycle. Pulled into a pure
/// function so the focus-race invariant — "advance `last_content`
/// on every state-changing decision, even when we suppress" — is
/// pinned by unit tests rather than implicit in the closure
/// body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PollDecision {
    /// Current text equals last recorded — nothing to do.
    Unchanged,
    /// Content changed but the 200 ms debounce window from the
    /// previous advance hasn't elapsed yet.
    Debounced,
    /// Content changed, debounce passed, but suppression
    /// (concealed pasteboard or app-list match) tells us not to
    /// emit. State must still advance so subsequent polls don't
    /// re-check the same content and leak on a focus shift.
    Suppressed,
    /// Content changed, debounce passed, suppression cleared.
    /// Caller emits the event and advances state.
    Emit,
}

impl PollDecision {
    /// Cheap pre-flight: `true` when the next call to
    /// [`PollDecision::classify`] could return `Suppressed` or
    /// `Emit`. The poll loop uses this to skip the relatively
    /// expensive `is_concealed_clipboard()` / `frontmost_app()` /
    /// `is_suppressed()` calls when the content hasn't changed
    /// or the debounce window blocks emission anyway.
    fn content_might_emit(
        current_text: &str,
        last_content: Option<&str>,
        last_change_elapsed: Option<Duration>,
    ) -> bool {
        if last_content == Some(current_text) {
            return false;
        }
        last_change_elapsed.is_none_or(|d| d > Duration::from_millis(200))
    }

    /// Decide what to do with this poll cycle. Pure function — no
    /// I/O, no global state — so the focus-race invariant is
    /// expressible as a series of `assert_eq!` calls.
    fn classify(
        current_text: &str,
        last_content: Option<&str>,
        last_change_elapsed: Option<Duration>,
        concealed: bool,
        suppressed_match: bool,
    ) -> Self {
        if last_content == Some(current_text) {
            return Self::Unchanged;
        }
        let debounce_passed = last_change_elapsed.is_none_or(|d| d > Duration::from_millis(200));
        if !debounce_passed {
            return Self::Debounced;
        }
        if concealed || suppressed_match {
            Self::Suppressed
        } else {
            Self::Emit
        }
    }

    /// True when this decision must advance `last_content` /
    /// `last_change` in the caller. Both `Suppressed` and `Emit`
    /// are state-changing — the focus-race fix lives here.
    fn advances_state(self) -> bool {
        matches!(self, Self::Suppressed | Self::Emit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_unchanged_when_text_matches_last_content() {
        let d = PollDecision::classify(
            "secret",
            Some("secret"),
            Some(Duration::from_secs(60)),
            false,
            false,
        );
        assert_eq!(d, PollDecision::Unchanged);
        assert!(!d.advances_state());
    }

    #[test]
    fn classify_debounced_when_recent_change() {
        // Content differs but only 100ms since last advance —
        // hold off so a peer's set_clipboard echo doesn't bounce
        // back as a fresh local emit.
        let d = PollDecision::classify(
            "new",
            Some("old"),
            Some(Duration::from_millis(100)),
            false,
            false,
        );
        assert_eq!(d, PollDecision::Debounced);
        assert!(!d.advances_state());
    }

    #[test]
    fn classify_emit_when_changed_unsuppressed() {
        let d = PollDecision::classify(
            "new",
            Some("old"),
            Some(Duration::from_secs(1)),
            false,
            false,
        );
        assert_eq!(d, PollDecision::Emit);
        assert!(d.advances_state());
    }

    #[test]
    fn classify_emit_on_first_change() {
        // No prior advance: the first poll always falls through
        // to Emit (assuming nothing's suppressed) so the very
        // first clipboard read after startup is broadcast.
        let d = PollDecision::classify("first", None, None, false, false);
        assert_eq!(d, PollDecision::Emit);
    }

    #[test]
    fn classify_suppressed_when_concealed() {
        let d = PollDecision::classify(
            "password",
            Some("plain"),
            Some(Duration::from_secs(1)),
            true,
            false,
        );
        assert_eq!(d, PollDecision::Suppressed);
    }

    #[test]
    fn classify_suppressed_when_app_list_matches() {
        let d = PollDecision::classify(
            "password",
            Some("plain"),
            Some(Duration::from_secs(1)),
            false,
            true,
        );
        assert_eq!(d, PollDecision::Suppressed);
    }

    /// The focus-race invariant: a Suppressed decision MUST tell
    /// the caller to advance `last_content`. If this assert
    /// fails, the regression we hit live (1Password password
    /// leaks on Ghostty alt-tab after copy) is back.
    #[test]
    fn suppressed_decision_advances_state() {
        let d = PollDecision::classify(
            "password",
            Some("plain"),
            Some(Duration::from_secs(1)),
            false,
            true,
        );
        assert!(
            d.advances_state(),
            "Suppressed must advance last_content; otherwise the \
             same content gets re-checked on the next poll and a \
             focus shift between polls will leak the password."
        );
    }

    /// Companion: Unchanged and Debounced must NOT advance state.
    /// Advancing on Debounced would defeat the 200 ms window and
    /// turn every peer-driven clipboard sync into a fresh local
    /// emit (echo loop).
    #[test]
    fn non_state_changing_decisions_do_not_advance() {
        for (current, last, elapsed) in [
            ("same", Some("same"), Some(Duration::from_secs(1))),
            ("new", Some("old"), Some(Duration::from_millis(50))),
        ] {
            let d = PollDecision::classify(current, last, elapsed, false, false);
            assert!(
                !d.advances_state(),
                "{d:?} should not advance state (current={current:?} last={last:?} elapsed={elapsed:?})"
            );
        }
    }

    #[test]
    fn content_might_emit_skips_unchanged_and_debounced() {
        // Used by the poll loop to short-circuit the expensive
        // suppression probes. Same matrix as `classify`'s "no
        // emission possible" cases.
        assert!(!PollDecision::content_might_emit(
            "same",
            Some("same"),
            None
        ));
        assert!(!PollDecision::content_might_emit(
            "new",
            Some("old"),
            Some(Duration::from_millis(50))
        ));
        assert!(PollDecision::content_might_emit(
            "new",
            Some("old"),
            Some(Duration::from_secs(1))
        ));
        assert!(PollDecision::content_might_emit("new", None, None));
    }

    /// The poll loop must never wait on a stuck blocking read forever:
    /// that is exactly how a Wayland pipe left open by a vanished
    /// clipboard owner stopped sync until the daemon was restarted.
    #[tokio::test]
    async fn bounded_poll_gives_up_on_a_stuck_read() {
        let stalled = std::future::pending::<()>();
        assert_eq!(bounded_poll(Duration::from_millis(10), stalled).await, None);
    }

    #[tokio::test]
    async fn bounded_poll_returns_a_finished_read() {
        assert_eq!(
            bounded_poll(Duration::from_secs(5), async { 7 }).await,
            Some(7)
        );
    }

    /// Stuck reads must not be allowed to pile up one thread per tick.
    #[test]
    fn poll_starts_are_capped_while_reads_are_outstanding() {
        assert!(can_start_poll(0));
        assert!(can_start_poll(MAX_IN_FLIGHT_READS - 1));
        assert!(!can_start_poll(MAX_IN_FLIGHT_READS));
    }

    #[test]
    fn in_flight_guard_releases_its_slot_on_drop() {
        let counter = Arc::new(AtomicUsize::new(0));
        counter.fetch_add(1, Ordering::Relaxed);
        {
            let _guard = InFlightGuard(counter.clone());
            assert_eq!(counter.load(Ordering::Relaxed), 1);
        }
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }

    /// The service task's `update_last_content` must never wait behind the
    /// frontmost-app subprocess: suppression probes run while NO content
    /// lock is held. If the old lock-then-probe order were back, both
    /// `try_lock`s below would fail.
    #[test]
    fn suppression_probes_run_without_content_locks_held() {
        let last_content = Mutex::new(None::<String>);
        let last_change = Mutex::new(None::<Instant>);
        let (decision, concealed, suppressed) =
            decide_and_store("new", &last_content, &last_change, || {
                // Stands in for the swaymsg/hyprctl/osascript lookup.
                assert!(
                    last_content.try_lock().is_ok(),
                    "last_content locked during suppression probe"
                );
                assert!(
                    last_change.try_lock().is_ok(),
                    "last_change locked during suppression probe"
                );
                (false, None)
            });
        assert_eq!(decision, PollDecision::Emit);
        assert!(!concealed);
        assert!(suppressed.is_none());
        assert_eq!(*last_content.lock().unwrap(), Some("new".to_owned()));
    }

    /// Content that hasn't changed must not pay for the subprocess at all.
    #[test]
    fn probes_are_skipped_when_content_is_unchanged() {
        let last_content = Mutex::new(Some("same".to_owned()));
        let last_change = Mutex::new(Some(Instant::now()));
        let (decision, ..) = decide_and_store("same", &last_content, &last_change, || {
            panic!("suppression probe must not run for unchanged content");
        });
        assert_eq!(decision, PollDecision::Unchanged);
    }

    /// Observable suppression behaviour is unchanged by the lock reordering:
    /// a suppressed frontmost app still blocks local emission, and state
    /// still advances (focus-race contract).
    #[test]
    fn suppressed_probe_blocks_emission_and_advances_state() {
        let last_content = Mutex::new(Some("plain".to_owned()));
        let last_change = Mutex::new(Some(Instant::now() - Duration::from_secs(60)));
        let (decision, concealed, suppressed) =
            decide_and_store("secret", &last_content, &last_change, || {
                (false, Some(AppIdent::LinuxWayland("1password".to_owned())))
            });
        assert_eq!(decision, PollDecision::Suppressed);
        assert!(!concealed);
        assert!(suppressed.is_some());
        assert_eq!(*last_content.lock().unwrap(), Some("secret".to_owned()));
    }

    /// Stuck-condition warnings must fire at most once per window, not on
    /// every 500 ms tick while the condition holds. Pure logic: synthetic
    /// `Instant`s, no sleeps.
    #[test]
    fn warn_limiter_allows_first_warn_then_one_per_window() {
        let window = Duration::from_secs(60);
        let mut limiter = WarnLimiter::new(window);
        let t0 = Instant::now();
        assert!(limiter.allow(t0), "first warn is always allowed");
        assert!(!limiter.allow(t0 + Duration::from_secs(59)));
        assert!(limiter.allow(t0 + window));
        assert!(!limiter.allow(t0 + window + Duration::from_millis(1)));
        assert!(limiter.allow(t0 + window * 2));
    }
}
