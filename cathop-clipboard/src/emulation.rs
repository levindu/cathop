use arboard::Clipboard;
use cathop_proto::ClipboardEvent;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::task::spawn_blocking;

use crate::monitor::WarnLimiter;

#[derive(Debug, Error)]
pub enum ClipboardError {
    #[error("Failed to access clipboard: {0}")]
    Access(String),
    #[error("Failed to set clipboard: {0}")]
    Set(String),
    #[error("Timed out setting clipboard after {0:?}")]
    Timeout(Duration),
}

/// A wedged compositor can leave the blocking `set_text` join waiting
/// forever; bound it so the single-task service loop (IPC, frames,
/// shutdown) never freezes behind the clipboard write. Same contract as
/// the monitor's `POLL_TIMEOUT`: a blocking call cannot be cancelled, so
/// a timed-out write is abandoned in the background, not killed.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Without a bound, a wedged compositor would warn once per inbound frame;
/// keep timeout warnings to at most one a minute while it stays stuck.
const WRITE_WARN_COOLDOWN: Duration = Duration::from_secs(60);

/// Shared by every instance (the daemon runs one). Consulted only on the
/// timeout path, so a plain `std` mutex is enough.
static WRITE_WARN: Mutex<WarnLimiter> = Mutex::new(WarnLimiter::new(WRITE_WARN_COOLDOWN));

/// Run `write` on the blocking pool, giving up after `timeout`. Extracted
/// as the seam for the bounded-write contract: a writer that blocks past
/// the bound returns [`ClipboardError::Timeout`] instead of hanging the
/// caller, with no compositor required to test it.
async fn bounded_write<F>(timeout: Duration, write: F) -> Result<(), ClipboardError>
where
    F: FnOnce() -> Result<(), ClipboardError> + Send + 'static,
{
    // `spawn_blocking` spawns eagerly and cannot be cancelled, so on
    // timeout the JoinHandle is dropped and the write finishes in the
    // background (mirrors the monitor's `bounded_poll` + `InFlightGuard`).
    match tokio::time::timeout(timeout, spawn_blocking(write)).await {
        Ok(joined) => {
            joined.map_err(|e| ClipboardError::Access(format!("Task join error: {e}")))?
        }
        Err(_elapsed) => {
            if WRITE_WARN.lock().unwrap().allow(Instant::now()) {
                log::warn!("clipboard write did not finish within {timeout:?}; abandoning it");
            } else {
                log::debug!("clipboard write did not finish within {timeout:?}; abandoning it");
            }
            Err(ClipboardError::Timeout(timeout))
        }
    }
}

/// Clipboard emulation that sets clipboard content
#[derive(Clone)]
pub struct ClipboardEmulation {
    // Use Arc<Mutex<>> to share clipboard across threads
    clipboard: Arc<Mutex<Option<Clipboard>>>,
}

impl ClipboardEmulation {
    pub fn new() -> Result<Self, ClipboardError> {
        // Try to create initial clipboard instance
        let clipboard = match Clipboard::new() {
            Ok(c) => Some(c),
            Err(e) => {
                log::warn!("Failed to create clipboard instance: {e}");
                None
            }
        };

        Ok(Self {
            clipboard: Arc::new(Mutex::new(clipboard)),
        })
    }

    /// Set clipboard content from a clipboard event.
    ///
    /// The blocking `set_text` join is bounded by [`WRITE_TIMEOUT`] so a
    /// compositor that stops answering cannot freeze the whole service
    /// loop. On timeout the write is abandoned, warned at most once per
    /// [`WRITE_WARN_COOLDOWN`], and reported as [`ClipboardError::Timeout`].
    pub async fn set(&self, event: ClipboardEvent) -> Result<(), ClipboardError> {
        match event {
            ClipboardEvent::Text(text) => {
                let clipboard_arc = self.clipboard.clone();

                bounded_write(WRITE_TIMEOUT, move || {
                    let mut clipboard_guard = clipboard_arc.lock().unwrap();

                    // Try to get or create clipboard
                    let clipboard = match clipboard_guard.as_mut() {
                        Some(c) => c,
                        None => {
                            // Try to create a new clipboard instance
                            match Clipboard::new() {
                                Ok(c) => {
                                    *clipboard_guard = Some(c);
                                    clipboard_guard.as_mut().unwrap()
                                }
                                Err(e) => {
                                    return Err(ClipboardError::Access(format!("{e}")));
                                }
                            }
                        }
                    };

                    // Set clipboard text
                    clipboard
                        .set_text(text.clone())
                        .map_err(|e| ClipboardError::Set(format!("{e}")))?;

                    log::debug!("Clipboard set, length: {} bytes", text.len());
                    Ok(())
                })
                .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer wedged on a compositor that never answers must not hang
    /// the caller: the bounded call reports a timeout while the blocking
    /// task is still stuck. The stuck task is released afterwards so the
    /// test runtime can shut down cleanly.
    #[tokio::test]
    async fn bounded_write_gives_up_on_a_writer_blocked_past_the_bound() {
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let result = bounded_write(Duration::from_millis(25), move || {
            // Stands in for `set_text` waiting on a dead compositor;
            // released only after the bounded call has returned.
            let _ = release_rx.recv();
            Ok(())
        })
        .await;
        assert!(
            matches!(result, Err(ClipboardError::Timeout(_))),
            "expected a timeout, got {result:?}"
        );
        drop(release_tx);
    }

    #[tokio::test]
    async fn bounded_write_returns_a_write_that_finishes_in_time() {
        let result = bounded_write(Duration::from_secs(5), || Ok(())).await;
        assert!(result.is_ok(), "expected Ok, got {result:?}");
    }
}
