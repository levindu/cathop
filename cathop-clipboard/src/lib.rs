//! Clipboard monitoring, emulation, and suppression-list detection for cathop.
//!
//! The [`monitor`] polls the local clipboard for changes, consults a
//! shared suppression list (via [`frontmost_app`]) before emitting, and
//! routes events to the daemon. [`emulation`] applies incoming clipboard
//! content to the local clipboard.

pub mod emulation;
pub mod frontmost_app;
pub mod monitor;

pub use emulation::{ClipboardEmulation, ClipboardError};
pub use monitor::{ClipboardMonitor, SuppressionList};
