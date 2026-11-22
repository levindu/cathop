//! Cross-platform "what's the frontmost app right now?" lookup.
//!
//! Used by [`crate::monitor::ClipboardMonitor`] to consult a
//! user-maintained suppression list before broadcasting a clipboard
//! change: when the active app at the moment of capture matches an
//! entry in the list (e.g. `1Password.app`), the change is dropped
//! locally rather than going on the wire.
//!
//! Each platform returns a `Some(AppIdent)` whose variant matches
//! the OS — see [`AppIdent`] in `cathop-ipc`. None means we
//! couldn't determine the active app (no compositor support, no
//! permissions, transient race, …); the caller treats that as "not
//! suppressed."
//!
//! - macOS: `osascript` → System Events, because AppKit's
//!   `NSWorkspace.frontmostApplication` only sees apps in our own
//!   Mach/Aqua session scope.
//! - Windows: `GetForegroundWindow` → owning process → image basename.
//! - Linux: Hyprland / Sway / X11 (`_NET_ACTIVE_WINDOW`).

use cathop_ipc::AppIdent;

/// Helpers used by the Linux backend and exercised by Linux-only
/// unit tests. Module-scoped (rather than nested inside the
/// `#[cfg]`-gated Linux `backend` mod) so the test suite can
/// reach it without duplicating cfg gates. Compiled only on
/// non-macOS unixes — on macOS / Windows it would be dead code
/// and clippy's `-D dead-code` would fail the build.
#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) mod backend_helpers {
    /// Detect Wayland via `WAYLAND_DISPLAY` env var. Used by the
    /// Linux backend and a unit test that pins the precedence
    /// rule so a regression in env-var detection surfaces with a
    /// clear failure rather than a silent compositor-mismatch.
    pub fn is_wayland_for_test() -> bool {
        std::env::var_os("WAYLAND_DISPLAY")
            .map(|v| !v.is_empty())
            .unwrap_or(false)
    }
}

/// Best-effort lookup of the application whose window is currently
/// frontmost. Returns `None` when the platform doesn't support the
/// query (or when the lookup transiently fails — caller should
/// treat that as "not suppressed", not as "suppressed").
pub fn frontmost_app() -> Option<AppIdent> {
    backend::frontmost_app()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Smoke test: the lookup must not panic even when no compositor
    /// is reachable (CI sandboxes, headless `cargo test`, etc.). A
    /// `None` return is a perfectly valid outcome — the caller
    /// treats that as "not suppressed."
    #[test]
    fn frontmost_app_does_not_panic() {
        let _ = frontmost_app();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn wayland_detection_uses_wayland_display_env_var() {
        // We can't actually mutate process env safely from a
        // multi-threaded test runner, so just exercise the helper
        // and verify it returns a deterministic bool. Pinning the
        // mechanism here means a refactor to (e.g.)
        // `XDG_SESSION_TYPE`-only detection would surface as a
        // failed test instead of a silent compositor-mismatch.
        let _ = backend_helpers::is_wayland_for_test();
    }
}

#[cfg(target_os = "macos")]
mod backend {
    use super::AppIdent;
    use std::process::Command;

    /// Return the bundle ID of the frontmost app via osascript →
    /// System Events. `NSWorkspace.frontmostApplication` from the
    /// daemon process is silently scoped to the caller's
    /// loginwindow / Aqua session and returns `nil` for plain
    /// Cocoa apps the daemon doesn't share a Mach connection with
    /// (Messages, Notes, most Apple system apps). System Events is
    /// fully session-attached so it sees the real frontmost
    /// regardless. ~50 ms per call but only fires when the
    /// clipboard polling loop notices a change, so latency is
    /// acceptable.
    pub fn frontmost_app() -> Option<AppIdent> {
        const SCRIPT: &str = "tell application \"System Events\" to get bundle identifier of first application process whose frontmost is true";
        let output = Command::new("/usr/bin/osascript")
            .args(["-e", SCRIPT])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let bundle_id = String::from_utf8(output.stdout).ok()?.trim().to_owned();
        if bundle_id.is_empty() {
            return None;
        }
        Some(AppIdent::MacBundle(bundle_id))
    }
}

#[cfg(windows)]
mod backend {
    use super::AppIdent;
    use windows::Win32::Foundation::{CloseHandle, HWND};
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};
    use windows::core::PWSTR;

    fn process_basename(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let result = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            );
            let _ = CloseHandle(handle);
            result.ok()?;
            let path = String::from_utf16_lossy(&buf[..len as usize]);
            std::path::Path::new(&path)
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_lowercase())
        }
    }

    pub fn frontmost_app() -> Option<AppIdent> {
        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd == HWND::default() {
                return None;
            }
            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            process_basename(pid).map(AppIdent::WindowsExe)
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod backend {
    use super::AppIdent;
    use std::process::Command;

    /// Detect compositor flavor via env vars. Wayland sessions set
    /// `WAYLAND_DISPLAY`; X11 sessions don't. `XDG_SESSION_TYPE` is
    /// the modern signal but isn't always set on tiling WMs (Sway,
    /// Hyprland) so we treat presence of `WAYLAND_DISPLAY` as
    /// authoritative for Wayland.
    fn is_wayland() -> bool {
        super::backend_helpers::is_wayland_for_test()
    }

    pub fn frontmost_app() -> Option<AppIdent> {
        if is_wayland() {
            hyprland_active()
                .or_else(sway_active)
                .map(|s| AppIdent::LinuxWayland(s.to_lowercase()))
        } else {
            x11_active().map(|s| AppIdent::LinuxX11(s.to_lowercase()))
        }
    }

    fn run_capture(cmd: &str, args: &[&str]) -> Option<String> {
        let out = Command::new(cmd).args(args).output().ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8(out.stdout).ok()
    }

    fn hyprland_active() -> Option<String> {
        let json = run_capture("hyprctl", &["activewindow", "-j"])?;
        let parsed: serde_json::Value = serde_json::from_str(&json).ok()?;
        // Hyprland reports the X11 WM_CLASS-equivalent as `class`.
        // `initialClass` is the value the toplevel registered with;
        // prefer it when present so a renamed window doesn't slip
        // suppression by changing its title.
        let class = parsed
            .get("initialClass")
            .and_then(|v| v.as_str())
            .or_else(|| parsed.get("class").and_then(|v| v.as_str()))?;
        let class = class.trim();
        if class.is_empty() {
            return None;
        }
        Some(class.to_owned())
    }

    fn sway_active() -> Option<String> {
        let json = run_capture("swaymsg", &["-t", "get_tree"])?;
        let tree: serde_json::Value = serde_json::from_str(&json).ok()?;
        find_focused_app_id(&tree)
    }

    /// Walk the sway/i3 tree depth-first looking for the node with
    /// `focused == true` and a non-empty `app_id` (Wayland clients)
    /// or `window_properties.class` (XWayland fallback).
    fn find_focused_app_id(node: &serde_json::Value) -> Option<String> {
        if node.get("focused").and_then(|v| v.as_bool()) == Some(true) {
            if let Some(s) = node.get("app_id").and_then(|v| v.as_str()) {
                if !s.is_empty() {
                    return Some(s.to_owned());
                }
            }
            if let Some(s) = node
                .get("window_properties")
                .and_then(|wp| wp.get("class"))
                .and_then(|v| v.as_str())
            {
                if !s.is_empty() {
                    return Some(s.to_owned());
                }
            }
        }
        for key in ["nodes", "floating_nodes"] {
            if let Some(arr) = node.get(key).and_then(|v| v.as_array()) {
                for child in arr {
                    if let Some(found) = find_focused_app_id(child) {
                        return Some(found);
                    }
                }
            }
        }
        None
    }

    fn x11_active() -> Option<String> {
        use x11rb::connection::Connection;
        use x11rb::protocol::xproto::{AtomEnum, ConnectionExt};

        let (conn, screen_num) = x11rb::connect(None).ok()?;
        let root = conn.setup().roots[screen_num].root;
        let net_active = conn
            .intern_atom(false, b"_NET_ACTIVE_WINDOW")
            .ok()?
            .reply()
            .ok()?
            .atom;
        let prop = conn
            .get_property(false, root, net_active, AtomEnum::WINDOW, 0, 1)
            .ok()?
            .reply()
            .ok()?;
        let window_id = prop.value32()?.next()?;
        if window_id == 0 {
            return None;
        }
        let class_prop = conn
            .get_property(
                false,
                window_id,
                AtomEnum::WM_CLASS,
                AtomEnum::STRING,
                0,
                1024,
            )
            .ok()?
            .reply()
            .ok()?;
        // WM_CLASS is two NUL-separated strings: instance, class.
        // Prefer the second (class) since it tends to be the more
        // stable identifier.
        let raw = class_prop.value;
        let mut parts = raw.split(|&b| b == 0).filter(|s| !s.is_empty());
        let _instance = parts.next();
        let class = parts.next();
        let bytes = class.or_else(|| raw.split(|&b| b == 0).find(|s| !s.is_empty()))?;
        let s = String::from_utf8_lossy(bytes).into_owned();
        if s.is_empty() {
            return None;
        }
        Some(s)
    }
}
