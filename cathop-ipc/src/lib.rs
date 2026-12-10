use serde::{Deserialize, Serialize};
#[cfg(any(unix, windows))]
use std::{
    env,
    path::{Path, PathBuf},
};
use std::{env::VarError, io, net::SocketAddr};
use thiserror::Error;

mod connect_async;
mod listen;

pub use connect_async::{AsyncFrontendEventReader, AsyncFrontendRequestWriter, connect_async};
pub use listen::AsyncFrontendListener;

#[derive(Debug, Error)]
pub enum ConnectionError {
    #[error(transparent)]
    SocketPath(#[from] SocketPathError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("connection timed out")]
    Timeout,
    #[error("ipc auth token unavailable: `{0}`")]
    Token(#[source] IpcTokenError),
}

#[derive(Debug, Error)]
pub enum IpcTokenError {
    #[error("could not determine ipc token path: `{0}`")]
    Path(#[from] SocketPathError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("ipc token file has invalid content")]
    Invalid,
}

#[derive(Debug, Error)]
pub enum IpcListenerCreationError {
    #[error("could not determine socket-path: `{0}`")]
    SocketPath(#[from] SocketPathError),
    #[error("service already running!")]
    AlreadyRunning,
    #[error("failed to bind cathop socket: `{0}`")]
    Bind(io::Error),
    #[error("failed to set up the ipc auth token: `{0}`")]
    Token(#[from] IpcTokenError),
}

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("io error occurred: `{0}`")]
    Io(#[from] io::Error),
    #[error("invalid json: `{0}`")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Listen(#[from] IpcListenerCreationError),
}

pub const DEFAULT_PORT: u16 = 4252;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum AppIdent {
    MacBundle(String),
    WindowsExe(String),
    LinuxX11(String),
    LinuxWayland(String),
}

impl AppIdent {
    pub fn matches(&self, other: &AppIdent) -> bool {
        match (self, other) {
            (AppIdent::MacBundle(a), AppIdent::MacBundle(b))
            | (AppIdent::WindowsExe(a), AppIdent::WindowsExe(b))
            | (AppIdent::LinuxX11(a), AppIdent::LinuxX11(b))
            | (AppIdent::LinuxWayland(a), AppIdent::LinuxWayland(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        }
    }

    pub fn label(&self) -> String {
        match self {
            AppIdent::MacBundle(v) => format!("{v} (macOS bundle)"),
            AppIdent::WindowsExe(v) => format!("{v} (Windows)"),
            AppIdent::LinuxX11(v) => format!("{v} (X11)"),
            AppIdent::LinuxWayland(v) => format!("{v} (Wayland)"),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardSuppression {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub macos: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linux_wayland: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linux_x11: Vec<String>,
}

impl ClipboardSuppression {
    pub fn host(&self) -> &Vec<String> {
        match HostKind::current() {
            HostKind::MacBundle => &self.macos,
            HostKind::WindowsExe => &self.windows,
            HostKind::LinuxWayland => &self.linux_wayland,
            HostKind::LinuxX11 => &self.linux_x11,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.macos.is_empty()
            && self.windows.is_empty()
            && self.linux_wayland.is_empty()
            && self.linux_x11.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    MacBundle,
    WindowsExe,
    LinuxWayland,
    LinuxX11,
}

impl HostKind {
    pub fn current() -> Self {
        #[cfg(target_os = "macos")]
        {
            HostKind::MacBundle
        }
        #[cfg(windows)]
        {
            HostKind::WindowsExe
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            if std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty()) {
                HostKind::LinuxWayland
            } else {
                HostKind::LinuxX11
            }
        }
    }

    pub fn make_ident(self, value: String) -> AppIdent {
        match self {
            HostKind::MacBundle => AppIdent::MacBundle(value),
            HostKind::WindowsExe => AppIdent::WindowsExe(value),
            HostKind::LinuxWayland => AppIdent::LinuxWayland(value),
            HostKind::LinuxX11 => AppIdent::LinuxX11(value),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FrontendEvent {
    Invited {
        command: String,
        code: String,
        host_fingerprint: String,
        expires_in_secs: u64,
    },
    PeerAdded {
        peer: PeerRecord,
    },
    PeerRemoved {
        id: String,
    },
    Peers(Vec<PeerRecord>),
    Status {
        fingerprint: String,
        peers: Vec<PeerRuntimeSnapshot>,
    },
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FrontendRequest {
    /// Request an invite ticket. `host` optionally overrides the
    /// advertised `HOST` (or `HOST:PORT`) in the printed pair command.
    Invite {
        host: Option<String>,
    },
    Pair {
        endpoint: String,
        code: String,
    },
    Peers,
    Unpair {
        id: String,
    },
    Status,
}

#[cfg(any(unix, windows))]
const CATHOP_SOCKET_NAME: &str = "cathop-socket.sock";

#[derive(Debug, Error)]
pub enum SocketPathError {
    #[error("could not determine $XDG_RUNTIME_DIR: `{0}`")]
    XdgRuntimeDirNotFound(VarError),
    #[error("could not determine $HOME: `{0}`")]
    HomeDirNotFound(VarError),
}

#[cfg(all(unix, not(target_os = "macos")))]
pub fn default_socket_path() -> Result<PathBuf, SocketPathError> {
    let xdg_runtime_dir =
        env::var("XDG_RUNTIME_DIR").map_err(SocketPathError::XdgRuntimeDirNotFound)?;
    Ok(Path::new(xdg_runtime_dir.as_str()).join(CATHOP_SOCKET_NAME))
}

#[cfg(all(unix, target_os = "macos"))]
pub fn default_socket_path() -> Result<PathBuf, SocketPathError> {
    let home = env::var("HOME").map_err(SocketPathError::HomeDirNotFound)?;
    Ok(Path::new(home.as_str()).join(CATHOP_SOCKET_NAME))
}

#[cfg(windows)]
pub fn default_socket_path() -> Result<PathBuf, SocketPathError> {
    let home = env::var("USERPROFILE").map_err(SocketPathError::HomeDirNotFound)?;
    Ok(Path::new(home.as_str()).join(CATHOP_SOCKET_NAME))
}

/// Wire envelope for every frontend request: the daemon-generated
/// IPC auth token plus the request itself. A legacy (pre-auth) line
/// carrying only the request also decodes, with an empty token,
/// which the listener rejects.
#[cfg(any(unix, windows))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct AuthedRequest {
    #[serde(default)]
    pub(crate) token: String,
    pub(crate) request: FrontendRequest,
}

/// Decode one request line, accepting both the authenticated
/// envelope and a legacy bare-request line (token left empty).
#[cfg(any(unix, windows))]
pub(crate) fn decode_request_line(line: &str) -> Result<AuthedRequest, serde_json::Error> {
    let value: serde_json::Value = serde_json::from_str(line)?;
    if value.get("request").is_some() {
        serde_json::from_value(value)
    } else {
        let request: FrontendRequest = serde_json::from_value(value)?;
        Ok(AuthedRequest {
            token: String::new(),
            request,
        })
    }
}

#[cfg(any(unix, windows))]
const CATHOP_TOKEN_NAME: &str = "cathop-ipc-token";
/// Hex-encoded token length (32 bytes).
#[cfg(any(unix, windows))]
const TOKEN_HEX_LEN: usize = 64;

/// Path of the IPC auth token file, next to the IPC socket.
#[cfg(any(unix, windows))]
pub fn ipc_token_path() -> Result<PathBuf, SocketPathError> {
    default_socket_path().map(|p| p.with_file_name(CATHOP_TOKEN_NAME))
}

/// Generate the fresh random 32-byte daemon IPC token.
#[cfg(any(unix, windows))]
pub(crate) fn generate_ipc_token() -> [u8; 32] {
    use rand::RngCore;
    let mut token = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token);
    token
}

#[cfg(any(unix, windows))]
pub(crate) fn encode_token_hex(token: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(TOKEN_HEX_LEN);
    for byte in token {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

#[cfg(any(unix, windows))]
pub(crate) fn decode_token_hex(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != TOKEN_HEX_LEN {
        return None;
    }
    let mut token = [0u8; 32];
    for (i, chunk) in bytes.chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        token[i] = (hi * 16 + lo) as u8;
    }
    Some(token)
}

/// Persist the daemon token next to the IPC socket with owner-only
/// permissions, returning the file path. Called right after the
/// listener binds so CLI clients connecting through the retry loop
/// always observe a current token.
#[cfg(any(unix, windows))]
pub(crate) fn persist_ipc_token(token: &[u8; 32]) -> Result<PathBuf, IpcTokenError> {
    let path = ipc_token_path()?;
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?
    };
    #[cfg(windows)]
    let file = std::fs::File::create(&path)?;
    use std::io::Write;
    let mut file = file;
    writeln!(file, "{}", encode_token_hex(token))?;
    Ok(path)
}

/// Load the current daemon IPC token (hex) for CLI-side requests.
#[cfg(any(unix, windows))]
pub fn load_ipc_token() -> Result<String, IpcTokenError> {
    let path = ipc_token_path()?;
    let raw = std::fs::read_to_string(&path)?;
    let hex = raw.trim();
    if decode_token_hex(hex).is_none() {
        return Err(IpcTokenError::Invalid);
    }
    Ok(hex.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRecord {
    pub id: String,
    pub fingerprint: String,
    #[serde(default = "default_true")]
    pub clipboard_send: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerRuntimeSnapshot {
    pub id: String,
    pub fingerprint: String,
    pub clipboard_send: bool,
    pub connected: bool,
    pub active_addr: Option<SocketAddr>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_requests_round_trip() {
        for request in [
            FrontendRequest::Invite { host: None },
            FrontendRequest::Invite {
                host: Some("192.168.1.5:9000".into()),
            },
            FrontendRequest::Pair {
                endpoint: "desktop.local:4252".into(),
                code: "123456".into(),
            },
            FrontendRequest::Peers,
            FrontendRequest::Unpair {
                id: "192.168.1.20:4252".into(),
            },
            FrontendRequest::Status,
        ] {
            let json = serde_json::to_string(&request).unwrap();
            assert_eq!(
                serde_json::from_str::<FrontendRequest>(&json).unwrap(),
                request
            );
        }
    }

    #[test]
    fn peer_events_round_trip() {
        let event = FrontendEvent::Status {
            fingerprint: "abcd".into(),
            peers: vec![PeerRuntimeSnapshot {
                id: "192.168.1.20:4252".into(),
                fingerprint: "abcd".into(),
                clipboard_send: true,
                connected: true,
                active_addr: Some("192.168.1.20:53000".parse().unwrap()),
            }],
        };
        let json = serde_json::to_string(&event).unwrap();
        assert_eq!(serde_json::from_str::<FrontendEvent>(&json).unwrap(), event);
    }

    #[test]
    fn invited_event_round_trips_code_and_fingerprint() {
        let event = FrontendEvent::Invited {
            command: "cathop pair 192.168.1.20:4252 123456".into(),
            code: "123456".into(),
            host_fingerprint: "ab:cd".into(),
            expires_in_secs: 180,
        };
        let json = serde_json::to_string(&event).unwrap();
        assert_eq!(serde_json::from_str::<FrontendEvent>(&json).unwrap(), event);
    }

    #[test]
    fn authed_request_round_trips_token_and_request() {
        let wire = AuthedRequest {
            token: "ab".repeat(32),
            request: FrontendRequest::Peers,
        };
        let json = serde_json::to_string(&wire).unwrap();
        let decoded: AuthedRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.token, wire.token);
        assert_eq!(decoded.request, FrontendRequest::Peers);
    }

    #[test]
    fn authed_request_without_token_decodes_as_empty_token() {
        // A legacy (pre-auth) request line carries no `token` field;
        // the listener treats an empty token as unauthorized rather
        // than as a parse error.
        let legacy = serde_json::to_string(&FrontendRequest::Invite { host: None }).unwrap();
        let decoded: AuthedRequest = decode_request_line(&legacy).expect("decode legacy line");
        assert_eq!(decoded.token, "");
        assert_eq!(decoded.request, FrontendRequest::Invite { host: None });
    }

    #[test]
    fn token_hex_round_trips() {
        let token = generate_ipc_token();
        let hex = encode_token_hex(&token);
        assert_eq!(hex.len(), 64);
        assert_eq!(decode_token_hex(&hex), Some(token));
        assert!(decode_token_hex("zz").is_none());
    }
}
