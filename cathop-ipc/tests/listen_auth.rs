//! Integration tests for the IPC listener: token authentication,
//! `write_all` broadcast semantics, dead-client pruning, and token
//! file permissions. Unix only — the listener binds a real Unix
//! domain socket at `XDG_RUNTIME_DIR`.
#![cfg(unix)]

use std::{
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::Duration,
};

use cathop_ipc::{AsyncFrontendListener, FrontendEvent, FrontendRequest, connect_async};
use futures::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Tests mutate `XDG_RUNTIME_DIR`, so they must not run in parallel.
fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Run the test body with `XDG_RUNTIME_DIR` pointed at a fresh temp
/// dir; restored on drop. Holds the env lock for its whole lifetime
/// so parallel tests never observe a foreign runtime dir.
struct RuntimeDir {
    dir: tempfile::TempDir,
    previous: Option<String>,
    _guard: std::sync::MutexGuard<'static, ()>,
}

impl Drop for RuntimeDir {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var("XDG_RUNTIME_DIR", value),
            None => std::env::remove_var("XDG_RUNTIME_DIR"),
        }
    }
}

fn runtime_dir() -> RuntimeDir {
    let guard = env_lock();
    let dir = tempfile::tempdir().expect("tempdir");
    let previous = std::env::var("XDG_RUNTIME_DIR").ok();
    std::env::set_var("XDG_RUNTIME_DIR", dir.path());
    RuntimeDir {
        dir,
        previous,
        _guard: guard,
    }
}

async fn next_request(
    listener: &mut AsyncFrontendListener,
    timeout: Duration,
) -> Option<Result<FrontendRequest, cathop_ipc::IpcError>> {
    tokio::time::timeout(timeout, listener.next())
        .await
        .ok()
        .flatten()
}

async fn wait_connect(path: &Path) -> tokio::net::UnixStream {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(stream) = tokio::net::UnixStream::connect(path).await {
                return stream;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("connect to ipc socket")
}

#[tokio::test]
async fn bad_token_gets_error_event_and_is_not_served() {
    let _runtime = runtime_dir();
    let runtime_dir: PathBuf = _runtime.dir.path().to_path_buf();
    let mut listener = AsyncFrontendListener::new().await.unwrap();
    let socket_path = runtime_dir.join("cathop-socket.sock");
    let stream = wait_connect(&socket_path).await;
    let (mut rx, mut tx) = tokio::io::split(stream);

    // Wrong token: must not reach the request stream...
    let request_json = serde_json::to_value(&FrontendRequest::Peers).unwrap();
    let bad = serde_json::to_string(&serde_json::json!({
        "token": "0".repeat(64),
        "request": request_json.clone(),
    }))
    .unwrap();
    tx.write_all(format!("{bad}\n").as_bytes()).await.unwrap();
    // ...driving the listener processes the line (spawning the error
    // reply) without surfacing a request...
    assert!(
        next_request(&mut listener, Duration::from_millis(200))
            .await
            .is_none(),
        "a bad-token request must not surface as a request"
    );
    // ...but the client must be answered with an error event.
    let line = read_line(&mut rx).await;
    let event: FrontendEvent = serde_json::from_str(&line).unwrap();
    match event {
        FrontendEvent::Error(msg) => assert!(msg.contains("unauthorized"), "got: {msg}"),
        other => panic!("expected error event, got {other:?}"),
    }

    // Missing token entirely (legacy line): same rejection.
    let legacy = serde_json::to_string(&FrontendRequest::Peers).unwrap();
    tx.write_all(format!("{legacy}\n").as_bytes())
        .await
        .unwrap();
    assert!(
        next_request(&mut listener, Duration::from_millis(200))
            .await
            .is_none(),
        "a legacy request must not surface as a request"
    );
    let line = read_line(&mut rx).await;
    let event: FrontendEvent = serde_json::from_str(&line).unwrap();
    assert!(matches!(event, FrontendEvent::Error(_)));

    // Good token: served.
    let token = cathop_ipc::load_ipc_token().unwrap();
    let good = serde_json::to_string(&serde_json::json!({
        "token": token,
        "request": request_json,
    }))
    .unwrap();
    tx.write_all(format!("{good}\n").as_bytes()).await.unwrap();
    let request = next_request(&mut listener, Duration::from_secs(2))
        .await
        .expect("good-token request served");
    assert_eq!(request.unwrap(), FrontendRequest::Peers);
}

#[tokio::test]
async fn token_file_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let _runtime = runtime_dir();
    let runtime_dir: PathBuf = _runtime.dir.path().to_path_buf();
    AsyncFrontendListener::new().await.unwrap();
    let token_path = runtime_dir.join("cathop-ipc-token");
    let mode = std::fs::metadata(&token_path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600, "token file must be 0600");
    // And it must be the token the CLI would load.
    assert!(cathop_ipc::load_ipc_token().is_ok());
}

#[tokio::test]
async fn broadcast_delivers_full_json_line_to_slow_reader() {
    let _runtime = runtime_dir();
    let runtime_dir: PathBuf = _runtime.dir.path().to_path_buf();
    let mut listener = AsyncFrontendListener::new().await.unwrap();
    let socket_path = runtime_dir.join("cathop-socket.sock");
    let stream = wait_connect(&socket_path).await;
    let (mut rx, _tx) = tokio::io::split(stream);
    // Drive accept so the client is registered before broadcasting.
    let _ = next_request(&mut listener, Duration::from_millis(100)).await;
    assert_eq!(listener.connected_clients(), 1);

    // ~1 MiB event: far beyond the socket buffer, so a single `write`
    // would land a partial JSON line. The client reads slowly, in
    // small chunks, while the broadcast future stays pinned until
    // fully written.
    let event = FrontendEvent::Peers(
        std::iter::repeat_with(|| cathop_ipc::PeerRecord {
            id: "192.168.1.20:4252".to_owned(),
            fingerprint: "ab:cd".repeat(40),
            clipboard_send: true,
        })
        .take(2000)
        .collect(),
    );
    let broadcast = listener.broadcast(event.clone());
    tokio::pin!(broadcast);
    let mut broadcast_done = false;

    let mut received = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        tokio::select! {
            _ = &mut broadcast, if !broadcast_done => {
                broadcast_done = true;
            }
            read = rx.read(&mut chunk) => {
                let n = read.unwrap();
                assert!(n > 0);
                received.extend_from_slice(&chunk[..n]);
                if received.contains(&b'\n') {
                    break;
                }
            }
        }
    }

    let line = String::from_utf8_lossy(&received);
    let line = line.trim_end();
    let decoded: FrontendEvent =
        serde_json::from_str(line).expect("client must receive one complete, valid JSON line");
    assert_eq!(decoded, event);
}

#[tokio::test]
async fn closed_client_is_pruned_from_broadcast_list() {
    let _runtime = runtime_dir();
    let runtime_dir: PathBuf = _runtime.dir.path().to_path_buf();
    let mut listener = AsyncFrontendListener::new().await.unwrap();
    let socket_path = runtime_dir.join("cathop-socket.sock");
    let stream = wait_connect(&socket_path).await;
    drop(stream);
    // Drive accept + disconnect detection.
    let _ = next_request(&mut listener, Duration::from_millis(100)).await;
    assert_eq!(
        listener.connected_clients(),
        0,
        "a hung-up client must not linger in the broadcast list"
    );
}

/// `connect_async` sends token-authenticated requests that the
/// listener accepts.
#[tokio::test]
async fn connect_async_round_trips_authed_request() {
    let _runtime = runtime_dir();
    let runtime_dir: PathBuf = _runtime.dir.path().to_path_buf();
    let mut listener = AsyncFrontendListener::new().await.unwrap();
    let socket_path = runtime_dir.join("cathop-socket.sock");
    let _stream = wait_connect(&socket_path).await;

    let (_reader, mut writer) = connect_async(Some(Duration::from_secs(2)))
        .await
        .expect("connect with token");
    writer
        .request(FrontendRequest::Status)
        .await
        .expect("write authed request");

    let request = next_request(&mut listener, Duration::from_secs(2))
        .await
        .expect("request served");
    assert_eq!(request.unwrap(), FrontendRequest::Status);
}

async fn read_line<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> String {
    use tokio::io::AsyncBufReadExt;
    let mut reader = tokio::io::BufReader::new(stream);
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut line))
        .await
        .expect("reply within timeout")
        .expect("read reply");
    line
}
