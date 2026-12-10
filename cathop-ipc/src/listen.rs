use futures::{Stream, StreamExt};
#[cfg(unix)]
use std::path::PathBuf;
use std::{
    io::ErrorKind,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::sync::Mutex as AsyncMutex;
use tokio_stream::wrappers::LinesStream;

#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(unix)]
use tokio::net::UnixStream;

#[cfg(windows)]
use tokio::net::TcpListener;
#[cfg(windows)]
use tokio::net::TcpStream;

use crate::{
    FrontendEvent, FrontendRequest, IpcError, IpcListenerCreationError, decode_request_line,
    generate_ipc_token, persist_ipc_token,
};

/// One connected CLI client: its request lines plus the write half
/// used for replies and broadcasts. Kept together so a dead client
/// can be pruned as a unit (a closed CLI previously stayed in the
/// broadcast list forever) and so auth errors can be answered to the
/// offending connection only.
struct FrontendClient {
    #[cfg(unix)]
    lines: LinesStream<BufReader<ReadHalf<UnixStream>>>,
    #[cfg(windows)]
    lines: LinesStream<BufReader<ReadHalf<TcpStream>>>,
    #[cfg(unix)]
    tx: Arc<AsyncMutex<WriteHalf<UnixStream>>>,
    #[cfg(windows)]
    tx: Arc<AsyncMutex<WriteHalf<TcpStream>>>,
}

impl FrontendClient {
    #[cfg(unix)]
    fn new(stream: UnixStream) -> Self {
        let (rx, tx) = tokio::io::split(stream);
        Self {
            lines: LinesStream::new(BufReader::new(rx).lines()),
            tx: Arc::new(AsyncMutex::new(tx)),
        }
    }

    #[cfg(windows)]
    fn new(stream: TcpStream) -> Self {
        let (rx, tx) = tokio::io::split(stream);
        Self {
            lines: LinesStream::new(BufReader::new(rx).lines()),
            tx: Arc::new(AsyncMutex::new(tx)),
        }
    }
}

pub struct AsyncFrontendListener {
    #[cfg(windows)]
    listener: TcpListener,
    #[cfg(unix)]
    listener: UnixListener,
    #[cfg(unix)]
    socket_path: PathBuf,
    /// Hex-encoded daemon token every request must carry.
    expected_token: String,
    clients: Vec<FrontendClient>,
}

impl AsyncFrontendListener {
    pub async fn new() -> Result<Self, IpcListenerCreationError> {
        #[cfg(unix)]
        let (socket_path, listener) = {
            let socket_path = crate::default_socket_path()?;

            log::debug!("remove socket: {socket_path:?}");
            if socket_path.exists() {
                // try to connect to see if some other instance
                // of cathop is already running
                match UnixStream::connect(&socket_path).await {
                    // connected -> cathop is already running
                    Ok(_) => return Err(IpcListenerCreationError::AlreadyRunning),
                    // cathop is not running but a socket was left behind
                    Err(e) => {
                        log::debug!("{socket_path:?}: {e} - removing left behind socket");
                        let _ = std::fs::remove_file(&socket_path);
                    }
                }
            }
            let listener = match UnixListener::bind(&socket_path) {
                Ok(ls) => ls,
                // some other cathop instance has bound the socket in the meantime
                Err(e) if e.kind() == ErrorKind::AddrInUse => {
                    return Err(IpcListenerCreationError::AlreadyRunning);
                }
                Err(e) => return Err(IpcListenerCreationError::Bind(e)),
            };
            (socket_path, listener)
        };

        #[cfg(windows)]
        let listener = match TcpListener::bind("127.0.0.1:5252").await {
            Ok(ls) => ls,
            // some other cathop instance has bound the socket in the meantime
            Err(e) if e.kind() == ErrorKind::AddrInUse => {
                return Err(IpcListenerCreationError::AlreadyRunning);
            }
            Err(e) => return Err(IpcListenerCreationError::Bind(e)),
        };

        // Generate a fresh token per daemon run and persist it with
        // owner-only permissions. Done after a successful bind so a
        // second, racing daemon start never clobbers the running
        // instance's token; CLI clients retry the load briefly.
        let token = generate_ipc_token();
        persist_ipc_token(&token)?;
        let expected_token = crate::encode_token_hex(&token);
        log::debug!("ipc auth token written for this daemon run");

        let adapter = Self {
            listener,
            #[cfg(unix)]
            socket_path,
            expected_token,
            clients: vec![],
        };

        Ok(adapter)
    }

    /// Number of currently connected IPC clients. Dead clients are
    /// pruned on write failure or disconnect, so this reflects live
    /// frontends only.
    pub fn connected_clients(&self) -> usize {
        self.clients.len()
    }

    pub async fn broadcast(&mut self, notify: FrontendEvent) {
        // encode event
        let mut json = serde_json::to_string(&notify).unwrap();
        json.push('\n');

        // write_all: a plain `write` may deliver a partial JSON line,
        // which leaves the CLI waiting for the rest until it times out.
        let mut failed = vec![];
        for (idx, client) in self.clients.iter().enumerate() {
            let mut tx = client.tx.lock().await;
            if tx.write_all(json.as_bytes()).await.is_err() {
                failed.push(idx);
            }
        }
        for idx in failed.into_iter().rev() {
            self.clients.remove(idx);
        }
    }

    /// Reply to the client that sent an unauthorized request. The
    /// write is spawned because `poll_next` cannot await; the task
    /// owns a shared lock on that client's write half.
    fn send_unauthorized(&self, client: &FrontendClient) {
        let payload = serde_json::to_string(&FrontendEvent::Error(
            "unauthorized IPC request: invalid token".to_owned(),
        ))
        .unwrap()
            + "\n";
        let tx = client.tx.clone();
        tokio::spawn(async move {
            let mut tx = tx.lock().await;
            let _ = tx.write_all(payload.as_bytes()).await;
        });
    }
}

#[cfg(unix)]
impl Drop for AsyncFrontendListener {
    fn drop(&mut self) {
        log::debug!("remove socket: {:?}", self.socket_path);
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Stream for AsyncFrontendListener {
    type Item = Result<FrontendRequest, IpcError>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut i = 0;
        while i < self.clients.len() {
            match self.clients[i].lines.poll_next_unpin(cx) {
                Poll::Ready(Some(Ok(line))) => {
                    let wire = match decode_request_line(line.as_str()) {
                        Ok(wire) => wire,
                        Err(e) => return Poll::Ready(Some(Err(e.into()))),
                    };
                    if wire.token != self.expected_token {
                        log::warn!("rejecting IPC request with a bad or missing token");
                        self.send_unauthorized(&self.clients[i]);
                        continue;
                    }
                    return Poll::Ready(Some(Ok(wire.request)));
                }
                Poll::Ready(Some(Err(e))) => {
                    self.clients.remove(i);
                    return Poll::Ready(Some(Err(e.into())));
                }
                // Client hung up: drop it together with its write half
                // so it no longer receives (or blocks) broadcasts.
                Poll::Ready(None) => {
                    self.clients.remove(i);
                }
                Poll::Pending => i += 1,
            }
        }
        // Accept new clients without synthesizing a request. The daemon
        // used to broadcast a `Sync` snapshot on every new connection,
        // which raced ahead of the client's actual request and made the
        // CLI read the wrong event. Clients now only ever receive
        // events the daemon emits in response to their own request.
        let mut accepted = false;
        while let Poll::Ready(Ok((stream, _))) = self.listener.poll_accept(cx) {
            self.clients.push(FrontendClient::new(stream));
            accepted = true;
        }
        if accepted {
            // Wake the caller so it can re-poll, but yield no request.
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
}
