use std::{
    cell::RefCell,
    collections::HashMap,
    net::{SocketAddr, ToSocketAddrs},
    rc::Rc,
    time::{Duration, Instant},
};

use cathop_proto::{ProtoEvent, encode_frame, read_frame};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio_rustls::TlsStream;

use crate::{
    pairing::PairingError,
    pairing_transport,
    peer_manager::{PeerHandle, PeerManager},
};

type Session = TlsStream<TcpStream>;
type SessionHalf = tokio::io::ReadHalf<Session>;

/// How long repeated outbound failures for one peer are suppressed.
/// A sleeping or unpaired peer fails on every clipboard copy; warning
/// once a minute keeps the cause visible without flooding the log.
const SEND_FAILURE_WARN_COOLDOWN: Duration = Duration::from_secs(60);

/// How often a Ping is sent on an established outbound session.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// How many consecutive unanswered Pings mark a session dead. A dead
/// session is dropped so the next clipboard send re-dials the peer.
pub const KEEPALIVE_MAX_MISSED: u32 = 3;

/// Pure keepalive decision logic: one tick per
/// [`KEEPALIVE_INTERVAL`], reset on every Pong.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeepaliveState {
    missed: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepaliveDecision {
    /// Send a Ping on this tick.
    Ping,
    /// The peer missed too many consecutive Pongs; drop the session.
    Dead,
}

impl KeepaliveState {
    /// A Pong arrived; the peer is alive again.
    pub fn on_pong(&mut self) {
        self.missed = 0;
    }

    /// One keepalive interval elapsed without a Pong.
    pub fn on_tick(&mut self) -> KeepaliveDecision {
        if self.missed >= KEEPALIVE_MAX_MISSED {
            return KeepaliveDecision::Dead;
        }
        self.missed += 1;
        KeepaliveDecision::Ping
    }
}

/// Rate limiter for dial/send failures. The first failure is always
/// reported; later ones for the same peer wait out the cooldown.
#[derive(Default)]
struct SendFailureLog {
    last_warned: HashMap<PeerHandle, Instant>,
}

impl SendFailureLog {
    fn should_warn(&mut self, handle: PeerHandle, now: Instant) -> bool {
        let due = self
            .last_warned
            .get(&handle)
            .is_none_or(|at| now.duration_since(*at) >= SEND_FAILURE_WARN_COOLDOWN);
        if due {
            self.last_warned.insert(handle, now);
        }
        due
    }
}

#[derive(Debug, Error)]
pub enum ConnectError {
    #[error("no peer for handle {0}")]
    UnknownPeer(PeerHandle),
    #[error("invalid peer id `{0}`; expected HOST:PORT")]
    InvalidPeerId(String),
    #[error("{0}")]
    Msg(String),
    #[error(transparent)]
    Pairing(#[from] PairingError),
}

impl From<cathop_proto::ProtocolError> for ConnectError {
    fn from(e: cathop_proto::ProtocolError) -> Self {
        ConnectError::Msg(e.to_string())
    }
}

/// A live outbound session. Writes go through a channel drained by the
/// session's writer task so the read side can run concurrently, and the
/// reader task's handle is kept so an external drop (keepalive timeout)
/// can stop it: the reader owns the TLS read half, and a peer that never
/// closes would otherwise keep the socket open forever after the cached
/// session is gone.
#[derive(Clone)]
struct OutboundConn {
    write: UnboundedSender<Vec<u8>>,
    reader: Rc<tokio::task::JoinHandle<()>>,
}

#[derive(Clone)]
pub struct CathopConnection {
    cert: Vec<u8>,
    conns: Rc<tokio::sync::Mutex<HashMap<PeerHandle, OutboundConn>>>,
    peers: Rc<PeerManager>,
    failures: Rc<RefCell<SendFailureLog>>,
    keepalive: Rc<RefCell<HashMap<PeerHandle, KeepaliveState>>>,
}

impl CathopConnection {
    pub fn new(cert: Vec<u8>, peers: Rc<PeerManager>) -> Self {
        Self {
            cert,
            conns: Rc::new(tokio::sync::Mutex::new(HashMap::new())),
            peers,
            failures: Rc::new(RefCell::new(SendFailureLog::default())),
            keepalive: Rc::new(RefCell::new(HashMap::new())),
        }
    }

    /// Report a failed send for `peer_id`, at most once per cooldown so
    /// an offline peer cannot flood the log on every clipboard copy.
    pub fn note_send_failure(&self, handle: PeerHandle, peer_id: &str, error: &str) {
        if self
            .failures
            .borrow_mut()
            .should_warn(handle, Instant::now())
        {
            log::warn!("clipboard send to {peer_id} failed: {error}");
        } else {
            log::debug!("clipboard send to {peer_id} failed: {error}");
        }
    }

    pub async fn is_connected(&self, handle: PeerHandle) -> bool {
        self.conns.lock().await.contains_key(&handle)
    }

    pub async fn connect_to_peer(&self, handle: PeerHandle) -> Result<(), ConnectError> {
        let (record, _) = self
            .peers
            .peer(handle)
            .ok_or(ConnectError::UnknownPeer(handle))?;
        let endpoint = resolve_endpoint(&record.id)
            .ok_or_else(|| ConnectError::InvalidPeerId(record.id.clone()))?;
        let connect =
            pairing_transport::connect_tls(endpoint, self.cert.clone(), Some(&record.fingerprint));
        let deadline = tokio::time::sleep(std::time::Duration::from_secs(2));
        tokio::pin!(deadline);
        let (mut conn, actual_fingerprint) = tokio::select! {
            _ = &mut deadline => return Err(ConnectError::Msg(String::from("connection timed out"))),
            r = connect => r?,
        };
        if actual_fingerprint != record.fingerprint {
            return Err(ConnectError::Pairing(
                PairingError::HostFingerprintMismatch {
                    expected: record.fingerprint.clone(),
                    actual: actual_fingerprint,
                },
            ));
        }
        let hello = ProtoEvent::hello(crate::config::local_commit());
        let bytes = encode_frame(&hello)?;
        conn.write_all(&bytes)
            .await
            .map_err(|e| ConnectError::Msg(e.to_string()))?;
        let deadline = tokio::time::sleep(std::time::Duration::from_secs(5));
        tokio::pin!(deadline);
        let frame = tokio::select! {
            _ = &mut deadline => return Err(ConnectError::Msg(String::from("handshake timed out"))),
            r = read_frame(&mut conn) => r?,
        };
        match frame {
            ProtoEvent::Hello { magic, .. } if magic == cathop_proto::PROTOCOL_MAGIC => {}
            other => {
                return Err(ConnectError::Msg(format!(
                    "unexpected handshake reply: {other:?}"
                )));
            }
        }
        let (read_half, write_half) = tokio::io::split(conn);
        let (write_tx, mut write_rx) = unbounded_channel::<Vec<u8>>();
        // Writer task: drain the channel onto the TLS stream so the
        // read side below can run concurrently.
        tokio::task::spawn_local(async move {
            let mut stream = write_half;
            while let Some(bytes) = write_rx.recv().await {
                if stream.write_all(&bytes).await.is_err() {
                    break;
                }
            }
        });
        // Reader task: keeps the keepalive state fresh and detects a
        // peer that went away (read EOF breaks the loop below).
        let reader = self.clone();
        let reader_handle = tokio::task::spawn_local(async move {
            reader.read_loop(handle, read_half).await;
        });
        self.conns.lock().await.insert(
            handle,
            OutboundConn {
                write: write_tx,
                reader: Rc::new(reader_handle),
            },
        );
        self.keepalive
            .borrow_mut()
            .insert(handle, KeepaliveState::default());
        // The peer is reachable at this endpoint; record it so `status`
        // can report the live session and later fan-out can reuse it.
        self.peers.set_runtime(handle, endpoint);
        Ok(())
    }

    /// Reads frames from an established outbound session until the peer
    /// goes away. Outbound sessions only carry keepalive traffic here;
    /// clipboard frames arrive over the inbound listener sessions.
    async fn read_loop(&self, handle: PeerHandle, mut conn: SessionHalf) {
        loop {
            let frame = match read_frame(&mut conn).await {
                Ok(frame) => frame,
                Err(_) => break,
            };
            match frame {
                ProtoEvent::Pong(true) => {
                    if let Some(state) = self.keepalive.borrow_mut().get_mut(&handle) {
                        state.on_pong();
                    }
                }
                ProtoEvent::Ping => {
                    // The peer probes us; answer to keep its session
                    // alive (BDD: a Ping is answered with a Pong).
                    let _ = self.write_frame(handle, &ProtoEvent::Pong(true)).await;
                }
                other => {
                    log::debug!("ignoring inbound frame on outbound session: {other:?}");
                }
            }
        }
        self.drop_session(handle).await;
    }

    /// Drops a cached session so the next clipboard send re-dials the
    /// peer, and flips its runtime back to disconnected. Called either
    /// from the reader task itself (peer EOF) or from the keepalive
    /// timeout; in the latter case the reader task is aborted because
    /// it owns the read half and a peer that never closes would keep
    /// the socket open after the session is logically gone.
    async fn drop_session(&self, handle: PeerHandle) {
        let reader = {
            let mut conns = self.conns.lock().await;
            conns
                .remove(&handle)
                .map(|OutboundConn { reader, .. }| reader)
        };
        if let Some(reader) = reader {
            // Aborting a task that is already finishing (reader-initiated
            // drop) is a no-op.
            reader.abort();
        }
        self.keepalive.borrow_mut().remove(&handle);
        self.peers.clear_runtime(handle);
    }

    /// One keepalive round: send a Ping on every established outbound
    /// session, and drop sessions that missed too many Pongs.
    pub async fn keepalive_tick(&self) {
        let handles: Vec<PeerHandle> = self.conns.lock().await.keys().copied().collect();
        for handle in handles {
            let decision = self
                .keepalive
                .borrow_mut()
                .entry(handle)
                .or_default()
                .on_tick();
            match decision {
                KeepaliveDecision::Ping => {
                    if let Err(e) = self.write_frame(handle, &ProtoEvent::Ping).await {
                        log::debug!("keepalive ping for peer {handle} failed: {e}");
                    }
                }
                KeepaliveDecision::Dead => {
                    if let Some((peer, _)) = self.peers.peer(handle) {
                        log::info!(
                            "peer {} missed {KEEPALIVE_MAX_MISSED} keepalive pings; dropping session",
                            peer.id
                        );
                    }
                    self.drop_session(handle).await;
                }
            }
        }
    }

    async fn write_frame(
        &self,
        handle: PeerHandle,
        event: &ProtoEvent,
    ) -> Result<(), ConnectError> {
        let bytes = encode_frame(event)?;
        let guard = self.conns.lock().await;
        let conn = guard
            .get(&handle)
            .ok_or_else(|| ConnectError::Msg(String::from("no connection for peer")))?;
        conn.write
            .send(bytes)
            .map_err(|_| ConnectError::Msg(String::from("peer connection closed")))
    }

    pub async fn send(&self, handle: PeerHandle, event: ProtoEvent) -> Result<(), ConnectError> {
        if !self.is_connected(handle).await {
            self.connect_to_peer(handle).await?;
        }
        self.write_frame(handle, &event).await
    }

    pub async fn remove(&self, handle: PeerHandle) {
        let reader = {
            let mut conns = self.conns.lock().await;
            conns
                .remove(&handle)
                .map(|OutboundConn { reader, .. }| reader)
        };
        if let Some(reader) = reader {
            reader.abort();
        }
        self.keepalive.borrow_mut().remove(&handle);
    }
    pub async fn terminate(&self) {
        let readers: Vec<_> = {
            let mut conns = self.conns.lock().await;
            conns
                .drain()
                .map(|(_, OutboundConn { reader, .. })| reader)
                .collect()
        };
        for reader in readers {
            reader.abort();
        }
        self.keepalive.borrow_mut().clear();
    }
}

fn resolve_endpoint(id: &str) -> Option<SocketAddr> {
    let (host, port) = id.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some(SocketAddr::new(ip, port));
    }
    (host, port)
        .to_socket_addrs()
        .ok()?
        .find(|addr| addr.is_ipv4())
}

#[cfg(test)]
mod tests {
    use super::{
        KEEPALIVE_MAX_MISSED, KeepaliveDecision, KeepaliveState, SEND_FAILURE_WARN_COOLDOWN,
        SendFailureLog,
    };
    use std::time::{Duration, Instant};

    #[test]
    fn three_missed_pongs_mark_the_session_dead() {
        let mut state = KeepaliveState::default();
        for _ in 0..KEEPALIVE_MAX_MISSED {
            assert_eq!(state.on_tick(), KeepaliveDecision::Ping);
        }
        // The next interval starts with `MAX_MISSED` unanswered pings.
        assert_eq!(state.on_tick(), KeepaliveDecision::Dead);
    }

    #[test]
    fn pong_resets_the_missed_count() {
        let mut state = KeepaliveState::default();
        state.on_tick();
        state.on_tick();
        state.on_pong();
        // Only one consecutive miss after the Pong: keep pinging.
        for _ in 0..KEEPALIVE_MAX_MISSED {
            assert_eq!(state.on_tick(), KeepaliveDecision::Ping);
        }
    }

    #[test]
    fn send_failure_warns_once_per_cooldown_per_peer() {
        let start = Instant::now();
        let mut log = SendFailureLog::default();
        assert!(log.should_warn(7, start));
        assert!(!log.should_warn(7, start + Duration::from_secs(1)));
        assert!(!log.should_warn(
            7,
            start + SEND_FAILURE_WARN_COOLDOWN - Duration::from_millis(1)
        ));
        assert!(log.should_warn(7, start + SEND_FAILURE_WARN_COOLDOWN));
        // Another peer has its own window.
        assert!(log.should_warn(8, start + Duration::from_secs(1)));
    }

    /// A keepalive-timeout drop must stop the reader task that owns the
    /// TLS read half: a peer that never closes (old builds) would
    /// otherwise keep the socket open after the session is logically
    /// gone. The reader here parks forever, standing in for `read_frame`
    /// on a connection whose peer sends nothing.
    #[tokio::test(flavor = "current_thread")]
    async fn keepalive_drop_aborts_the_parked_reader_task() {
        let peers = std::rc::Rc::new(crate::peer_manager::PeerManager::new());
        let handle = peers.add_peer(cathop_ipc::PeerRecord {
            id: "192.168.1.20:4252".to_owned(),
            fingerprint: "ab".repeat(32),
            clipboard_send: true,
        });
        let conn = super::CathopConnection::new(vec![], peers.clone());

        let local = tokio::task::LocalSet::new();
        local
            .run_until(async move {
                let reader = tokio::task::spawn_local(async {
                    futures::future::pending::<()>().await;
                });
                let reader = std::rc::Rc::new(reader);
                conn.conns.lock().await.insert(
                    handle,
                    super::OutboundConn {
                        write: orphan_channel(),
                        reader: reader.clone(),
                    },
                );
                conn.keepalive
                    .borrow_mut()
                    .insert(handle, KeepaliveState::default());
                conn.peers
                    .set_runtime(handle, "192.168.1.20:4252".parse().unwrap());

                // The keepalive timeout path: the peer never Pongs, so the
                // tick decides the session is dead and drops it.
                conn.drop_session(handle).await;

                // Give the runtime a chance to process the abort.
                tokio::task::yield_now().await;
                assert!(
                    reader.is_finished(),
                    "reader task must be aborted when the session is dropped"
                );
                // The session is really gone: next send re-dials.
                assert!(conn.conns.lock().await.get(&handle).is_none());
                assert!(!peers.peer(handle).unwrap().1.connected);
            })
            .await;
    }

    /// An unbounded channel sender whose receiver is dropped: stands in
    /// for the writer-task channel of a live session.
    fn orphan_channel() -> tokio::sync::mpsc::UnboundedSender<Vec<u8>> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        drop(rx);
        tx
    }
}
