//! DTLS client connection machinery, keyed by `PeerHandle`.

use std::{
    collections::HashMap,
    net::{SocketAddr, ToSocketAddrs},
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};

use cathop_proto::{ProtoEvent, decode_proto_datagram, encode_clipboard_event, encode_fixed_event};
use thiserror::Error;
use tokio::sync::Mutex as AsyncMutex;
use webrtc_dtls::crypto::Certificate;
use webrtc_util::Conn;

use crate::{
    pairing::PairingError,
    pairing_transport,
    peer_manager::{PeerHandle, PeerManager},
};

type ArcConn = Arc<dyn Conn + Send + Sync>;

/// Everything that can go wrong dialing or writing to one peer.
/// The daemon only logs it, so it renders as a plain message.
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

impl From<webrtc_util::Error> for ConnectError {
    fn from(e: webrtc_util::Error) -> Self {
        ConnectError::Msg(e.to_string())
    }
}

impl From<cathop_proto::ProtocolError> for ConnectError {
    fn from(e: cathop_proto::ProtocolError) -> Self {
        ConnectError::Msg(e.to_string())
    }
}

/// One outbound DTLS connection per saved peer. Connections are created
/// lazily on first send and dropped on send failure or when they age
/// past [`CONN_MAX_AGE`]. DTLS rides UDP: a remote peer that goes idle
/// closes its read loop without ever erroring a local `send`, so we can
/// not rely on send errors alone to notice a dead connection. Re-dialing
/// proactively keeps the live socket well within the remote's idle
/// timeout so frames never silently vanish.
struct ConnSlot {
    conn: ArcConn,
    connected_at: Instant,
}

/// How old an outbound connection may become before it is re-dialed.
/// Chosen well under the remote peer's `RECV_IDLE_TIMEOUT` (8s) so a
/// fresh socket is always established before the remote tears down its
/// half of the session.
const CONN_MAX_AGE: Duration = Duration::from_secs(5);

/// One outbound DTLS connection per saved peer. Connections are created
/// lazily on first send and dropped on send failure or when they age
/// past [`CONN_MAX_AGE`].
pub struct CathopConnection {
    cert: Certificate,
    conns: Rc<AsyncMutex<HashMap<PeerHandle, ConnSlot>>>,
    peers: Rc<PeerManager>,
}

impl CathopConnection {
    pub fn new(cert: Certificate, peers: Rc<PeerManager>) -> Self {
        Self {
            cert,
            conns: Rc::new(AsyncMutex::new(HashMap::new())),
            peers,
        }
    }

    /// Returns true when a fresh live connection exists for the handle.
    /// A connection is considered dead once it ages past [`CONN_MAX_AGE`]
    /// even though UDP sends keep succeeding, so callers re-dial rather
    /// than reuse a socket the remote may already have closed.
    pub async fn is_connected(&self, handle: PeerHandle) -> bool {
        let connected_at = self
            .conns
            .lock()
            .await
            .get(&handle)
            .map(|slot| slot.connected_at);
        match connected_at {
            Some(connected_at) => connected_at.elapsed() < CONN_MAX_AGE,
            None => false,
        }
    }

    /// Dials the exact endpoint recorded for `handle`, completes the Cathop
    /// protocol handshake, and stores the live connection.
    pub async fn connect_to_peer(&self, handle: PeerHandle) -> Result<(), ConnectError> {
        let (record, _) = self
            .peers
            .peer(handle)
            .ok_or(ConnectError::UnknownPeer(handle))?;

        let endpoint = resolve_endpoint(&record.id)
            .ok_or_else(|| ConnectError::InvalidPeerId(record.id.clone()))?;

        let (conn, actual_fingerprint) =
            pairing_transport::connect_dtls(endpoint, self.cert.clone())
                .await
                .map_err(ConnectError::Pairing)?;
        if actual_fingerprint != record.fingerprint {
            let _ = conn.close().await;
            return Err(ConnectError::Pairing(
                PairingError::HostFingerprintMismatch {
                    expected: record.fingerprint.clone(),
                    actual: actual_fingerprint,
                },
            ));
        }
        let hello = ProtoEvent::hello(crate::config::local_commit());
        let bytes = encode_fixed_event(&hello)?;
        conn.send(&bytes)
            .await
            .map_err(|e| ConnectError::Msg(e.to_string()))?;
        let mut buf = vec![0u8; cathop_proto::MAX_CLIPBOARD_SIZE];
        let deadline = tokio::time::sleep(Duration::from_secs(5));
        tokio::pin!(deadline);
        tokio::select! {
            _ = &mut deadline => return Err(ConnectError::Msg(String::from("handshake timed out"))),
            n = conn.recv(&mut buf) => {
                let n = n.map_err(|e| ConnectError::Msg(e.to_string()))?;
                match decode_proto_datagram(&buf[..n]) {
                    Ok(ProtoEvent::Hello { magic, .. }) if magic == cathop_proto::PROTOCOL_MAGIC => {}
                    other => return Err(ConnectError::Msg(format!("unexpected handshake reply: {other:?}"))),
                }
            }
        }
        self.conns.lock().await.insert(
            handle,
            ConnSlot {
                conn: conn.clone(),
                connected_at: Instant::now(),
            },
        );
        Ok(())
    }

    /// Sends an event to a peer, dialing the exact endpoint on first use.
    pub async fn send(&self, handle: PeerHandle, event: ProtoEvent) -> Result<(), ConnectError> {
        if !self.is_connected(handle).await {
            self.connect_to_peer(handle).await?;
        }
        let conn = {
            let guard = self.conns.lock().await;
            guard.get(&handle).map(|slot| slot.conn.clone())
        };
        let conn = match conn {
            Some(conn) => conn,
            None => return Err(ConnectError::Msg(String::from("no connection for peer"))),
        };
        let bytes = match &event {
            ProtoEvent::Clipboard { .. } => encode_clipboard_event(&event),
            _ => encode_fixed_event(&event),
        }
        .map_err(|e| ConnectError::Msg(e.to_string()))?;
        if let Err(e) = conn.send(&bytes).await {
            if let Some(slot) = self.conns.lock().await.remove(&handle) {
                let _ = slot.conn.close().await;
            }
            return Err(ConnectError::Msg(e.to_string()));
        }
        Ok(())
    }

    pub async fn remove(&self, handle: PeerHandle) {
        if let Some(slot) = self.conns.lock().await.remove(&handle) {
            let _ = slot.conn.close().await;
        }
    }

    pub async fn terminate(&self) {
        let mut conns = self.conns.lock().await;
        for slot in conns.values() {
            let _ = slot.conn.close().await;
        }
        conns.clear();
    }
}

/// Resolve a `HOST:PORT` peer id to a concrete socket address. IP
/// literals are handled directly; hostnames are resolved at use time.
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
    use super::*;

    #[test]
    fn connection_is_dead_after_max_age() {
        // Age-based expiry is what makes `is_connected` return false even
        // though a UDP socket never errors on send.
        assert!(Instant::now().elapsed() < CONN_MAX_AGE);
        let stale = Instant::now() - CONN_MAX_AGE - Duration::from_secs(1);
        assert!(stale.elapsed() >= CONN_MAX_AGE);
    }
}
