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
use tokio_rustls::TlsStream;

use crate::{
    pairing::PairingError,
    pairing_transport,
    peer_manager::{PeerHandle, PeerManager},
};

type Session = TlsStream<TcpStream>;

/// How long repeated outbound failures for one peer are suppressed.
/// A sleeping or unpaired peer fails on every clipboard copy; warning
/// once a minute keeps the cause visible without flooding the log.
const SEND_FAILURE_WARN_COOLDOWN: Duration = Duration::from_secs(60);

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

#[derive(Clone)]
pub struct CathopConnection {
    cert: Vec<u8>,
    conns: Rc<tokio::sync::Mutex<HashMap<PeerHandle, Session>>>,
    peers: Rc<PeerManager>,
    failures: Rc<RefCell<SendFailureLog>>,
}

impl CathopConnection {
    pub fn new(cert: Vec<u8>, peers: Rc<PeerManager>) -> Self {
        Self {
            cert,
            conns: Rc::new(tokio::sync::Mutex::new(HashMap::new())),
            peers,
            failures: Rc::new(RefCell::new(SendFailureLog::default())),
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
        self.conns.lock().await.insert(handle, conn);
        // The peer is reachable at this endpoint; record it so `status`
        // can report the live session and later fan-out can reuse it.
        self.peers.set_runtime(handle, endpoint);
        Ok(())
    }

    pub async fn send(&self, handle: PeerHandle, event: ProtoEvent) -> Result<(), ConnectError> {
        if !self.is_connected(handle).await {
            self.connect_to_peer(handle).await?;
        }
        let mut guard = self.conns.lock().await;
        let conn = guard
            .get_mut(&handle)
            .ok_or_else(|| ConnectError::Msg(String::from("no connection for peer")))?;
        let bytes = encode_frame(&event)?;
        if let Err(e) = conn.write_all(&bytes).await {
            guard.remove(&handle);
            return Err(ConnectError::Msg(e.to_string()));
        }
        Ok(())
    }

    pub async fn remove(&self, handle: PeerHandle) {
        self.conns.lock().await.remove(&handle);
    }
    pub async fn terminate(&self) {
        self.conns.lock().await.clear();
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
    use super::{SEND_FAILURE_WARN_COOLDOWN, SendFailureLog};
    use std::time::{Duration, Instant};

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
}
