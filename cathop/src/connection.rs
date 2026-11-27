use std::{
    collections::HashMap,
    net::{SocketAddr, ToSocketAddrs},
    rc::Rc,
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
}

impl CathopConnection {
    pub fn new(cert: Vec<u8>, peers: Rc<PeerManager>) -> Self {
        Self {
            cert,
            conns: Rc::new(tokio::sync::Mutex::new(HashMap::new())),
            peers,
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
        let connect = pairing_transport::connect_tls(
            endpoint,
            self.cert.clone(),
            Some(&record.fingerprint),
        );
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
