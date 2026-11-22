//! Simplified, peer-based Cathop daemon.
//!
//! The daemon owns `state.json`, runs pairwise one-shot invites over the
//! existing DTLS transport, and fans clipboard frames out to saved peers.

use std::{
    collections::{HashMap, HashSet},
    hash::{DefaultHasher, Hash, Hasher},
    io,
    net::{SocketAddr, ToSocketAddrs},
    rc::Rc,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};

use cathop_clipboard::{ClipboardEmulation, ClipboardError, ClipboardMonitor, SuppressionList};
use cathop_ipc::{
    AppIdent, AsyncFrontendListener, FrontendEvent, FrontendRequest, HostKind, IpcError,
    IpcListenerCreationError, PeerRecord, PeerRuntimeSnapshot, PeerSnapshot,
};
use cathop_proto::{ClipboardEvent, ProtoEvent};
use futures::StreamExt;
use thiserror::Error;
use tokio::signal;
use webrtc_dtls::crypto::Certificate;

use crate::{
    config::{StartupConfig, StartupConfigError},
    connection::CathopConnection,
    crypto,
    listen::{
        CathopListener, ListenEvent, ListenerCreationError, PairingOutbound, PairingProtocol,
    },
    pairing::{self, INVITE_TTL, PairTicket, PairingError, tokens_equal},
    peer_manager::{PeerHandle, PeerManager},
    state::{PeerStore, StateError},
};

async fn shutdown_signal() -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        signal::ctrl_c().await
    }
}

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error(transparent)]
    IpcListen(#[from] IpcListenerCreationError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    ListenError(#[from] ListenerCreationError),
    #[error("failed to load certificate: `{0}`")]
    Certificate(#[from] crypto::Error),
    #[error("clipboard emulation unavailable: `{0}`")]
    Clipboard(#[from] ClipboardError),
    #[error(transparent)]
    Config(#[from] StartupConfigError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error(transparent)]
    Pairing(#[from] PairingError),
}

/// How long a forwarded clipboard frame is remembered to stop the
/// frame from echoing back between peers.
const RECENT_FORWARD_TTL: Duration = Duration::from_secs(1);

fn clipboard_hash(content: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    content.hash(&mut hasher);
    hasher.finish()
}

fn ipc_peer(record: crate::state::PeerRecord) -> PeerRecord {
    PeerRecord {
        id: record.id,
        fingerprint: record.fingerprint,
        clipboard_send: record.clipboard_send,
    }
}

fn state_peer(record: PeerRecord) -> crate::state::PeerRecord {
    crate::state::PeerRecord {
        id: record.id,
        fingerprint: record.fingerprint,
        clipboard_send: record.clipboard_send,
    }
}

/// A joining peer accepts a host only if its certificate fingerprint
/// matches the one embedded in the invite ticket.
fn validate_pair_outcome(
    ticket: &PairTicket,
    host: PeerRecord,
) -> Result<PeerRecord, PairingError> {
    if host.fingerprint != ticket.host_fingerprint() {
        return Err(PairingError::HostFingerprintMismatch {
            expected: ticket.host_fingerprint().to_owned(),
            actual: host.fingerprint,
        });
    }
    Ok(host)
}

struct PendingInvite {
    expires_at: Instant,
}

pub struct Service {
    port: u16,
    fingerprint: String,
    cert: Certificate,
    peer_store: Arc<PeerStore>,
    peers: Rc<PeerManager>,
    connection: CathopConnection,
    listener: CathopListener,
    pairing_protocol: PairingProtocol,
    frontend_listener: AsyncFrontendListener,
    clipboard_monitor: Option<ClipboardMonitor>,
    clipboard_emulation: ClipboardEmulation,
    recent_forwarded: HashMap<(String, u64), Instant>,
    pending_invites: HashMap<[u8; 32], PendingInvite>,
}

impl Service {
    pub async fn new(config: StartupConfig) -> Result<Self, ServiceError> {
        let cert = crypto::load_or_generate_key_and_cert(&config.cert_path())?;
        let fingerprint = crypto::certificate_fingerprint(&cert);
        let peer_store = Arc::new(PeerStore::load_or_create(config.state_path())?);

        let peers = Rc::new(PeerManager::new());
        for peer in peer_store.peers() {
            peers.add_peer(ipc_peer(peer));
        }

        let connection = CathopConnection::new(cert.clone(), peers.clone());
        let listener = CathopListener::new(config.port(), cert.clone(), peer_store.clone()).await?;
        let pairing_protocol = listener.pairing_protocol();
        let frontend_listener = AsyncFrontendListener::new().await?;

        let host = HostKind::current();
        let initial: HashSet<AppIdent> = peer_store
            .suppression()
            .host()
            .iter()
            .cloned()
            .map(|s| host.make_ident(s))
            .collect();
        let clipboard_suppression: SuppressionList = Arc::new(StdMutex::new(initial));
        let clipboard_monitor =
            match ClipboardMonitor::with_suppression(clipboard_suppression.clone()) {
                Ok(monitor) => Some(monitor),
                Err(e) => {
                    log::warn!("clipboard monitor unavailable: {e}; clipboard sync disabled");
                    None
                }
            };
        let clipboard_emulation = ClipboardEmulation::new().map_err(|e| {
            log::warn!("clipboard emulation unavailable: {e}; clipboard receive disabled");
            e
        })?;

        Ok(Self {
            port: config.port(),
            fingerprint,
            cert: cert.clone(),
            peer_store,
            peers,
            connection,
            listener,
            pairing_protocol,
            frontend_listener,
            clipboard_monitor,
            clipboard_emulation,
            recent_forwarded: HashMap::new(),
            pending_invites: HashMap::new(),
        })
    }

    pub async fn run(&mut self) -> Result<(), ServiceError> {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                request = self.frontend_listener.next() => {
                    self.handle_frontend_request(request).await
                }
                event = self.listener.next() => self.handle_listen_event(event).await,
                _ = tick.tick() => {
                    self.prune_pending_invites();
                    self.listener
                        .set_pairing_open(!self.pending_invites.is_empty());
                }
                event = recv_clipboard(&mut self.clipboard_monitor) => {
                    self.handle_local_clipboard_event(event).await
                }
                result = shutdown_signal() => break result?,
            }
        }
        self.listener.terminate().await;
        self.connection.terminate().await;
        Ok(())
    }

    fn prune_pending_invites(&mut self) {
        let now = Instant::now();
        self.pending_invites
            .retain(|_, invite| invite.expires_at > now);
        // Drop stale loop-guard entries. Without this the map grows
        // for the lifetime of the daemon, one entry per clipboard
        // frame ever seen.
        self.recent_forwarded
            .retain(|_, at| now.duration_since(*at) < RECENT_FORWARD_TTL);
    }

    async fn notify(&mut self, event: FrontendEvent) {
        self.frontend_listener.broadcast(event).await;
    }

    async fn handle_frontend_request(
        &mut self,
        request: Option<Result<FrontendRequest, IpcError>>,
    ) {
        let request = match request {
            Some(Ok(request)) => request,
            Some(Err(e)) => {
                log::error!("frontend request error: {e}");
                return;
            }
            None => return,
        };
        match request {
            FrontendRequest::Sync => {
                let snapshot = PeerSnapshot {
                    peers: self.peer_store.peers().into_iter().map(ipc_peer).collect(),
                    clipboard_suppress_apps: self.peer_store.suppression(),
                };
                self.notify(FrontendEvent::Sync(snapshot)).await;
            }
            FrontendRequest::Invite => match self.create_invite() {
                Ok(command) => {
                    self.notify(FrontendEvent::Invited {
                        command,
                        expires_in_secs: INVITE_TTL.as_secs(),
                    })
                    .await
                }
                Err(e) => self.notify(FrontendEvent::Error(e)).await,
            },
            FrontendRequest::Pair { endpoint, ticket } => match self.pair(&endpoint, &ticket).await
            {
                Ok(peer) => {
                    self.peers.add_peer(ipc_peer(state_peer(peer.clone())));
                    self.notify(FrontendEvent::PeerAdded { peer }).await
                }
                Err(e) => self.notify(FrontendEvent::Error(e.to_string())).await,
            },
            FrontendRequest::Peers => {
                let peers = self.peer_store.peers().into_iter().map(ipc_peer).collect();
                self.notify(FrontendEvent::Peers(peers)).await;
            }
            FrontendRequest::Unpair { id } => match self.peer_store.remove_peer(&id) {
                Ok(true) => {
                    if let Some(handle) = self.peers.peer_by_id(&id) {
                        self.connection.remove(handle).await;
                        self.peers.remove_peer(handle);
                    }
                    self.notify(FrontendEvent::PeerRemoved { id }).await;
                }
                Ok(false) => {
                    self.notify(FrontendEvent::Error("no such peer".to_owned()))
                        .await
                }
                Err(e) => self.notify(FrontendEvent::Error(e.to_string())).await,
            },
            FrontendRequest::Status => {
                let peers = self.peer_status();
                self.notify(FrontendEvent::Status {
                    fingerprint: self.fingerprint.clone(),
                    peers,
                })
                .await;
            }
        }
    }

    fn create_invite(&mut self) -> Result<String, String> {
        let ticket = PairTicket::new(self.fingerprint.clone()).map_err(|e| e.to_string())?;
        let host = pairing::default_invite_host().map_err(|e| e.to_string())?;
        let command = pairing::invite_command(&host, self.port, &ticket);
        self.pending_invites.insert(
            *ticket.token(),
            PendingInvite {
                expires_at: Instant::now() + INVITE_TTL,
            },
        );
        self.listener.set_pairing_open(true);
        Ok(command)
    }

    async fn pair(&mut self, endpoint: &str, ticket: &str) -> Result<PeerRecord, PairingError> {
        let ticket = PairTicket::decode(ticket)?;
        if ticket.is_expired() {
            return Err(PairingError::Expired);
        }
        let (host, port) = pairing::parse_endpoint(endpoint)?;
        let addr = (host, port)
            .to_socket_addrs()
            .map_err(|_| PairingError::InvalidEndpoint(endpoint.to_owned()))?
            .find(|a| a.is_ipv4())
            .ok_or_else(|| PairingError::InvalidEndpoint(endpoint.to_owned()))?;
        let host_endpoint = pairing::default_invite_host()
            .map(|h| format!("{h}:{}", self.port))
            .unwrap_or_else(|_| addr.to_string());
        let connector = crate::pairing::PairingConnector::new(
            self.cert.clone(),
            self.fingerprint.clone(),
            host_endpoint,
        );
        let outcome = connector.pair(addr, &ticket).await?;
        let host = validate_pair_outcome(&ticket, ipc_peer(outcome.host))?;
        self.peer_store
            .upsert_peer(state_peer(host.clone()))
            .map_err(|e| PairingError::Rejected(e.to_string()))?;
        Ok(host)
    }

    fn peer_status(&self) -> Vec<PeerRuntimeSnapshot> {
        self.peers
            .peers()
            .into_iter()
            .map(|(_, peer, runtime)| PeerRuntimeSnapshot {
                id: peer.id,
                fingerprint: peer.fingerprint,
                clipboard_send: peer.clipboard_send,
                connected: runtime.connected,
                active_addr: runtime.active_addr,
            })
            .collect()
    }

    async fn handle_listen_event(&mut self, event: Option<ListenEvent>) {
        let Some(event) = event else { return };
        match event {
            ListenEvent::Pairing {
                addr,
                session,
                fingerprint,
                event:
                    ProtoEvent::PairRequest {
                        token,
                        connect_addr,
                    },
            } => {
                self.handle_pair_request(addr, session, fingerprint, token, connect_addr)
                    .await
            }
            ListenEvent::Msg {
                event:
                    ProtoEvent::Clipboard {
                        from_fingerprint,
                        content,
                    },
                ..
            } => {
                self.handle_clipboard_received(from_fingerprint, content)
                    .await
            }
            ListenEvent::Accept { fingerprint, .. } | ListenEvent::Rejected { fingerprint } => {
                log::debug!("peer connection event for {fingerprint}");
            }
            _ => {}
        }
    }

    async fn handle_pair_request(
        &mut self,
        addr: SocketAddr,
        session: u64,
        fingerprint: String,
        token: [u8; 32],
        connect_addr: String,
    ) {
        self.prune_pending_invites();
        let valid = self
            .pending_invites
            .iter()
            .any(|(t, invite)| tokens_equal(t, &token) && invite.expires_at > Instant::now());
        let peer_id = if connect_addr.is_empty() {
            addr.to_string()
        } else {
            connect_addr
        };
        if !valid || self.peer_store.is_authorized(&fingerprint) {
            let event = ProtoEvent::PairRejected {
                reason: if !valid {
                    "invalid or expired ticket".to_owned()
                } else {
                    "already paired".to_owned()
                },
            };
            let _ = self
                .pairing_protocol
                .send(PairingOutbound::Peer {
                    addr,
                    session,
                    event,
                })
                .await;
            return;
        }
        let record = PeerRecord {
            id: peer_id.clone(),
            fingerprint: fingerprint.clone(),
            clipboard_send: true,
        };
        // Persist before sending the acceptance; roll back if delivery fails.
        if let Err(e) = self.peer_store.upsert_peer(state_peer(record.clone())) {
            log::warn!("failed to persist paired peer: {e}");
        }
        let event = ProtoEvent::PairAccepted {
            // The host echoes back the joining peer's fingerprint so it can
            // confirm the host saw the expected certificate.
            host_fingerprint: fingerprint,
            clipboard_send: true,
        };
        if self
            .pairing_protocol
            .send(PairingOutbound::Peer {
                addr,
                session,
                event,
            })
            .await
            .is_ok()
        {
            self.pending_invites.remove(&token);
        } else {
            let _ = self.peer_store.remove_peer(&peer_id);
        }
    }

    async fn handle_local_clipboard_event(&mut self, event: Option<ClipboardEvent>) {
        let Some(ClipboardEvent::Text(content)) = event else {
            return;
        };
        let from = self.fingerprint.clone();
        let key = (from.clone(), clipboard_hash(&content));
        self.recent_forwarded.insert(key, Instant::now());
        for handle in self.peers.clipboard_send_targets() {
            let Some((peer, runtime)) = self.peers.peer(handle) else {
                continue;
            };
            let peer_id = peer.id.clone();
            let event = ProtoEvent::Clipboard {
                from_fingerprint: from.clone(),
                content: content.clone(),
            };
            if let Err(e) = self.send_to_peer(handle, runtime.active_addr, event).await {
                log::debug!("clipboard send to {peer_id} failed: {e}");
            }
        }
    }

    async fn handle_clipboard_received(&mut self, from_fingerprint: String, content: String) {
        if let Some(monitor) = self.clipboard_monitor.as_ref() {
            monitor.update_last_content(content.clone());
        }
        if let Err(e) = self
            .clipboard_emulation
            .set(ClipboardEvent::Text(content.clone()))
            .await
        {
            log::warn!("failed to set local clipboard: {e}");
        }
        let key = (from_fingerprint.clone(), clipboard_hash(&content));
        if self.recent_forwarded.contains_key(&key) {
            return;
        }
        self.recent_forwarded.insert(key, Instant::now());
        for handle in self.peers.clipboard_send_targets() {
            let Some((peer, runtime)) = self.peers.peer(handle) else {
                continue;
            };
            if peer.fingerprint == from_fingerprint {
                continue;
            }
            let peer_id = peer.id.clone();
            let event = ProtoEvent::Clipboard {
                from_fingerprint: from_fingerprint.clone(),
                content: content.clone(),
            };
            if let Err(e) = self.send_to_peer(handle, runtime.active_addr, event).await {
                log::debug!("clipboard send to {peer_id} failed: {e}");
            }
        }
    }

    async fn send_to_peer(
        &mut self,
        handle: PeerHandle,
        addr: Option<SocketAddr>,
        event: ProtoEvent,
    ) -> Result<(), String> {
        self.connection
            .send(handle, event)
            .await
            .map_err(|e| e.to_string())?;
        // Record which endpoint actually carried the frame so later
        // fan-out prefers it over a name that may resolve differently.
        if let Some(addr) = addr {
            self.peers.set_runtime(handle, addr);
        }
        Ok(())
    }
}

async fn recv_clipboard(monitor: &mut Option<ClipboardMonitor>) -> Option<ClipboardEvent> {
    match monitor.as_mut() {
        Some(monitor) => monitor.recv().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const FP_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn joiner_accepts_only_expected_fingerprint() {
        let ticket = PairTicket::new(FP_A.to_owned()).unwrap();
        let host = PeerRecord {
            id: "host:4252".into(),
            fingerprint: FP_B.to_owned(),
            clipboard_send: true,
        };
        assert!(matches!(
            validate_pair_outcome(&ticket, host),
            Err(PairingError::HostFingerprintMismatch { .. })
        ));
        let good = PeerRecord {
            id: "host:4252".into(),
            fingerprint: FP_A.to_owned(),
            clipboard_send: true,
        };
        assert!(validate_pair_outcome(&ticket, good).is_ok());
    }
}
