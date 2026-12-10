//! Simplified, peer-based Cathop daemon.
//!
//! The daemon owns `state.json`, runs pairwise one-shot invites over the
//! TLS-over-TCP transport, and fans clipboard frames out to saved peers.

use std::{
    collections::{HashMap, HashSet},
    hash::{DefaultHasher, Hash, Hasher},
    io,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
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

use crate::{
    config::{StartupConfig, StartupConfigError},
    connection::{CathopConnection, KEEPALIVE_INTERVAL},
    crypto,
    listen::{
        CathopListener, ListenEvent, ListenerCreationError, PairingOutbound, PairingProtocol,
    },
    pairing::{self, INVITE_TTL, PairCode, PairingError, tokens_equal},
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

/// How many wrong codes may be submitted before an invite is locked.
const MAX_PAIR_ATTEMPTS: u32 = 5;
const PAIR_LOCKOUT: Duration = Duration::from_secs(60);

fn clipboard_hash(content: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    content.hash(&mut hasher);
    hasher.finish()
}

/// The listening port a peer advertised in its `HOST:PORT` record. Used
/// when self-healing an endpoint after an IP change: the inbound TLS
/// source port is ephemeral, so we rewrite the IP but keep this port.
fn stored_port(id: &str) -> u16 {
    id.rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .unwrap_or(4252)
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

struct PendingInvite {
    expires_at: Instant,
    /// Failed attempts counted per source IP so a single hostile
    /// machine cannot burn the invite's attempt budget for everyone.
    failed_by_source: HashMap<IpAddr, u32>,
    locked_until: Option<Instant>,
}

/// Records one rejected pairing attempt from `source`. The invite locks
/// once the *same* source has failed `MAX_PAIR_ATTEMPTS` times, so one
/// attacker address cannot lock out a legitimate joiner from another
/// address. Returns false for an invite that is already expired, which
/// is ignored rather than extended.
fn note_bad_attempt(invite: &mut PendingInvite, source: IpAddr, now: Instant) -> bool {
    if invite.expires_at <= now {
        return false;
    }
    let attempts = invite.failed_by_source.entry(source).or_insert(0);
    *attempts += 1;
    if *attempts >= MAX_PAIR_ATTEMPTS {
        invite.locked_until = Some(now + PAIR_LOCKOUT);
    }
    true
}

pub struct Service {
    port: u16,
    fingerprint: String,
    cert: crypto::Certificate,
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
        let mut keepalive = tokio::time::interval(KEEPALIVE_INTERVAL);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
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
                _ = keepalive.tick() => {
                    // BDD: Ping/Pong keep sessions alive; sessions that
                    // miss too many Pongs are dropped and re-dial on the
                    // next clipboard send.
                    self.connection.keepalive_tick().await;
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
            FrontendRequest::Invite { host } => match self.create_invite(host.as_deref()) {
                Ok((command, code)) => {
                    self.notify(FrontendEvent::Invited {
                        command,
                        code: code.as_str().to_owned(),
                        host_fingerprint: self.fingerprint.clone(),
                        expires_in_secs: INVITE_TTL.as_secs(),
                    })
                    .await
                }
                Err(e) => self.notify(FrontendEvent::Error(e)).await,
            },
            FrontendRequest::Pair { endpoint, code } => match self.pair(&endpoint, &code).await {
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

    fn create_invite(&mut self, host_override: Option<&str>) -> Result<(String, PairCode), String> {
        let code = loop {
            let candidate = PairCode::generate().map_err(|e| e.to_string())?;
            if !self.pending_invites.contains_key(&candidate.token()) {
                break candidate;
            }
        };
        // `cathop invite --host HOST[:PORT]` forces the advertised
        // address; otherwise prefer a normal LAN IPv4 over whatever
        // the default-route (often VPN) interface reports.
        let (host, port) = match host_override {
            Some(spec) => {
                pairing::resolve_host_override(spec, self.port).map_err(|e| e.to_string())?
            }
            None => (
                pairing::default_invite_host().map_err(|e| e.to_string())?,
                self.port,
            ),
        };
        let command = pairing::invite_command(&host, port, &code);
        self.pending_invites.insert(
            code.token(),
            PendingInvite {
                expires_at: Instant::now() + INVITE_TTL,
                failed_by_source: HashMap::new(),
                locked_until: None,
            },
        );
        self.listener.set_pairing_open(true);
        Ok((command, code))
    }

    async fn pair(&mut self, endpoint: &str, code: &str) -> Result<PeerRecord, PairingError> {
        let code = PairCode::parse(code)?;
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
        let outcome = connector.pair(addr, &code).await?;
        let host = ipc_peer(outcome.host);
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
            ListenEvent::Accept {
                addr, fingerprint, ..
            } => self.handle_peer_accept(addr, fingerprint).await,
            ListenEvent::Disconnected { addr, .. } => {
                // BDD: status must return to disconnected. Inbound peer
                // records are keyed by the remote endpoint, so match by
                // the session's source address.
                log::debug!("peer session from {addr} ended");
                self.peers.clear_runtime_by_addr(addr);
            }
            ListenEvent::Msg {
                event: ProtoEvent::Ping,
                addr,
                session,
            } => {
                // BDD: a Ping on an established session is answered
                // with a Pong so the peer keeps the session alive.
                let _ = self
                    .pairing_protocol
                    .send(PairingOutbound::Peer {
                        addr,
                        session,
                        event: ProtoEvent::Pong(true),
                    })
                    .await;
            }
            ListenEvent::Msg {
                event: ProtoEvent::Pong(_),
                ..
            } => {
                // Outbound-session Pongs are handled by the connection
                // reader task.
            }
            _ => {}
        }
    }

    /// Self-heal a peer's stored endpoint. When a known, authorized peer
    /// re-dials us, its TLS source address is `source_addr` (an ephemeral
    /// port), while the record keeps the peer's listening port. If the
    /// source IP differs from the stored endpoint, rewrite the record to
    /// that IP — keeping the stored port — so outbound fan-out can reach
    /// the peer again after it changes address.
    async fn handle_peer_accept(&mut self, source_addr: SocketAddr, fingerprint: String) {
        log::debug!("peer connection event for {fingerprint} from {source_addr}");
        if !self.peer_store.is_authorized(&fingerprint) {
            return;
        }
        let Some(handle) = self.peers.peer_by_fingerprint(&fingerprint) else {
            return;
        };
        let Some((record, _)) = self.peers.peer(handle) else {
            return;
        };
        // The peer now has a live inbound TLS session; reflect that in
        // `status` until a Disconnected event clears it again.
        self.peers.set_runtime(handle, source_addr);
        // Keep the listening port the peer advertised at pairing time;
        // the inbound source port is ephemeral and would be wrong to dial.
        let new_ip = source_addr.ip();
        let known_ip = record
            .id
            .rsplit_once(':')
            .and_then(|(host, _)| host.parse::<std::net::IpAddr>().ok());
        if known_ip == Some(new_ip) {
            return;
        }
        let old_id = record.id.clone();
        let new_id = format!("{new_ip}:{}", stored_port(&old_id));
        let mut updated = record.clone();
        updated.id = new_id.clone();
        if let Err(e) = self.peer_store.set_peer_id(&fingerprint, new_id.clone()) {
            log::warn!("failed to update endpoint for peer {old_id}: {e}");
            return;
        }
        self.peers.set_record(handle, updated);
        // Drop the now-stale outbound connection so the next send re-dials
        // the peer at its new address.
        self.connection.remove(handle).await;
        log::info!("peer {old_id} changed address, updating endpoint to {new_id}");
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
        let now = Instant::now();
        let source = addr.ip();
        let matched = self
            .pending_invites
            .keys()
            .find(|t| tokens_equal(t, &token))
            .copied();
        let locked = matched
            .and_then(|key| self.pending_invites[&key].locked_until)
            .is_some_and(|until| until > now);
        let valid = matched.is_some() && !locked;
        // The joiner's self-reported `connect_addr` only supplies the
        // port it listens on; the host part is attacker-controlled and
        // is replaced by the address the connection actually came from
        // (mirroring `handle_peer_accept`'s endpoint self-healing).
        let advertised_port = if connect_addr.is_empty() {
            None
        } else {
            pairing::parse_endpoint(&connect_addr)
                .ok()
                .map(|(_, port)| port)
        };
        if !valid || self.peer_store.is_authorized(&fingerprint) || advertised_port.is_none() {
            if matched.is_none() {
                // Count failures per source IP so one hostile machine
                // cannot lock the invite for a joiner elsewhere.
                for invite in self.pending_invites.values_mut() {
                    note_bad_attempt(invite, source, now);
                }
            }
            let reason = if advertised_port.is_none() {
                "invalid connect address"
            } else if !valid {
                if locked {
                    "too many attempts"
                } else {
                    "invalid or expired code"
                }
            } else {
                "already paired"
            };
            let event = ProtoEvent::PairRejected {
                reason: reason.to_owned(),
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
        let peer_id = format!("{source}:{}", advertised_port.expect("validated above"));
        let record = PeerRecord {
            id: peer_id.clone(),
            fingerprint: fingerprint.clone(),
            clipboard_send: true,
        };
        // Remember whether an endpoint with this id already existed, so
        // a failed delivery can restore exactly the prior state instead
        // of deleting a pre-existing record that happens to share the id.
        let preexisting = self.peer_store.get_peer(&peer_id);
        // Persist before sending the acceptance. If validation or the
        // write fails, reject without mutating anything.
        if let Err(e) = self.peer_store.upsert_peer(state_peer(record.clone())) {
            log::warn!("failed to persist paired peer: {e}");
            let _ = self
                .pairing_protocol
                .send(PairingOutbound::Peer {
                    addr,
                    session,
                    event: ProtoEvent::PairRejected {
                        reason: "failed to persist peer".to_owned(),
                    },
                })
                .await;
            return;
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
            // Register the peer in the in-memory manager so clipboard
            // fan-out can reach it. The record is already persisted; a
            // missing handle here would leave the peer listed in
            // `peers`/`status` but unreachable for sync.
            self.peers.add_peer(ipc_peer(record.clone()));
        } else {
            // Delivery failed: roll back both the persistent record and
            // any in-memory entry so the peer is fully unpaired. Restore
            // a pre-existing record instead of deleting it.
            match preexisting {
                Some(old) => {
                    if let Err(e) = self.peer_store.upsert_peer(old) {
                        log::warn!("failed to restore pre-existing peer {peer_id}: {e}");
                    }
                }
                None => {
                    let _ = self.peer_store.remove_peer(&peer_id);
                }
            }
            if let Some(handle) = self.peers.peer_by_id(&peer_id) {
                self.connection.remove(handle).await;
                self.peers.remove_peer(handle);
            }
        }
    }

    async fn handle_local_clipboard_event(&mut self, event: Option<ClipboardEvent>) {
        let Some(ClipboardEvent::Text(content)) = event else {
            return;
        };
        let from = self.fingerprint.clone();
        let key = (from.clone(), clipboard_hash(&content));
        self.recent_forwarded.insert(key, Instant::now());
        let targets = self.peers.clipboard_send_targets();
        log::debug!(
            "local clipboard event: {} bytes, {} send targets",
            content.len(),
            targets.len()
        );
        for handle in targets {
            let Some((peer, _)) = self.peers.peer(handle) else {
                continue;
            };
            let peer_id = peer.id.clone();
            let event = ProtoEvent::Clipboard {
                from_fingerprint: from.clone(),
                content: content.clone(),
            };
            let connection = self.connection.clone();
            tokio::task::spawn_local(async move {
                Self::send_to_peer(connection, handle, peer_id, event).await;
            });
        }
    }

    async fn handle_clipboard_received(&mut self, from_fingerprint: String, content: String) {
        log::debug!(
            "clipboard received from {from_fingerprint}: {} bytes",
            content.len()
        );
        if let Some(monitor) = self.clipboard_monitor.as_ref() {
            monitor.update_last_content(content.clone());
        }
        if let Err(e) = self
            .clipboard_emulation
            .set(ClipboardEvent::Text(content.clone()))
            .await
        {
            // A write that timed out was already warned (rate-limited) at
            // its source; warning again here would log once per inbound
            // frame while the compositor stays wedged.
            if !matches!(e, ClipboardError::Timeout(_)) {
                log::warn!("failed to set local clipboard: {e}");
            }
        }
        let key = (from_fingerprint.clone(), clipboard_hash(&content));
        if self.recent_forwarded.contains_key(&key) {
            return;
        }
        self.recent_forwarded.insert(key, Instant::now());
        for handle in self.peers.clipboard_send_targets() {
            let Some((peer, _)) = self.peers.peer(handle) else {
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
            let connection = self.connection.clone();
            tokio::task::spawn_local(async move {
                Self::send_to_peer(connection, handle, peer_id, event).await;
            });
        }
    }

    /// Sends on owned, `Rc`-backed state so the future can be spawned on the
    /// daemon's `LocalSet` without borrowing the service loop. Failures are
    /// logged here (throttled per peer) because the spawn site has nothing to
    /// do with the error, and a silently dropped frame is how a sync outage
    /// stays invisible.
    async fn send_to_peer(
        connection: CathopConnection,
        handle: PeerHandle,
        peer_id: String,
        event: ProtoEvent,
    ) {
        if let Err(e) = connection.send(handle, event).await {
            connection.note_send_failure(handle, &peer_id, &e.to_string());
        }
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

    fn pending(now: Instant) -> PendingInvite {
        PendingInvite {
            expires_at: now + INVITE_TTL,
            failed_by_source: HashMap::new(),
            locked_until: None,
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn bad_attempts_lock_the_invite_after_five_failures_from_one_source() {
        let now = Instant::now();
        let attacker = ip("10.0.0.66");
        let mut invite = pending(now);
        for expected in 1..MAX_PAIR_ATTEMPTS {
            assert!(note_bad_attempt(&mut invite, attacker, now));
            assert_eq!(invite.failed_by_source[&attacker], expected);
            assert_eq!(invite.locked_until, None);
        }
        assert!(note_bad_attempt(&mut invite, attacker, now));
        assert_eq!(invite.locked_until, Some(now + PAIR_LOCKOUT));
    }

    #[test]
    fn one_attacker_cannot_lock_the_invite_for_other_addresses() {
        // Four failures from each of two sources: neither alone reaches
        // the lock threshold, so a legitimate joiner is unaffected.
        let now = Instant::now();
        let attacker = ip("10.0.0.66");
        let joiner = ip("10.0.0.67");
        let mut invite = pending(now);
        for _ in 0..(MAX_PAIR_ATTEMPTS - 1) {
            assert!(note_bad_attempt(&mut invite, attacker, now));
            assert!(note_bad_attempt(&mut invite, joiner, now));
        }
        assert_eq!(invite.locked_until, None);
        // The joiner itself only locks after its own five failures.
        assert!(note_bad_attempt(&mut invite, joiner, now));
        assert_eq!(invite.locked_until, Some(now + PAIR_LOCKOUT));
    }

    #[test]
    fn expired_invite_is_ignored_by_attempt_tracking() {
        let now = Instant::now();
        let mut invite = pending(now);
        invite.expires_at = now;
        assert!(!note_bad_attempt(&mut invite, ip("10.0.0.66"), now));
        assert!(invite.failed_by_source.is_empty());
        assert_eq!(invite.locked_until, None);
    }
}
