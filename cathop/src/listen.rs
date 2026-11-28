use cathop_proto::{PROTOCOL_MAGIC, ProtoEvent, encode_frame, read_frame};
use futures::{Stream, StreamExt};
use local_channel::mpsc::{Receiver, Sender, channel};
use std::{
    cell::Cell,
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::{JoinHandle, spawn_local};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::CertificateDer;

use crate::{crypto, pairing::PairingError, state::PeerStore};

fn handshake_allows_event(hello_ok: bool, event: &ProtoEvent) -> bool {
    hello_ok || matches!(event, ProtoEvent::Hello { .. })
}

#[derive(Error, Debug)]
pub enum ListenerCreationError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Rustls(#[from] rustls::Error),
}

pub(crate) type ListenerSession = u64;

#[derive(Clone)]
struct AcceptedConnection {
    session: ListenerSession,
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
}

#[derive(Clone, Default)]
struct ListenerSessions {
    next: Rc<Cell<ListenerSession>>,
    current: Rc<std::cell::RefCell<HashMap<SocketAddr, ListenerSession>>>,
}

impl ListenerSessions {
    fn allocate(&self, addr: SocketAddr) -> ListenerSession {
        let mut s = self.next.get().wrapping_add(1);
        if s == 0 {
            s = 1;
        }
        self.next.set(s);
        self.current.borrow_mut().insert(addr, s);
        s
    }
    fn is_current(&self, addr: SocketAddr, s: ListenerSession) -> bool {
        self.current.borrow().get(&addr).copied() == Some(s)
    }
    fn remove_if_current(&self, addr: SocketAddr, s: ListenerSession) -> bool {
        if !self.is_current(addr, s) {
            return false;
        }
        self.current.borrow_mut().remove(&addr);
        true
    }
}

pub(crate) enum ListenEvent {
    Msg {
        event: ProtoEvent,
        addr: SocketAddr,
        session: ListenerSession,
    },
    Accept {
        addr: SocketAddr,
        session: ListenerSession,
        fingerprint: String,
    },
    Disconnected {
        addr: SocketAddr,
        _session: ListenerSession,
    },
    #[allow(dead_code)]
    Rejected { fingerprint: String },
    Pairing {
        addr: SocketAddr,
        session: ListenerSession,
        fingerprint: String,
        event: ProtoEvent,
    },
}

#[derive(Debug)]
pub(crate) enum PairingOutbound {
    Peer {
        addr: SocketAddr,
        session: ListenerSession,
        event: ProtoEvent,
    },
}

#[derive(Clone)]
pub(crate) struct PairingProtocol {
    conns: Rc<AsyncMutex<HashMap<SocketAddr, AcceptedConnection>>>,
    sessions: ListenerSessions,
}

impl PairingProtocol {
    pub(crate) async fn send(&self, outbound: PairingOutbound) -> Result<(), PairingError> {
        let PairingOutbound::Peer {
            addr,
            session,
            event,
        } = outbound;
        let slot = self.conns.lock().await.get(&addr).cloned();
        let Some(slot) = slot else {
            return Err(PairingError::Timeout);
        };
        if !self.sessions.is_current(addr, session) || slot.session != session {
            return Err(PairingError::Timeout);
        }
        let bytes = encode_frame(&event).map_err(PairingError::Protocol)?;
        slot.tx.send(bytes).map_err(|_| PairingError::Timeout)
    }
}

pub(crate) struct CathopListener {
    listen_rx: Receiver<ListenEvent>,
    listen_tx: Sender<ListenEvent>,
    listen_task: JoinHandle<()>,
    conns: Rc<AsyncMutex<HashMap<SocketAddr, AcceptedConnection>>>,
    sessions: ListenerSessions,
    pairing_open: Arc<AtomicBool>,
}

struct ListenerSlot {
    accept_task: JoinHandle<()>,
}
impl Drop for ListenerSlot {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl CathopListener {
    pub(crate) async fn new(
        port: u16,
        cert: Vec<u8>,
        peer_store: Arc<PeerStore>,
    ) -> Result<Self, ListenerCreationError> {
        let (listen_tx, listen_rx) = channel();
        let connection_attempts: Arc<Mutex<VecDeque<String>>> = Default::default();
        let pairing_open = Arc::new(AtomicBool::new(false));
        let authorized = peer_store.clone();
        let allow_unknown = pairing_open.clone();

        let certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut cert.as_slice()).collect::<Result<Vec<_>, _>>()?;
        let key = rustls_pemfile::pkcs8_private_keys(&mut cert.as_slice())
            .next()
            .ok_or(ListenerCreationError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "no key",
            )))?
            .map_err(ListenerCreationError::Io)?;
        let config = ServerConfig::builder()
            .with_client_cert_verifier(Arc::new(FingerprintVerifier {
                authorized,
                allow_unknown,
                connection_attempts: connection_attempts.clone(),
            }))
            .with_single_cert(certs, key.into())?;
        let acceptor = TlsAcceptor::from(Arc::new(config));

        let conns: Rc<AsyncMutex<HashMap<SocketAddr, AcceptedConnection>>> =
            Rc::new(AsyncMutex::new(HashMap::new()));
        let sessions = ListenerSessions::default();
        let initial_addrs = enumerate_listenable_addrs();
        let mut listeners: HashMap<IpAddr, ListenerSlot> = HashMap::new();
        let mut bound = 0usize;
        for ip in &initial_addrs {
            if let Ok(l) = TcpListener::bind(SocketAddr::new(*ip, port)).await {
                let t = spawn_accept_task(
                    l,
                    acceptor.clone(),
                    listen_tx.clone(),
                    conns.clone(),
                    sessions.clone(),
                    connection_attempts.clone(),
                );
                listeners.insert(*ip, ListenerSlot { accept_task: t });
                bound += 1;
                log::info!("listening for TCP on {ip}:{port}");
            }
        }
        if bound == 0 {
            let fb = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
            if let Ok(l) = TcpListener::bind(SocketAddr::new(fb, port)).await {
                let t = spawn_accept_task(
                    l,
                    acceptor.clone(),
                    listen_tx.clone(),
                    conns.clone(),
                    sessions.clone(),
                    connection_attempts.clone(),
                );
                listeners.insert(fb, ListenerSlot { accept_task: t });
                log::info!("listening for TCP on {fb}:{port} (fallback)");
            }
        }
        let listen_task = spawn_supervisor_task(
            port,
            acceptor,
            listeners,
            listen_tx.clone(),
            conns.clone(),
            sessions.clone(),
            connection_attempts,
        );
        Ok(Self {
            conns,
            sessions,
            pairing_open,
            listen_rx,
            listen_tx,
            listen_task,
        })
    }

    pub(crate) fn set_pairing_open(&self, open: bool) {
        self.pairing_open.store(open, Ordering::Relaxed);
    }
    pub(crate) fn pairing_protocol(&self) -> PairingProtocol {
        PairingProtocol {
            conns: self.conns.clone(),
            sessions: self.sessions.clone(),
        }
    }
    pub(crate) async fn terminate(&mut self) {
        self.listen_task.abort();
        self.listen_tx.close();
    }
}

impl Stream for CathopListener {
    type Item = ListenEvent;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        loop {
            match self.listen_rx.poll_next_unpin(cx) {
                std::task::Poll::Ready(Some(event)) => {
                    if listen_event_is_current(&self.sessions, &event) {
                        return std::task::Poll::Ready(Some(event));
                    }
                }
                other => return other,
            }
        }
    }
}

fn listen_event_is_current(s: &ListenerSessions, e: &ListenEvent) -> bool {
    match e {
        ListenEvent::Msg { addr, session, .. }
        | ListenEvent::Accept { addr, session, .. }
        | ListenEvent::Pairing { addr, session, .. } => s.is_current(*addr, *session),
        ListenEvent::Disconnected { addr, .. } => s.current.borrow().get(addr).is_none(),
        ListenEvent::Rejected { .. } => true,
    }
}

fn is_listenable_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_link_local(),
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && (v6.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

fn enumerate_listenable_addrs() -> Vec<IpAddr> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .map(|i| match i.addr {
            if_addrs::IfAddr::V4(v4) => IpAddr::V4(v4.ip),
            if_addrs::IfAddr::V6(v6) => IpAddr::V6(v6.ip),
        })
        .filter(|ip| is_listenable_addr(*ip))
        .collect()
}

fn spawn_accept_task(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    tx: Sender<ListenEvent>,
    conns: Rc<AsyncMutex<HashMap<SocketAddr, AcceptedConnection>>>,
    sessions: ListenerSessions,
    _ca: Arc<Mutex<VecDeque<String>>>,
) -> JoinHandle<()> {
    spawn_local(async move {
        loop {
            match listener.accept().await {
                Ok((stream, addr)) => {
                    log::info!("tcp client connected, ip: {addr}");
                    let session = sessions.allocate(addr);
                    let (write_tx, mut write_rx) =
                        tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                    conns.lock().await.insert(
                        addr,
                        AcceptedConnection {
                            session,
                            tx: write_tx,
                        },
                    );
                    let a = acceptor.clone();
                    let t = tx.clone();
                    let s = sessions.clone();
                    let cn = conns.clone();
                    spawn_local(async move {
                        let conn = match a.accept(stream).await {
                            Ok(c) => c,
                            Err(e) => {
                                log::warn!("tls accept failed for {addr}: {e}");
                                return;
                            }
                        };
                        let fp = conn
                            .get_ref()
                            .1
                            .peer_certificates()
                            .and_then(|c| c.first())
                            .map(|c| crypto::generate_fingerprint(c.as_ref()))
                            .unwrap_or_default();
                        let _ = t.send(ListenEvent::Accept {
                            addr,
                            session,
                            fingerprint: fp.clone(),
                        });
                        let (read_half, write_half) = tokio::io::split(conn);
                        // Writer task: drain the channel and write to the TLS stream.
                        let write_handle = spawn_local(async move {
                            let mut stream = write_half;
                            while let Some(bytes) = write_rx.recv().await {
                                if stream.write_all(&bytes).await.is_err() {
                                    break;
                                }
                            }
                        });
                        drop(write_handle);
                        read_loop(read_half, addr, session, t, s, cn, fp).await;
                    });
                }
                Err(e) => log::warn!("accept: {e}"),
            }
        }
    })
}

fn spawn_supervisor_task(
    port: u16,
    acceptor: TlsAcceptor,
    mut listeners: HashMap<IpAddr, ListenerSlot>,
    tx: Sender<ListenEvent>,
    conns: Rc<AsyncMutex<HashMap<SocketAddr, AcceptedConnection>>>,
    sessions: ListenerSessions,
    ca: Arc<Mutex<VecDeque<String>>>,
) -> JoinHandle<()> {
    spawn_local(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        tick.tick().await;
        loop {
            tick.tick().await;
            let ips: HashSet<IpAddr> = enumerate_listenable_addrs().into_iter().collect();
            for ip in listeners
                .keys()
                .filter(|ip| !ips.contains(*ip))
                .copied()
                .collect::<Vec<_>>()
            {
                listeners.remove(&ip);
            }
            for ip in ips {
                if let std::collections::hash_map::Entry::Vacant(slot) = listeners.entry(ip) {
                    if let Ok(l) = TcpListener::bind(SocketAddr::new(ip, port)).await {
                        let t = spawn_accept_task(
                            l,
                            acceptor.clone(),
                            tx.clone(),
                            conns.clone(),
                            sessions.clone(),
                            ca.clone(),
                        );
                        slot.insert(ListenerSlot { accept_task: t });
                    }
                }
            }
        }
    })
}

async fn read_loop(
    mut conn: tokio::io::ReadHalf<tokio_rustls::server::TlsStream<TcpStream>>,
    addr: SocketAddr,
    session: ListenerSession,
    tx: Sender<ListenEvent>,
    sessions: ListenerSessions,
    conns: Rc<AsyncMutex<HashMap<SocketAddr, AcceptedConnection>>>,
    peer_fingerprint: String,
) {
    let hello_ok = Rc::new(Cell::new(false));
    loop {
        let frame = match read_frame(&mut conn).await {
            Ok(f) => f,
            Err(_) => break,
        };
        if !sessions.is_current(addr, session) {
            break;
        }
        match frame {
            ProtoEvent::PairRequest { .. } => {
                let _ = tx.send(ListenEvent::Pairing {
                    addr,
                    session,
                    fingerprint: peer_fingerprint.clone(),
                    event: frame,
                });
            }
            e if !handshake_allows_event(hello_ok.get(), &e) => {
                log::debug!("ignoring pre-Hello from {addr}: {e}");
            }
            ProtoEvent::Hello {
                magic,
                commit,
                capabilities,
            } => {
                if magic != PROTOCOL_MAGIC {
                    log::warn!("refusing {addr}: foreign handshake");
                    break;
                }
                hello_ok.set(true);
                if let Ok(b) = encode_frame(&ProtoEvent::hello(crate::config::local_commit())) {
                    if let Some(slot) = conns.lock().await.get(&addr).cloned() {
                        let _ = slot.tx.send(b);
                    }
                }
                let _ = tx.send(ListenEvent::Msg {
                    event: ProtoEvent::Hello {
                        magic,
                        commit,
                        capabilities,
                    },
                    addr,
                    session,
                });
            }
            e => {
                let _ = tx.send(ListenEvent::Msg {
                    event: e,
                    addr,
                    session,
                });
            }
        }
    }
    log::info!("tcp client disconnected {addr}");
    sessions.remove_if_current(addr, session);
    let _ = tx.send(ListenEvent::Disconnected {
        addr,
        _session: session,
    });
}

struct FingerprintVerifier {
    authorized: Arc<PeerStore>,
    allow_unknown: Arc<AtomicBool>,
    connection_attempts: Arc<Mutex<VecDeque<String>>>,
}

impl std::fmt::Debug for FingerprintVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FingerprintVerifier")
            .finish_non_exhaustive()
    }
}

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, tokio_rustls::rustls::Error>
    {
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        crate::pairing_transport::supported_signature_schemes()
    }
}

impl tokio_rustls::rustls::server::danger::ClientCertVerifier for FingerprintVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        ee: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<tokio_rustls::rustls::server::danger::ClientCertVerified, tokio_rustls::rustls::Error>
    {
        let fp = crypto::generate_fingerprint(ee.as_ref());
        if self.authorized.is_authorized(&fp) || self.allow_unknown.load(Ordering::Relaxed) {
            Ok(tokio_rustls::rustls::server::danger::ClientCertVerified::assertion())
        } else {
            self.connection_attempts.lock().unwrap().push_back(fp);
            Err(tokio_rustls::rustls::Error::General(
                "unauthorized fingerprint".into(),
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        Ok(tokio_rustls::rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        crate::pairing_transport::supported_signature_schemes()
    }
}
