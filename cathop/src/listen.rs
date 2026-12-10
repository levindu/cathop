use cathop_proto::{PROTOCOL_MAGIC, ProtoEvent, encode_frame, read_frame};
use futures::{Stream, StreamExt};
use local_channel::mpsc::{Receiver, Sender, channel};
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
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
                authorized: authorized.clone(),
                allow_unknown,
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
                    authorized.clone(),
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
                    authorized.clone(),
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
            authorized,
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
    listenable_addrs(netdev::get_interfaces().into_iter().flat_map(interface_ips))
}

/// All unicast addresses assigned to one interface.
fn interface_ips(iface: netdev::Interface) -> impl Iterator<Item = IpAddr> {
    iface
        .ipv4
        .into_iter()
        .map(|net| IpAddr::V4(net.addr()))
        .chain(iface.ipv6.into_iter().map(|net| IpAddr::V6(net.addr())))
}

fn listenable_addrs(ips: impl Iterator<Item = IpAddr>) -> Vec<IpAddr> {
    ips.filter(|ip| is_listenable_addr(*ip)).collect()
}

fn spawn_accept_task(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    tx: Sender<ListenEvent>,
    conns: Rc<AsyncMutex<HashMap<SocketAddr, AcceptedConnection>>>,
    sessions: ListenerSessions,
    authorized: Arc<PeerStore>,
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
                    let auth = authorized.clone();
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
                        read_loop(read_half, addr, session, t, s, cn, fp, auth).await;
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
    authorized: Arc<PeerStore>,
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
                            authorized.clone(),
                        );
                        slot.insert(ListenerSlot { accept_task: t });
                    }
                }
            }
        }
    })
}

#[allow(clippy::too_many_arguments)]
async fn read_loop<T>(
    mut conn: tokio::io::ReadHalf<tokio_rustls::server::TlsStream<T>>,
    addr: SocketAddr,
    session: ListenerSession,
    tx: Sender<ListenEvent>,
    sessions: ListenerSessions,
    conns: Rc<AsyncMutex<HashMap<SocketAddr, AcceptedConnection>>>,
    peer_fingerprint: String,
    authorized: Arc<PeerStore>,
) where
    T: tokio::io::AsyncRead + AsyncWrite + Unpin,
{
    let hello_ok = Rc::new(Cell::new(false));
    loop {
        let frame = match read_frame(&mut conn).await {
            Ok(f) => f,
            Err(_) => break,
        };
        if !sessions.is_current(addr, session) {
            break;
        }
        // A completed TLS handshake plus an open invite window is not
        // authorization to send application frames: an unknown peer may
        // only pair. Anything else is dropped on the floor.
        if !matches!(frame, ProtoEvent::PairRequest { .. })
            && !authorized.is_authorized(&peer_fingerprint)
        {
            log::warn!("dropping unauthorized frame from {addr}: {frame}");
            continue;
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
    drop_connection(&conns, addr, session).await;
    let _ = tx.send(ListenEvent::Disconnected {
        addr,
        _session: session,
    });
}

/// Remove the `conns` entry for `addr` when it still belongs to `session`
/// (a newer connection from the same address must not be evicted) and
/// drop the writer sender so the writer task ends and the TLS stream
/// closes instead of lingering in CLOSE-WAIT.
async fn drop_connection(
    conns: &Rc<AsyncMutex<HashMap<SocketAddr, AcceptedConnection>>>,
    addr: SocketAddr,
    session: ListenerSession,
) {
    let mut map = conns.lock().await;
    if matches!(map.get(&addr), Some(entry) if entry.session == session) {
        map.remove(&addr);
    }
}

struct FingerprintVerifier {
    authorized: Arc<PeerStore>,
    allow_unknown: Arc<AtomicBool>,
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
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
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
            Err(tokio_rustls::rustls::Error::General(
                "unauthorized fingerprint".into(),
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::PeerRecord;
    use futures::FutureExt;
    use std::time::Duration;
    use tempfile::TempDir;
    use tokio::io::DuplexStream;
    use tokio_rustls::rustls::ClientConfig;
    use tokio_rustls::rustls::client::danger::ServerCertVerifier;
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, ServerName};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    /// A self-signed certificate plus PKCS#8 key, PEM-encoded in the same
    /// concatenated shape `crypto::generate_key_and_cert` produces on disk.
    fn test_cert() -> Vec<u8> {
        let kp = rcgen::generate_simple_self_signed(vec!["ignored".to_string()])
            .expect("generate test certificate");
        format!("{}\n{}\n", kp.cert.pem(), kp.key_pair.serialize_pem()).into_bytes()
    }

    fn split_pem(pem: &[u8]) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let certs = rustls_pemfile::certs(&mut &pem[..])
            .collect::<Result<Vec<_>, _>>()
            .expect("parse certificates");
        let key = rustls_pemfile::pkcs8_private_keys(&mut &pem[..])
            .next()
            .expect("private key entry")
            .expect("parse private key");
        (certs, key.into())
    }

    /// rustls refuses to *build* a certificate/identity whose key does not
    /// match the certificate (`InconsistentKeys`), so an attacker cannot
    /// use `with_single_cert` / `with_client_auth_cert`. A hostile peer
    /// can still put any certificate on the wire and sign with any key;
    /// the test reproduces that with an explicit `CertifiedKey` resolver.
    fn foreign_signer(key_pem: &[u8]) -> Arc<dyn rustls::sign::SigningKey> {
        let (_, key) = split_pem(key_pem);
        rustls::crypto::ring::default_provider()
            .key_provider
            .load_private_key(key)
            .expect("load foreign signing key")
    }

    #[derive(Debug)]
    struct FixedClientCert(Arc<rustls::sign::CertifiedKey>);

    impl tokio_rustls::rustls::client::ResolvesClientCert for FixedClientCert {
        fn resolve(
            &self,
            _: &[&[u8]],
            _: &[rustls::SignatureScheme],
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
        fn has_certs(&self) -> bool {
            true
        }
    }

    #[derive(Debug)]
    struct FixedServerCert(Arc<rustls::sign::CertifiedKey>);

    impl tokio_rustls::rustls::server::ResolvesServerCert for FixedServerCert {
        fn resolve(
            &self,
            _: tokio_rustls::rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    /// Client that presents `cert_pem` but signs with `key_pem`.
    fn attacker_client_config(cert_pem: &[u8], key_pem: &[u8]) -> Arc<ClientConfig> {
        let (certs, _) = split_pem(cert_pem);
        let id = Arc::new(rustls::sign::CertifiedKey::new(
            certs,
            foreign_signer(key_pem),
        ));
        Arc::new(
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
                .with_client_cert_resolver(Arc::new(FixedClientCert(id))),
        )
    }

    /// Server that presents `cert_pem` but signs with `key_pem`.
    fn attacker_server_config(
        cert_pem: &[u8],
        key_pem: &[u8],
        verifier: Arc<FingerprintVerifier>,
    ) -> Arc<ServerConfig> {
        let (certs, _) = split_pem(cert_pem);
        let id = Arc::new(rustls::sign::CertifiedKey::new(
            certs,
            foreign_signer(key_pem),
        ));
        Arc::new(
            ServerConfig::builder()
                .with_client_cert_verifier(verifier)
                .with_cert_resolver(Arc::new(FixedServerCert(id))),
        )
    }

    fn verifier(store: Arc<PeerStore>, allow_unknown: bool) -> Arc<FingerprintVerifier> {
        Arc::new(FingerprintVerifier {
            authorized: store,
            allow_unknown: Arc::new(AtomicBool::new(allow_unknown)),
        })
    }

    fn server_config_with_key(
        cert_pem: &[u8],
        key_pem: &[u8],
        verifier: Arc<FingerprintVerifier>,
    ) -> Arc<ServerConfig> {
        let (certs, _) = split_pem(cert_pem);
        let (_, key) = split_pem(key_pem);
        Arc::new(
            ServerConfig::builder()
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .expect("server config"),
        )
    }

    fn server_config(server_cert: &[u8], verifier: Arc<FingerprintVerifier>) -> Arc<ServerConfig> {
        server_config_with_key(server_cert, server_cert, verifier)
    }

    /// Test client that accepts any server certificate (production pins
    /// the fingerprint after the handshake) but verifies handshake
    /// signatures for real, exactly like the fixed verifiers do.
    #[derive(Debug)]
    struct AcceptAnyServerCert;

    impl ServerCertVerifier for AcceptAnyServerCert {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: tokio_rustls::rustls::pki_types::UnixTime,
        ) -> Result<
            tokio_rustls::rustls::client::danger::ServerCertVerified,
            tokio_rustls::rustls::Error,
        > {
            Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &tokio_rustls::rustls::DigitallySignedStruct,
        ) -> Result<
            tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
            tokio_rustls::rustls::Error,
        > {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &rustls::crypto::ring::default_provider().signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &tokio_rustls::rustls::DigitallySignedStruct,
        ) -> Result<
            tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
            tokio_rustls::rustls::Error,
        > {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &rustls::crypto::ring::default_provider().signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    fn client_config_with_key(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        verifier: Arc<dyn ServerCertVerifier>,
    ) -> Arc<ClientConfig> {
        Arc::new(
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_client_auth_cert(certs, key)
                .expect("client config"),
        )
    }

    fn client_config_with_verifier(
        client_cert: &[u8],
        verifier: Arc<dyn ServerCertVerifier>,
    ) -> Arc<ClientConfig> {
        let (certs, key) = split_pem(client_cert);
        client_config_with_key(certs, key, verifier)
    }

    fn client_config(client_cert: &[u8]) -> Arc<ClientConfig> {
        client_config_with_verifier(client_cert, Arc::new(AcceptAnyServerCert))
    }

    type DuplexServerTls = tokio_rustls::server::TlsStream<DuplexStream>;
    type DuplexClientTls = tokio_rustls::client::TlsStream<DuplexStream>;

    /// Run a real in-process TLS handshake over `tokio::io::duplex`.
    async fn handshake(
        server: Arc<ServerConfig>,
        client: Arc<ClientConfig>,
    ) -> (
        std::io::Result<DuplexServerTls>,
        std::io::Result<DuplexClientTls>,
    ) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(server);
        let connector = TlsConnector::from(client);
        let name = ServerName::try_from("ignored".to_string()).expect("server name");
        tokio::time::timeout(Duration::from_secs(10), async {
            futures::future::join(
                acceptor.accept(server_io),
                connector.connect(name, client_io),
            )
            .await
        })
        .await
        .expect("TLS handshake hung")
    }

    fn empty_store() -> (TempDir, Arc<PeerStore>) {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(PeerStore::load_or_create(dir.path().join("state.json")).unwrap());
        (dir, store)
    }

    fn authorize(store: &PeerStore, cert_pem: &[u8]) -> String {
        let fp = crypto::certificate_fingerprint(&cert_pem.to_vec());
        store
            .upsert_peer(PeerRecord {
                id: "10.0.0.9:4252".to_owned(),
                fingerprint: fp.clone(),
                clipboard_send: true,
            })
            .expect("authorize peer");
        fp
    }

    /// Finding 1(a): a trusted fingerprint proves nothing without the
    /// matching private key. The server must verify the client's
    /// CertificateVerify signature against the presented certificate.
    #[tokio::test]
    async fn trusted_fingerprint_with_foreign_private_key_is_rejected() {
        let (_dir, store) = empty_store();
        let trusted = test_cert();
        authorize(&store, &trusted);
        let server = server_config(&test_cert(), verifier(store.clone(), false));

        // Control: the certificate with its own key completes the handshake.
        let (s, c) = handshake(server.clone(), client_config(&trusted)).await;
        assert!(
            s.is_ok(),
            "matching key must complete the handshake: {:?}",
            s.err()
        );
        assert!(
            c.is_ok(),
            "client must complete the handshake: {:?}",
            c.err()
        );

        // Attack: certificates are public, so an attacker presents the
        // trusted certificate but signs with a different key pair.
        let attacker = attacker_client_config(&trusted, &test_cert());
        let (s, _) = handshake(server, attacker).await;
        assert!(
            s.is_err(),
            "a trusted certificate signed by a foreign key must fail the handshake"
        );
    }

    /// Finding 1(b): the mirror case — the client-side
    /// `ServerCertVerifier` impl of `FingerprintVerifier` must reject a
    /// server that presents the pinned certificate without its key.
    #[tokio::test]
    async fn fingerprint_verifier_client_side_rejects_server_without_its_key() {
        let (_dir, store) = empty_store();
        let pinned = test_cert();
        // The client also presents this certificate to the server, so it
        // must pass the server's authorization check; this test is about
        // signature verification, not about the fingerprint gate.
        authorize(&store, &pinned);

        // Attacker server: pinned certificate, foreign key.
        let server = attacker_server_config(&pinned, &test_cert(), verifier(store.clone(), false));
        let client = client_config_with_verifier(&pinned, verifier(store.clone(), false));
        let (s, _) = handshake(server, client).await;
        assert!(
            s.is_err(),
            "a server presenting the pinned certificate without its key must fail"
        );

        // Honest server holds the pinned key.
        let server = server_config(&pinned, verifier(store.clone(), false));
        let client = client_config_with_verifier(&pinned, verifier(store, false));
        let (s, c) = handshake(server, client).await;
        assert!(
            s.is_ok() && c.is_ok(),
            "the pinned certificate with its own key must succeed: {:?} {:?}",
            s.err(),
            c.err()
        );
    }

    struct ReadLoopOutcome {
        events: Vec<ListenEvent>,
        conns: Rc<AsyncMutex<HashMap<SocketAddr, AcceptedConnection>>>,
        write_rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        addr: SocketAddr,
    }

    /// Run `read_loop` against a real in-process TLS client. The harness
    /// pre-inserts the `conns` entry exactly like `spawn_accept_task`
    /// does, and holds the writer channel so the test can observe when
    /// the map-held sender is dropped. The client writes `frames` and
    /// then closes the connection, which ends `read_loop`.
    async fn run_read_loop(
        client_cert: &[u8],
        store: Arc<PeerStore>,
        allow_unknown: bool,
        frames: &[ProtoEvent],
    ) -> ReadLoopOutcome {
        let server = server_config(&test_cert(), verifier(store.clone(), allow_unknown));
        let client = client_config(client_cert);
        let (server_tls, client_tls) = handshake(server, client).await;
        let client_tls = client_tls.expect("client handshake");
        let server_tls = server_tls.expect("server handshake");

        let fp = crypto::certificate_fingerprint(&client_cert.to_vec());
        let (listen_tx, mut listen_rx) = channel();
        let sessions = ListenerSessions::default();
        let addr: SocketAddr = "192.168.1.50:40000".parse().expect("socket addr");
        let session = sessions.allocate(addr);
        let conns: Rc<AsyncMutex<HashMap<SocketAddr, AcceptedConnection>>> =
            Rc::new(AsyncMutex::new(HashMap::new()));
        let (write_tx, write_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        conns.lock().await.insert(
            addr,
            AcceptedConnection {
                session,
                tx: write_tx,
            },
        );

        let (read_half, _write_half) = tokio::io::split(server_tls);
        let authorized = store;
        let frames = frames.to_vec();
        let client_task = async move {
            let mut c = client_tls;
            for f in &frames {
                let bytes = encode_frame(f).expect("encode frame");
                c.write_all(&bytes).await.expect("write frame");
            }
            drop(c); // closing the TLS stream ends `read_loop`
        };
        let loop_task = read_loop(
            read_half,
            addr,
            session,
            listen_tx,
            sessions,
            conns.clone(),
            fp,
            authorized,
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            futures::future::join(client_task, loop_task).await;
        })
        .await
        .expect("read_loop did not finish");

        let mut events = Vec::new();
        while let Some(ev) = listen_rx.next().now_or_never().flatten() {
            events.push(ev);
        }
        ReadLoopOutcome {
            events,
            conns,
            write_rx,
            addr,
        }
    }

    /// Finding 2: while an invite window is open (`allow_unknown`), an
    /// unauthorized fingerprint may still pair, but must not be able to
    /// inject application frames — notably a Clipboard frame — into the
    /// service.
    #[tokio::test]
    async fn unauthorized_peer_cannot_inject_frames_while_pairing_is_open() {
        let (_dir, store) = empty_store();
        let intruder = test_cert();
        let intruder_fp = crypto::certificate_fingerprint(&intruder);
        let frames = vec![
            ProtoEvent::hello(*b"deadbeef"),
            ProtoEvent::Clipboard {
                from_fingerprint: intruder_fp.clone(),
                content: "pwned".to_owned(),
            },
            ProtoEvent::PairRequest {
                token: [7u8; 32],
                connect_addr: "192.168.1.99:4252".to_owned(),
            },
        ];
        let out = run_read_loop(&intruder, store, true, &frames).await;
        assert!(
            !out.events
                .iter()
                .any(|e| matches!(e, ListenEvent::Msg { .. })),
            "an unauthorized fingerprint must not produce ListenEvent::Msg"
        );
        assert!(
            out.events.iter().any(|e| matches!(
                e,
                ListenEvent::Pairing {
                    fingerprint,
                    event: ProtoEvent::PairRequest { .. },
                    ..
                } if *fingerprint == intruder_fp
            )),
            "PairRequest from an unknown peer must still be forwarded for pairing"
        );
    }

    /// Finding 2, control: behaviour for known (authorized) peers must
    /// not change — Hello and Clipboard frames are forwarded.
    #[tokio::test]
    async fn authorized_peer_clipboard_frame_is_forwarded() {
        let (_dir, store) = empty_store();
        let peer = test_cert();
        let fp = authorize(&store, &peer);
        let frames = vec![
            ProtoEvent::hello(*b"deadbeef"),
            ProtoEvent::Clipboard {
                from_fingerprint: fp,
                content: "hello".to_owned(),
            },
        ];
        let out = run_read_loop(&peer, store, false, &frames).await;
        let msgs: Vec<&ListenEvent> = out
            .events
            .iter()
            .filter(|e| matches!(e, ListenEvent::Msg { .. }))
            .collect();
        assert_eq!(msgs.len(), 2, "Hello and Clipboard must both be forwarded");
        assert!(matches!(
            msgs[0],
            ListenEvent::Msg {
                event: ProtoEvent::Hello { .. },
                ..
            }
        ));
        assert!(matches!(
            msgs[1],
            ListenEvent::Msg {
                event: ProtoEvent::Clipboard { content, .. },
                ..
            } if content == "hello"
        ));
    }

    /// Finding 3: when `read_loop` exits, the `conns` entry for the
    /// current session must be removed and the writer's sender dropped,
    /// so the writer task ends and the TLS socket can close instead of
    /// leaking in CLOSE-WAIT.
    #[tokio::test]
    async fn read_loop_exit_removes_connection_entry_and_drops_sender() {
        let (_dir, store) = empty_store();
        let peer = test_cert();
        authorize(&store, &peer);
        let mut out = run_read_loop(&peer, store, false, &[]).await;
        assert!(
            out.conns.lock().await.get(&out.addr).is_none(),
            "the conns entry must be removed when read_loop exits"
        );
        assert!(
            matches!(
                out.write_rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
            ),
            "the map-held writer sender must be dropped so the writer task ends"
        );
    }

    /// Finding 3: a stale session's cleanup must not evict a newer
    /// connection that took over the same address.
    #[tokio::test]
    async fn stale_read_loop_exit_keeps_the_newer_connection() {
        let (_dir, store) = empty_store();
        let peer = test_cert();
        authorize(&store, &peer);
        let server = server_config(&test_cert(), verifier(store.clone(), false));
        let client = client_config(&peer);
        let (server_tls, client_tls) = handshake(server, client).await;
        let client_tls = client_tls.expect("client handshake");
        let server_tls = server_tls.expect("server handshake");

        let (listen_tx, _listen_rx) = channel();
        let sessions = ListenerSessions::default();
        let addr: SocketAddr = "192.168.1.50:40001".parse().expect("socket addr");
        let stale = sessions.allocate(addr);
        let conns: Rc<AsyncMutex<HashMap<SocketAddr, AcceptedConnection>>> =
            Rc::new(AsyncMutex::new(HashMap::new()));
        let (tx1, _rx1) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        conns.lock().await.insert(
            addr,
            AcceptedConnection {
                session: stale,
                tx: tx1,
            },
        );
        // A newer connection from the same address takes the entry over.
        let fresh = sessions.allocate(addr);
        let (tx2, mut rx2) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        conns.lock().await.insert(
            addr,
            AcceptedConnection {
                session: fresh,
                tx: tx2,
            },
        );

        let (read_half, _write_half) = tokio::io::split(server_tls);
        let fp = crypto::certificate_fingerprint(&peer.to_vec());
        let authorized = store;
        let client_task = async move {
            let mut c = client_tls;
            let bytes = encode_frame(&ProtoEvent::Ping).expect("encode frame");
            c.write_all(&bytes).await.expect("write frame");
            drop(c);
        };
        let loop_task = read_loop(
            read_half,
            addr,
            stale,
            listen_tx,
            sessions,
            conns.clone(),
            fp,
            authorized,
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            futures::future::join(client_task, loop_task).await;
        })
        .await
        .expect("read_loop did not finish");

        let map = conns.lock().await;
        let entry = map
            .get(&addr)
            .expect("the newer connection's entry must survive the stale cleanup");
        assert_eq!(
            entry.session, fresh,
            "the newer session must not be evicted"
        );
        drop(map);
        assert!(
            matches!(
                rx2.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ),
            "the newer connection's writer sender must stay alive"
        );
    }
}

#[cfg(test)]
mod if_addr_tests {
    use super::*;

    #[test]
    fn listenable_addrs_keep_unicast_and_drop_local_or_link_local() {
        let ips = [
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 20)),
            IpAddr::V4(std::net::Ipv4Addr::new(169, 254, 1, 20)),
            IpAddr::V6("fe80::1".parse().unwrap()),
            IpAddr::V6("fd00::1".parse().unwrap()),
        ];
        assert_eq!(
            listenable_addrs(ips.into_iter()),
            vec![
                IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 20)),
                IpAddr::V6("fd00::1".parse().unwrap()),
            ]
        );
    }
}
