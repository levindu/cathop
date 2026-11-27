use std::net::SocketAddr;
use std::time::Duration;

use cathop_proto::{ProtoEvent, read_frame};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use crate::crypto;
use crate::pairing::PairingError;

pub(crate) async fn connect_tls(
    addr: SocketAddr,
    cert: Vec<u8>,
    expected_fingerprint: Option<&str>,
) -> Result<(tokio_rustls::TlsStream<TcpStream>, String), PairingError> {
    let tcp = TcpStream::connect(addr).await?;
    let mut root_store = RootCertStore::empty();
    let certs = rustls_pemfile::certs(&mut cert.as_slice()).collect::<Result<Vec<_>, _>>()?;
    for c in certs {
        root_store.add(c)?;
    }
    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(std::sync::Arc::new(config));
    let server_name = ServerName::try_from("ignored".to_string())
        .map_err(|_| PairingError::InvalidEndpoint("invalid server name".into()))?;
    let stream = connector.connect(server_name, tcp).await?;
    let (_, ssl) = stream.get_ref();
    let peer_cert = ssl
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or(PairingError::Timeout)?;
    let fingerprint = crypto::generate_fingerprint(peer_cert.as_ref());
    if let Some(expected) = expected_fingerprint {
        if fingerprint != expected {
            return Err(PairingError::HostFingerprintMismatch {
                expected: expected.to_string(),
                actual: fingerprint,
            });
        }
    }
    Ok((tokio_rustls::TlsStream::Client(stream), fingerprint))
}

pub(crate) async fn read_pair_response(
    conn: &mut tokio_rustls::TlsStream<TcpStream>,
    timeout: Duration,
) -> Result<ProtoEvent, PairingError> {
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    loop {
        let frame = tokio::select! {
            _ = &mut deadline => return Err(PairingError::Timeout),
            r = read_frame(conn) => r?,
        };
        if matches!(
            frame,
            ProtoEvent::PairAccepted { .. } | ProtoEvent::PairRejected { .. }
        ) {
            return Ok(frame);
        }
    }
}
