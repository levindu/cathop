use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cathop_proto::{ProtoEvent, read_frame};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};

use crate::crypto;
use crate::pairing::PairingError;

/// Schemes the self-signed certificates in this workspace use. Both peers
/// must advertise at least one or the TLS handshake fails before any
/// application-level authorization runs.
pub(crate) fn supported_signature_schemes() -> Vec<SignatureScheme> {
    vec![
        SignatureScheme::ECDSA_NISTP256_SHA256,
        SignatureScheme::ECDSA_NISTP384_SHA384,
        SignatureScheme::ECDSA_NISTP521_SHA512,
        SignatureScheme::ED25519,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
    ]
}

/// Pairing is trust-on-first-use: the certificate is accepted here and its
/// fingerprint is reported to the caller, which pins it for later connections.
#[derive(Debug)]
struct AcceptAnyCert;

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        supported_signature_schemes()
    }
}

pub(crate) async fn connect_tls(
    addr: SocketAddr,
    cert: Vec<u8>,
    expected_fingerprint: Option<&str>,
) -> Result<(tokio_rustls::TlsStream<TcpStream>, String), PairingError> {
    let tcp = TcpStream::connect(addr).await?;
    let certs = rustls_pemfile::certs(&mut cert.as_slice()).collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::pkcs8_private_keys(&mut cert.as_slice())
        .next()
        .ok_or_else(|| {
            PairingError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "no key",
            ))
        })?
        .map_err(|e| PairingError::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_client_auth_cert(certs, key.into())?;
    let connector = TlsConnector::from(Arc::new(config));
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
