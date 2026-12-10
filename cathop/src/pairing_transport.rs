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

/// Pairing is trust-on-first-use: the certificate is accepted here and its
/// fingerprint is reported to the caller, which pins it for later connections.
/// Handshake signatures are still verified against the presented
/// certificate: holding a peer's public certificate is not enough to
/// impersonate it — the private key must prove possession.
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
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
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
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::DuplexStream;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::CertificateDer;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    fn test_cert() -> Vec<u8> {
        let kp = rcgen::generate_simple_self_signed(vec!["ignored".to_string()])
            .expect("generate test certificate");
        format!("{}\n{}\n", kp.cert.pem(), kp.key_pair.serialize_pem()).into_bytes()
    }

    fn split_pem(
        pem: &[u8],
    ) -> (
        Vec<CertificateDer<'static>>,
        tokio_rustls::rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        let certs = rustls_pemfile::certs(&mut &pem[..])
            .collect::<Result<Vec<_>, _>>()
            .expect("parse certificates");
        let key = rustls_pemfile::pkcs8_private_keys(&mut &pem[..])
            .next()
            .expect("private key entry")
            .expect("parse private key");
        (certs, key.into())
    }

    /// A server presenting `cert_pem` but signing with `key_pem` — the
    /// two may differ, which is exactly the impersonation setup. rustls
    /// refuses mismatched keys in `with_single_cert`, so a hostile peer
    /// (which need not use rustls at all) is modelled with an explicit
    /// `CertifiedKey` resolver.
    fn server_config(cert_pem: &[u8], key_pem: &[u8]) -> Arc<ServerConfig> {
        let (certs, _) = split_pem(cert_pem);
        let (_, key) = split_pem(key_pem);
        let signer = rustls::crypto::ring::default_provider()
            .key_provider
            .load_private_key(key)
            .expect("load signing key");
        let id = Arc::new(rustls::sign::CertifiedKey::new(certs, signer));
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
        Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(FixedServerCert(id))),
        )
    }

    /// The production pairing/outbound client shape: any server
    /// certificate is accepted at pinning time (trust-on-first-use),
    /// with the fingerprint compared after the handshake.
    fn pinning_client() -> Arc<ClientConfig> {
        Arc::new(
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
                .with_no_client_auth(),
        )
    }

    async fn handshake(
        server: Arc<ServerConfig>,
        client: Arc<ClientConfig>,
    ) -> (
        std::io::Result<tokio_rustls::server::TlsStream<DuplexStream>>,
        std::io::Result<tokio_rustls::client::TlsStream<DuplexStream>>,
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

    /// Finding 1, mirror case: pairing and outbound connections pin the
    /// host fingerprint after the handshake, so the handshake itself
    /// must prove possession of the pinned certificate's private key.
    /// An attacker holding only the public certificate must fail the
    /// handshake — otherwise the fingerprint check would pass and the
    /// impersonation would succeed.
    #[tokio::test]
    async fn pinned_host_certificate_without_its_private_key_cannot_handshake() {
        let host = test_cert();
        let pinned_fingerprint = crypto::certificate_fingerprint(&host);

        // Attacker: presents the pinned certificate, signs with its own key.
        let foreign = test_cert();
        let (s, _) = handshake(server_config(&host, &foreign), pinning_client()).await;
        assert!(
            s.is_err(),
            "a host presenting the pinned certificate without its key must fail the handshake"
        );

        // Honest host: handshake succeeds and the observed fingerprint
        // matches the pin, exactly like `connect_tls` checks it.
        let (s, c) = handshake(server_config(&host, &host), pinning_client()).await;
        let _s = s.expect("honest host handshake");
        let c = c.expect("honest client handshake");
        let observed = c
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .map(|c| crypto::generate_fingerprint(c.as_ref()))
            .expect("server certificate");
        assert_eq!(observed, pinned_fingerprint);
    }
}
