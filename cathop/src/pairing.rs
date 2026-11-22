use std::{
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use thiserror::Error;

pub use crate::state::PairTicket;
use crate::state::PeerRecord;
use cathop_proto::ProtoEvent;

pub const INVITE_TTL: Duration = Duration::from_secs(10 * 60);
pub const PAIR_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

/// Constant-time comparison of two pairing tokens.
pub(crate) fn tokens_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

#[derive(Debug, Error)]
pub enum PairingError {
    #[error("invalid invite ticket")]
    InvalidTicket,
    #[error("invite expired")]
    Expired,
    #[error("could not determine invite address")]
    NoInviteAddress,
    #[error("invalid endpoint `{0}`; expected HOST:PORT")]
    InvalidEndpoint(String),
    #[error("random generation failed")]
    Random,
    #[error(transparent)]
    Protocol(#[from] cathop_proto::ProtocolError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Dtls(#[from] webrtc_dtls::Error),
    #[error(transparent)]
    Webrtc(#[from] webrtc_util::Error),
    #[error("host certificate fingerprint mismatch: expected {expected}, got {actual}")]
    HostFingerprintMismatch { expected: String, actual: String },
    #[error("host rejected pairing: {0}")]
    Rejected(String),
    #[error("host did not complete pairing within {PAIR_RESPONSE_TIMEOUT:?}")]
    Timeout,
}

impl PairTicket {
    pub fn new(fingerprint: String) -> Result<Self, PairingError> {
        let mut token = [0u8; 32];
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut token);
        Ok(Self {
            version: 1,
            fingerprint,
            token,
            issued_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| PairingError::Random)?
                .as_secs(),
        })
    }

    pub fn encode(&self) -> String {
        let json = serde_json::to_vec(self).expect("ticket serializes");
        URL_SAFE_NO_PAD.encode(json)
    }

    pub fn decode(encoded: &str) -> Result<Self, PairingError> {
        let json = URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .map_err(|_| PairingError::InvalidTicket)?;
        let ticket: Self =
            serde_json::from_slice(&json).map_err(|_| PairingError::InvalidTicket)?;
        if ticket.version != 1 || ticket.fingerprint.is_empty() {
            return Err(PairingError::InvalidTicket);
        }
        Ok(ticket)
    }

    pub fn age(&self) -> Duration {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Duration::from_secs(now.saturating_sub(self.issued_at))
    }

    pub fn is_expired(&self) -> bool {
        self.age() > INVITE_TTL
    }

    pub fn host_fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub fn token(&self) -> &[u8; 32] {
        &self.token
    }
}

pub fn parse_endpoint(endpoint: &str) -> Result<(String, u16), PairingError> {
    let (host, port) = endpoint
        .rsplit_once(':')
        .ok_or_else(|| PairingError::InvalidEndpoint(endpoint.to_owned()))?;
    if host.is_empty() || port.is_empty() {
        return Err(PairingError::InvalidEndpoint(endpoint.to_owned()));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| PairingError::InvalidEndpoint(endpoint.to_owned()))?;
    if port == 0 {
        return Err(PairingError::InvalidEndpoint(endpoint.to_owned()));
    }
    Ok((host.to_owned(), port))
}

/// Format the exact command a peer should run to join via `ticket`.
pub fn invite_command(host: &str, port: u16, ticket: &PairTicket) -> String {
    format!("cathop pair {host}:{port} {}", ticket.encode())
}

pub fn default_invite_host() -> Result<String, PairingError> {
    let iface = netdev::get_default_interface().map_err(|_| PairingError::NoInviteAddress)?;
    iface
        .ipv4
        .first()
        .map(|n| n.addr().to_string())
        .ok_or(PairingError::NoInviteAddress)
}

pub struct PairingConnector {
    cert: webrtc_dtls::crypto::Certificate,
    local_fingerprint: String,
    connect_addr: String,
}

pub struct PairOutcome {
    pub host: PeerRecord,
}

impl PairingConnector {
    pub fn new(
        cert: webrtc_dtls::crypto::Certificate,
        local_fingerprint: String,
        connect_addr: String,
    ) -> Self {
        Self {
            cert,
            local_fingerprint,
            connect_addr,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_for_test() -> Self {
        let cert =
            webrtc_dtls::crypto::Certificate::generate_self_signed(vec!["ignored".to_owned()])
                .expect("generate test certificate");
        Self {
            cert,
            local_fingerprint: String::new(),
            connect_addr: String::new(),
        }
    }

    pub async fn pair(
        &self,
        endpoint: SocketAddr,
        ticket: &PairTicket,
    ) -> Result<PairOutcome, PairingError> {
        if ticket.is_expired() {
            return Err(PairingError::Expired);
        }
        let (conn, actual_fingerprint) =
            crate::pairing_transport::connect_dtls(endpoint, self.cert.clone()).await?;
        if actual_fingerprint != ticket.host_fingerprint() {
            let _ = conn.close().await;
            return Err(PairingError::HostFingerprintMismatch {
                expected: ticket.host_fingerprint().to_owned(),
                actual: actual_fingerprint,
            });
        }
        let request = ProtoEvent::PairRequest {
            token: *ticket.token(),
            // Advertise our own reachable endpoint so the host can save
            // a peer record that points back to us.
            connect_addr: self.connect_addr.clone(),
        };
        let bytes = cathop_proto::encode_fixed_event(&request)?;
        conn.send(&bytes).await?;
        let response =
            crate::pairing_transport::read_pair_response(&conn, PAIR_RESPONSE_TIMEOUT).await?;
        conn.close().await?;
        match response {
            ProtoEvent::PairAccepted {
                host_fingerprint,
                clipboard_send,
            } => {
                if host_fingerprint != self.local_fingerprint {
                    return Err(PairingError::HostFingerprintMismatch {
                        expected: self.local_fingerprint.clone(),
                        actual: host_fingerprint,
                    });
                }
                Ok(PairOutcome {
                    host: PeerRecord {
                        id: endpoint.to_string(),
                        fingerprint: actual_fingerprint,
                        clipboard_send,
                    },
                })
            }
            ProtoEvent::PairRejected { reason } => Err(PairingError::Rejected(reason)),
            _ => Err(PairingError::Timeout),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::PairTicket;

    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn ticket_round_trips_and_expires() {
        let ticket = PairTicket::new(FP.to_owned()).unwrap();
        let encoded = ticket.encode();
        let decoded = PairTicket::decode(&encoded).unwrap();
        assert_eq!(decoded.host_fingerprint(), FP);
        assert_eq!(decoded.token(), ticket.token());
        assert!(!decoded.is_expired());
    }

    #[test]
    fn ticket_rejects_bad_base64_or_shape() {
        assert!(matches!(
            PairTicket::decode("not base64"),
            Err(PairingError::InvalidTicket)
        ));
        let raw = b"bad-json";
        let encoded = URL_SAFE_NO_PAD.encode(raw);
        assert!(matches!(
            PairTicket::decode(&encoded),
            Err(PairingError::InvalidTicket)
        ));
    }

    #[test]
    fn endpoint_parsing_accepts_hostname_and_ip() {
        assert_eq!(
            parse_endpoint("desktop.local:4252").unwrap(),
            ("desktop.local".to_owned(), 4252)
        );
        assert_eq!(
            parse_endpoint("192.168.1.20:4252").unwrap(),
            ("192.168.1.20".to_owned(), 4252)
        );
        assert!(parse_endpoint("desktop.local").is_err());
        assert!(parse_endpoint("desktop.local:").is_err());
    }

    #[tokio::test]
    async fn connector_maps_expired_ticket_without_network() {
        let connector = PairingConnector::new_for_test();
        let mut ticket = PairTicket::new(FP.to_owned()).unwrap();
        ticket.issued_at -= 601;
        let endpoint: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(matches!(
            connector.pair(endpoint, &ticket).await,
            Err(PairingError::Expired)
        ));
    }

    #[test]
    fn pair_token_comparison_is_exact() {
        let token = [1u8; 32];
        let mut other = token;
        other[31] = 2;
        assert!(tokens_equal(&token, &token));
        assert!(!tokens_equal(&token, &other));
    }

    #[test]
    fn expired_invite_is_not_usable() {
        let mut ticket = PairTicket::new(FP.to_owned()).unwrap();
        ticket.issued_at -= 601;
        assert!(ticket.is_expired());
    }
}
