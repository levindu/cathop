use std::net::SocketAddr;
use std::time::Duration;

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::state::PeerRecord;
use cathop_proto::ProtoEvent;

pub const INVITE_TTL: Duration = Duration::from_secs(3 * 60);
pub const PAIR_RESPONSE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn tokens_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

#[derive(Debug, Error)]
pub enum PairingError {
    #[error("invalid pairing code; expected six digits")]
    InvalidCode,
    #[error("pairing code expired")]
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
    Rustls(#[from] rustls::Error),
    #[error("host certificate fingerprint mismatch: expected {expected}, got {actual}")]
    HostFingerprintMismatch { expected: String, actual: String },
    #[error("host rejected pairing: {0}")]
    Rejected(String),
    #[error("host did not complete pairing within {PAIR_RESPONSE_TIMEOUT:?}")]
    Timeout,
}

/// A short, human-typeable pairing credential: exactly six ASCII digits,
/// including leading zeros.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairCode([u8; 6]);

impl PairCode {
    pub fn generate() -> Result<Self, PairingError> {
        use rand::Rng;
        let n = rand::rngs::OsRng.gen_range(0..1_000_000u32);
        Ok(Self(format!("{n:06}").into_bytes().try_into().expect("six digits")))
    }

    pub fn parse(s: &str) -> Result<Self, PairingError> {
        let digits = s.as_bytes();
        if digits.len() != 6 || !digits.iter().all(u8::is_ascii_digit) {
            return Err(PairingError::InvalidCode);
        }
        Ok(Self(digits.try_into().expect("length checked")))
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("digits are utf-8")
    }

    /// The 32-byte token sent on the wire. Deriving it from the code keeps
    /// `ProtoEvent::PairRequest` and all wire tags unchanged.
    pub fn token(&self) -> [u8; 32] {
        pair_token(self.as_str())
    }
}

pub fn pair_token(code: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"cathop-pair-code-v1");
    hasher.update(code.as_bytes());
    hasher.finalize().into()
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

pub fn invite_command(host: &str, port: u16, code: &PairCode) -> String {
    format!("cathop pair {host}:{port} {}", code.as_str())
}

pub fn default_invite_host() -> Result<String, PairingError> {
    let iface = netdev::get_default_interface().map_err(|_| PairingError::NoInviteAddress)?;
    iface
        .ipv4_addrs()
        .first()
        .map(|n| n.to_string())
        .ok_or(PairingError::NoInviteAddress)
}

pub struct PairingConnector {
    cert: Vec<u8>,
    local_fingerprint: String,
    connect_addr: String,
}

pub struct PairOutcome {
    pub host: PeerRecord,
}

impl PairingConnector {
    pub fn new(cert: Vec<u8>, local_fingerprint: String, connect_addr: String) -> Self {
        Self {
            cert,
            local_fingerprint,
            connect_addr,
        }
    }

    #[cfg(test)]
    pub(crate) fn new_for_test() -> Self {
        Self {
            cert: vec![],
            local_fingerprint: String::new(),
            connect_addr: String::new(),
        }
    }

    pub async fn pair(
        &self,
        endpoint: SocketAddr,
        code: &PairCode,
    ) -> Result<PairOutcome, PairingError> {
        // Trust-on-first-use: the code is the credential, and the host
        // certificate we observe here is reported so the user can compare it
        // with the fingerprint printed by `cathop invite`. Later connections
        // pin the fingerprint saved in the peer record.
        let (mut conn, host_fingerprint) =
            crate::pairing_transport::connect_tls(endpoint, self.cert.clone(), None).await?;
        let request = ProtoEvent::PairRequest {
            token: code.token(),
            connect_addr: self.connect_addr.clone(),
        };
        let bytes = cathop_proto::encode_fixed_event(&request)?;
        tokio::io::AsyncWriteExt::write_all(&mut conn, &bytes).await?;
        let response =
            crate::pairing_transport::read_pair_response(&mut conn, PAIR_RESPONSE_TIMEOUT).await?;
        drop(conn);
        match response {
            ProtoEvent::PairAccepted {
                host_fingerprint: echoed_fingerprint,
                clipboard_send,
            } => {
                if echoed_fingerprint != self.local_fingerprint {
                    return Err(PairingError::HostFingerprintMismatch {
                        expected: self.local_fingerprint.clone(),
                        actual: echoed_fingerprint,
                    });
                }
                Ok(PairOutcome {
                    host: PeerRecord {
                        id: endpoint.to_string(),
                        fingerprint: host_fingerprint,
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

    #[test]
    fn code_generate_parse_round_trip() {
        let code = PairCode::generate().unwrap();
        assert_eq!(PairCode::parse(code.as_str()).unwrap(), code);
        assert_eq!(code.as_str().len(), 6);
    }

    #[test]
    fn code_parse_accepts_leading_zeros_and_rejects_bad_input() {
        assert_eq!(PairCode::parse("000123").unwrap().as_str(), "000123");
        for bad in ["12345", "1234567", "12a456", " 12345", "12345\n", ""] {
            assert!(
                matches!(PairCode::parse(bad), Err(PairingError::InvalidCode)),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn token_derivation_is_stable_and_code_specific() {
        assert_eq!(pair_token("000123"), pair_token("000123"));
        assert_ne!(pair_token("000123"), pair_token("000124"));
        assert_eq!(
            PairCode::parse("000123").unwrap().token(),
            pair_token("000123")
        );
    }

    #[test]
    fn invite_ttl_is_three_minutes() {
        assert_eq!(INVITE_TTL, Duration::from_secs(180));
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
    }

    #[test]
    fn pair_token_comparison_is_exact() {
        let token = [1u8; 32];
        let mut other = token;
        other[31] = 2;
        assert!(tokens_equal(&token, &token));
        assert!(!tokens_equal(&token, &other));
    }
}
