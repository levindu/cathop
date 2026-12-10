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
        Ok(Self(
            format!("{n:06}")
                .into_bytes()
                .try_into()
                .expect("six digits"),
        ))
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
    let addrs: Vec<std::net::Ipv4Addr> = iface.ipv4_addrs();
    select_invite_ipv4(&addrs)
        .map(|ip| ip.to_string())
        .ok_or(PairingError::NoInviteAddress)
}

/// Picks the IPv4 address to advertise in an invite. A normal LAN
/// address is preferred; loopback, link-local, and benchmark ranges
/// (198.18.0.0/15, commonly a VPN's default route) are skipped. If
/// nothing usable exists, the first address is kept as a last resort
/// rather than failing the invite.
pub fn select_invite_ipv4(addrs: &[std::net::Ipv4Addr]) -> Option<std::net::Ipv4Addr> {
    addrs
        .iter()
        .copied()
        .find(|ip| is_usable_lan_ipv4(*ip))
        .or_else(|| addrs.first().copied())
}

fn is_usable_lan_ipv4(ip: std::net::Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_broadcast()
        && !ip.is_multicast()
        && !is_benchmark_range(ip)
}

/// The RFC 2544 benchmark range 198.18.0.0/15 is often assigned to a
/// VPN's default-route interface; advertising it would make the invite
/// command unreachable on the LAN.
fn is_benchmark_range(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 198 && (b & 0xfe) == 18
}

/// Resolves a user-supplied `HOST` or `HOST:PORT` invite override. A
/// bare host keeps the daemon's listen port.
pub fn resolve_host_override(
    spec: &str,
    fallback_port: u16,
) -> Result<(String, u16), PairingError> {
    if spec.contains(':') {
        return parse_endpoint(spec);
    }
    if spec.is_empty() {
        return Err(PairingError::InvalidEndpoint(spec.to_owned()));
    }
    Ok((spec.to_owned(), fallback_port))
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
        let bytes = cathop_proto::encode_frame(&request)?;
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

    fn v4(s: &str) -> std::net::Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn invite_host_prefers_a_normal_lan_address() {
        // 198.18.0.1 is the benchmark range a VPN default route often
        // reports; the LAN address must win.
        let addrs = [v4("198.18.0.1"), v4("192.168.1.20")];
        assert_eq!(select_invite_ipv4(&addrs), Some(v4("192.168.1.20")));
    }

    #[test]
    fn invite_host_skips_unusable_addresses() {
        let addrs = [
            v4("127.0.0.1"),
            v4("169.254.1.1"),
            v4("198.19.0.1"),
            v4("10.0.0.5"),
        ];
        assert_eq!(select_invite_ipv4(&addrs), Some(v4("10.0.0.5")));
    }

    #[test]
    fn invite_host_falls_back_to_the_only_available_address() {
        assert_eq!(
            select_invite_ipv4(&[v4("198.18.0.1")]),
            Some(v4("198.18.0.1"))
        );
        assert_eq!(select_invite_ipv4(&[]), None);
    }

    #[test]
    fn benchmark_range_is_recognized() {
        for ip in ["198.18.0.1", "198.18.255.254", "198.19.0.1"] {
            assert!(is_benchmark_range(v4(ip)), "{ip} should be benchmark");
        }
        for ip in ["198.17.255.1", "198.20.0.1", "192.168.1.20"] {
            assert!(!is_benchmark_range(v4(ip)), "{ip} should not be benchmark");
        }
    }

    #[test]
    fn host_override_accepts_bare_host_and_host_port() {
        assert_eq!(
            resolve_host_override("192.168.1.5", 4252).unwrap(),
            ("192.168.1.5".to_owned(), 4252)
        );
        assert_eq!(
            resolve_host_override("192.168.1.5:9000", 4252).unwrap(),
            ("192.168.1.5".to_owned(), 9000)
        );
        assert!(resolve_host_override("", 4252).is_err());
        assert!(resolve_host_override("192.168.1.5:notaport", 4252).is_err());
    }
}
