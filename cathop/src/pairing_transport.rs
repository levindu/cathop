use std::{net::SocketAddr, sync::Arc, time::Duration};

use cathop_proto::{MAX_CLIPBOARD_SIZE, ProtoEvent};
use webrtc_dtls::{conn::DTLSConn, crypto::Certificate};
use webrtc_util::Conn;

use crate::{crypto, pairing::PairingError};

pub(crate) async fn connect_dtls(
    addr: SocketAddr,
    cert: Certificate,
) -> Result<(Arc<dyn Conn + Send + Sync>, String), PairingError> {
    let bind_addr = match addr {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let udp = Arc::new(tokio::net::UdpSocket::bind(bind_addr).await?);
    udp.connect(addr).await?;
    let config = webrtc_dtls::config::Config {
        certificates: vec![cert],
        server_name: "ignored".to_owned(),
        insecure_skip_verify: true,
        extended_master_secret: webrtc_dtls::config::ExtendedMasterSecretType::Require,
        ..Default::default()
    };
    let dtls = Arc::new(DTLSConn::new(udp, config, true, None).await?);
    let certs = dtls.connection_state().await.peer_certificates;
    let fingerprint = certs
        .first()
        .map(|cert| crypto::generate_fingerprint(cert))
        .ok_or(PairingError::Timeout)?;
    Ok((dtls, fingerprint))
}

pub(crate) async fn read_pair_response(
    conn: &Arc<dyn Conn + Send + Sync>,
    timeout: Duration,
) -> Result<ProtoEvent, PairingError> {
    let mut buf = vec![0u8; MAX_CLIPBOARD_SIZE];
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => return Err(PairingError::Timeout),
            n = conn.recv(&mut buf) => {
                let n = n?;
                if n == 0 { continue; }
                let event = cathop_proto::decode_proto_datagram(&buf[..n])?;
                if matches!(event, ProtoEvent::PairAccepted { .. } | ProtoEvent::PairRejected { .. }) {
                    return Ok(event);
                }
            }
        }
    }
}
