use std::{collections::HashSet, fs, path::PathBuf};

use cathop_ipc::ClipboardSuppression;
pub use cathop_ipc::PeerRecord;
use serde::{Deserialize, Serialize};
use std::sync::RwLock;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StateError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("invalid peer id `{0}`; expected HOST:PORT")]
    InvalidPeerId(String),
    #[error("invalid fingerprint `{0}`; expected 64 hex characters, optionally colon-separated")]
    InvalidFingerprint(String),
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateFile {
    #[serde(default)]
    pub peers: Vec<PeerRecord>,
    #[serde(default)]
    pub clipboard_suppress_apps: ClipboardSuppression,
}

pub struct PeerStore {
    path: PathBuf,
    state: RwLock<StateFile>,
}

impl PeerStore {
    pub fn load_or_create(path: PathBuf) -> Result<Self, StateError> {
        let mut state = if path.exists() {
            let raw = fs::read_to_string(&path)?;
            serde_json::from_str::<StateFile>(&raw)?
        } else {
            let empty = StateFile::default();
            atomic_write_json(&path, &empty)?;
            empty
        };
        for peer in &state.peers {
            validate_peer(peer)?;
        }
        if dedupe_peers(&mut state.peers) {
            log::warn!(
                "collapsed duplicate peer records in {}; each endpoint and fingerprint now appears once",
                path.display()
            );
            atomic_write_json(&path, &state)?;
        }
        Ok(Self {
            path,
            state: RwLock::new(state),
        })
    }

    pub fn peers(&self) -> Vec<PeerRecord> {
        self.state.read().expect("state lock").peers.clone()
    }

    pub fn get_peer(&self, id: &str) -> Option<PeerRecord> {
        self.state
            .read()
            .expect("state lock")
            .peers
            .iter()
            .find(|p| p.id == id)
            .cloned()
    }

    /// Persist `record`, replacing any earlier record with the same
    /// endpoint *or* the same fingerprint. A fingerprint identifies a
    /// peer, and an endpoint may only name one peer: keeping both a
    /// re-paired certificate and its stale predecessor would fan out
    /// twice and pin one copy to a certificate that no longer exists.
    pub fn upsert_peer(&self, record: PeerRecord) -> Result<(), StateError> {
        validate_peer(&record)?;
        let mut state = self.state.write().expect("state lock");
        state
            .peers
            .retain(|p| p.id != record.id && p.fingerprint != record.fingerprint);
        state.peers.push(record);
        atomic_write_json(&self.path, &state)
    }

    /// Update a saved peer's endpoint (`id`) in place, matched by its
    /// stable fingerprint. Used to self-heal after a peer's IP changes:
    /// the host accepts an inbound TLS connection from a known
    /// fingerprint at a new address and rewrites the stored endpoint so
    /// outbound fan-out can reach it again. Validates the new id before
    /// mutating; returns true when a peer matched and was rewritten.
    /// Any other record already claiming the new endpoint is dropped:
    /// the peer that just proved its identity at that address wins over
    /// a stale record that merely pointed at it.
    pub fn set_peer_id(&self, fingerprint: &str, new_id: String) -> Result<bool, StateError> {
        let mut state = self.state.write().expect("state lock");
        let Some(peer) = state
            .peers
            .iter()
            .find(|p| p.fingerprint == fingerprint)
            .cloned()
        else {
            return Ok(false);
        };
        let mut candidate = peer;
        candidate.id = new_id;
        validate_peer(&candidate)?;
        state
            .peers
            .retain(|p| p.fingerprint == fingerprint || p.id != candidate.id);
        if let Some(peer) = state
            .peers
            .iter_mut()
            .find(|p| p.fingerprint == fingerprint)
        {
            peer.id = candidate.id;
        }
        atomic_write_json(&self.path, &state)?;
        Ok(true)
    }

    pub fn remove_peer(&self, id: &str) -> Result<bool, StateError> {
        let mut state = self.state.write().expect("state lock");
        let before = state.peers.len();
        state.peers.retain(|p| p.id != id);
        let changed = state.peers.len() != before;
        if changed {
            atomic_write_json(&self.path, &state)?;
        }
        Ok(changed)
    }

    pub fn suppression(&self) -> ClipboardSuppression {
        self.state
            .read()
            .expect("state lock")
            .clipboard_suppress_apps
            .clone()
    }

    /// True when `fingerprint` belongs to a saved peer. Pending invites
    /// are tracked separately by the service loop, not here.
    pub fn is_authorized(&self, fingerprint: &str) -> bool {
        self.state
            .read()
            .expect("state lock")
            .peers
            .iter()
            .any(|p| p.fingerprint == fingerprint)
    }
}

/// Collapse duplicate peer identities: a fingerprint identifies one peer
/// and an endpoint may only name one peer, but a hand-edited file or a
/// self-heal rewrite can leave two records for the same endpoint. Later
/// entries win, because `upsert_peer` appends and the newest pairing is
/// the one whose certificate is still deployed. Returns true when the
/// list changed.
fn dedupe_peers(peers: &mut Vec<PeerRecord>) -> bool {
    let before = peers.len();
    let mut kept: Vec<PeerRecord> = Vec::with_capacity(before);
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut seen_fingerprints: HashSet<String> = HashSet::new();
    for peer in peers.iter().rev() {
        if seen_ids.insert(peer.id.clone()) && seen_fingerprints.insert(peer.fingerprint.clone()) {
            kept.push(peer.clone());
        }
    }
    kept.reverse();
    *peers = kept;
    peers.len() != before
}

fn validate_peer(peer: &PeerRecord) -> Result<(), StateError> {
    let (host, port) = peer
        .id
        .rsplit_once(':')
        .ok_or_else(|| StateError::InvalidPeerId(peer.id.clone()))?;
    if host.is_empty() || port.parse::<u16>().map(|p| p == 0).unwrap_or(true) {
        return Err(StateError::InvalidPeerId(peer.id.clone()));
    }
    validate_fingerprint(&peer.fingerprint)
}

fn validate_fingerprint(fingerprint: &str) -> Result<(), StateError> {
    let compact: String = fingerprint.chars().filter(|c| *c != ':').collect();
    if compact.len() == 64 && compact.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(StateError::InvalidFingerprint(fingerprint.to_owned()))
    }
}

fn atomic_write_json(path: &std::path::Path, state: &StateFile) -> Result<(), StateError> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| StateError::Io(std::io::Error::other("state path has no parent")))?;
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(
        ".{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state.json")
    ));
    {
        let mut file = fs::File::create(&tmp)?;
        serde_json::to_writer_pretty(&mut file, state)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const FP_A: &str = "aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa";

    fn peer(id: &str, fingerprint: &str) -> PeerRecord {
        PeerRecord {
            id: id.to_owned(),
            fingerprint: fingerprint.to_owned(),
            clipboard_send: true,
        }
    }

    #[test]
    fn missing_state_is_created_empty() {
        let dir = TempDir::new().unwrap();
        let store = PeerStore::load_or_create(dir.path().join("state.json")).unwrap();
        assert!(store.peers().is_empty());
        assert!(store.suppression().is_empty());
        let raw = fs::read_to_string(dir.path().join("state.json")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(value["peers"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn peer_round_trip_and_atomic_replacement() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("state.json");
        let store = PeerStore::load_or_create(path.clone()).unwrap();
        store.upsert_peer(peer("192.168.1.20:4252", FP_A)).unwrap();
        assert_eq!(store.peers().len(), 1);
        drop(store);
        let store = PeerStore::load_or_create(path).unwrap();
        assert_eq!(
            store.get_peer("192.168.1.20:4252").unwrap(),
            peer("192.168.1.20:4252", FP_A)
        );
    }

    #[test]
    fn invalid_peer_record_is_rejected_without_write() {
        let dir = TempDir::new().unwrap();
        let store = PeerStore::load_or_create(dir.path().join("state.json")).unwrap();
        assert!(matches!(
            store.upsert_peer(peer("desktop", FP_A)),
            Err(StateError::InvalidPeerId(_))
        ));
        assert!(store.peers().is_empty());
    }

    #[test]
    fn set_peer_id_rewrites_endpoint_by_fingerprint() {
        let dir = TempDir::new().unwrap();
        let store = PeerStore::load_or_create(dir.path().join("state.json")).unwrap();
        store.upsert_peer(peer("192.168.1.20:4252", FP_A)).unwrap();
        // Move the peer to a new IP, keeping the listening port.
        assert!(store.set_peer_id(FP_A, "10.0.0.5:4252".to_owned()).unwrap());
        assert!(store.get_peer("192.168.1.20:4252").is_none());
        let moved = store
            .peers()
            .into_iter()
            .find(|p| p.fingerprint == FP_A)
            .unwrap();
        assert_eq!(moved.id, "10.0.0.5:4252");
        // A new id must stay a valid HOST:PORT.
        assert!(!store.set_peer_id(FP_A, "no-port".to_owned()).is_ok());
        // Unknown fingerprint matches nothing.
        assert!(
            !store
                .set_peer_id(
                    "ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff:ff",
                    "10.0.0.9:4252".to_owned()
                )
                .unwrap()
        );
    }

    #[test]
    fn malformed_state_is_fatal() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("state.json");
        fs::write(&path, "{").unwrap();
        assert!(PeerStore::load_or_create(path).is_err());
    }

    /// Suppression is hand-edited in `state.json`, so the store only
    /// ever reads it. This pins that a hand-written file round-trips.
    #[test]
    fn suppression_is_read_from_state_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("state.json");
        fs::write(
            &path,
            r#"{"peers":[],"clipboard_suppress_apps":{"linux_wayland":["org.keepassxc.KeePassXC"]}}"#,
        )
        .unwrap();
        let store = PeerStore::load_or_create(path).unwrap();
        assert_eq!(
            store.suppression().linux_wayland,
            vec!["org.keepassxc.KeePassXC".to_owned()]
        );
    }

    const FP_B: &str = "bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb:bb";

    /// Two records naming the same endpoint but pinning different
    /// certificates (an old install plus the current one) must collapse
    /// to the newest one, otherwise fan-out dials twice and one copy is
    /// aborted after the handshake for a fingerprint that no longer
    /// exists.
    #[test]
    fn duplicate_endpoint_records_are_collapsed_on_load() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("state.json");
        let state = serde_json::json!({
            "peers": [
                peer("10.0.0.5:4252", FP_A),
                peer("10.0.0.5:4252", FP_B),
            ],
        });
        fs::write(&path, state.to_string()).unwrap();

        let store = PeerStore::load_or_create(path.clone()).unwrap();
        let peers = store.peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].fingerprint, FP_B);
        // The repair is persisted, so a restart does not re-read it.
        let reloaded = PeerStore::load_or_create(path).unwrap();
        assert_eq!(reloaded.peers().len(), 1);
    }

    #[test]
    fn upsert_replaces_a_record_with_the_same_fingerprint() {
        let dir = TempDir::new().unwrap();
        let store = PeerStore::load_or_create(dir.path().join("state.json")).unwrap();
        store.upsert_peer(peer("10.0.0.5:4252", FP_A)).unwrap();
        store.upsert_peer(peer("10.0.0.9:4252", FP_A)).unwrap();
        let peers = store.peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].id, "10.0.0.9:4252");
    }

    #[test]
    fn upsert_replaces_a_record_with_the_same_endpoint() {
        let dir = TempDir::new().unwrap();
        let store = PeerStore::load_or_create(dir.path().join("state.json")).unwrap();
        store.upsert_peer(peer("10.0.0.5:4252", FP_A)).unwrap();
        store.upsert_peer(peer("10.0.0.5:4252", FP_B)).unwrap();
        let peers = store.peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].fingerprint, FP_B);
    }

    #[test]
    fn set_peer_id_drops_a_stale_record_holding_that_endpoint() {
        let dir = TempDir::new().unwrap();
        let store = PeerStore::load_or_create(dir.path().join("state.json")).unwrap();
        store.upsert_peer(peer("10.0.0.5:4252", FP_A)).unwrap();
        store.upsert_peer(peer("10.0.0.9:4252", FP_B)).unwrap();
        // Peer A moves to the endpoint peer B already claims.
        assert!(store.set_peer_id(FP_A, "10.0.0.9:4252".to_owned()).unwrap());
        let peers = store.peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].fingerprint, FP_A);
        assert_eq!(peers[0].id, "10.0.0.9:4252");
    }
}
