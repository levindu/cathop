use std::{fs, path::PathBuf};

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

/// A one-shot, time-limited pairing invitation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairTicket {
    pub version: u8,
    pub fingerprint: String,
    pub token: [u8; 32],
    pub issued_at: u64,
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
        let state = if path.exists() {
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

    pub fn upsert_peer(&self, record: PeerRecord) -> Result<(), StateError> {
        validate_peer(&record)?;
        let mut state = self.state.write().expect("state lock");
        if let Some(existing) = state.peers.iter_mut().find(|p| p.id == record.id) {
            *existing = record;
        } else {
            state.peers.push(record);
        }
        atomic_write_json(&self.path, &state)
    }

    /// Update a saved peer's endpoint (`id`) in place, matched by its
    /// stable fingerprint. Used to self-heal after a peer's IP changes:
    /// the host accepts an inbound DTLS connection from a known
    /// fingerprint at a new address and rewrites the stored endpoint so
    /// outbound fan-out can reach it again. Validates the new id before
    /// mutating; returns true when a peer matched and was rewritten.
    pub fn set_peer_id(&self, fingerprint: &str, new_id: String) -> Result<bool, StateError> {
        let mut state = self.state.write().expect("state lock");
        let Some(peer) = state
            .peers
            .iter_mut()
            .find(|p| p.fingerprint == fingerprint)
        else {
            return Ok(false);
        };
        let mut candidate = peer.clone();
        candidate.id = new_id;
        validate_peer(&candidate)?;
        peer.id = candidate.id;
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
}
