//! Peer storage keyed by a stable handle. Every saved peer is active for
//! clipboard fan-out; connection state is kept separately under
//! `PeerRuntime` so a peer can appear in `peers`/`status` before its DTLS
//! session is live.

use std::{cell::RefCell, net::SocketAddr, rc::Rc};

use slab::Slab;

use cathop_ipc::PeerRecord;

pub type PeerHandle = u64;

/// Runtime state for one saved peer. `peers`/`status` render a peer
/// before its DTLS session is live, so this is kept separate from the
/// persistent record.
#[derive(Debug, Clone, Default)]
pub struct PeerRuntime {
    pub connected: bool,
    pub active_addr: Option<SocketAddr>,
}

#[derive(Debug, Clone, Default)]
pub struct PeerManager {
    peers: Rc<RefCell<Slab<(PeerRecord, PeerRuntime)>>>,
}

impl PeerManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a persistent peer and returns a handle used to address it.
    pub fn add_peer(&self, record: PeerRecord) -> PeerHandle {
        let mut slab = self.peers.borrow_mut();
        let handle = slab.len() as PeerHandle;
        slab.insert((record, PeerRuntime::default()));
        handle
    }

    /// Removes the peer and drops its connection. Returns true when a handle
    /// matched and was cleared.
    pub fn remove_peer(&self, handle: PeerHandle) -> bool {
        let mut slab = self.peers.borrow_mut();
        if slab.contains(handle as usize) {
            slab.remove(handle as usize);
            true
        } else {
            false
        }
    }

    /// Returns the handle for a saved `id` (`HOST:PORT`), if any.
    pub fn peer_by_id(&self, id: &str) -> Option<PeerHandle> {
        self.peers()
            .into_iter()
            .find(|(_, record, _)| record.id == id)
            .map(|(handle, _, _)| handle)
    }

    /// Every saved peer in the store, with its persistent record and runtime.
    pub fn peers(&self) -> Vec<(PeerHandle, PeerRecord, PeerRuntime)> {
        self.peers
            .borrow()
            .iter()
            .map(|(i, (record, runtime))| (i as PeerHandle, record.clone(), runtime.clone()))
            .collect()
    }

    /// Handles eligible for clipboard fan-out. `clipboard_send` is the
    /// persistent policy in `state.json`; every saved peer is active.
    pub fn clipboard_send_targets(&self) -> Vec<PeerHandle> {
        self.peers()
            .into_iter()
            .filter(|(_, record, _)| record.clipboard_send)
            .map(|(handle, _, _)| handle)
            .collect()
    }

    /// Single peer accessor used by the outbound connection path.
    pub fn peer(&self, handle: PeerHandle) -> Option<(PeerRecord, PeerRuntime)> {
        let slab = self.peers.borrow();
        slab.get(handle as usize)
            .map(|(record, runtime)| (record.clone(), runtime.clone()))
    }

    /// Returns the handle for a saved `fingerprint`, if any.
    pub fn peer_by_fingerprint(&self, fingerprint: &str) -> Option<PeerHandle> {
        self.peers()
            .into_iter()
            .find(|(_, record, _)| record.fingerprint == fingerprint)
            .map(|(handle, _, _)| handle)
    }

    /// Rewrite the stored record (including its endpoint `id`) in place
    /// for `handle`, keeping the same handle so the slab slot — and the
    /// connection map keyed by it — stay valid. Used to self-heal a
    /// peer's endpoint after its IP changes.
    pub fn set_record(&self, handle: PeerHandle, record: PeerRecord) {
        let mut slab = self.peers.borrow_mut();
        if let Some(slot) = slab.get_mut(handle as usize) {
            slot.0 = record;
        }
    }

    /// Mark a peer connected and remember the endpoint its live DTLS
    /// session is using.
    pub fn set_runtime(&self, handle: PeerHandle, active_addr: SocketAddr) {
        let mut slab = self.peers.borrow_mut();
        if let Some((_, runtime)) = slab.get_mut(handle as usize) {
            runtime.connected = true;
            runtime.active_addr = Some(active_addr);
        }
    }
}

#[cfg(test)]
mod tests {
    use cathop_ipc::PeerRecord;

    const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn record(id: &str) -> PeerRecord {
        PeerRecord {
            id: id.to_owned(),
            fingerprint: FP.to_owned(),
            clipboard_send: true,
        }
    }

    #[test]
    fn peer_is_active_for_connection_immediately() {
        let manager = super::PeerManager::default();
        let handle = manager.add_peer(record("192.168.1.20:4252"));
        assert_eq!(manager.clipboard_send_targets(), vec![handle]);
    }

    #[test]
    fn unpair_removes_handle_and_runtime() {
        let manager = super::PeerManager::default();
        let handle = manager.add_peer(record("192.168.1.20:4252"));
        manager.set_runtime(handle, "192.168.1.20:54000".parse().unwrap());
        manager.remove_peer(handle);
        assert!(manager.peers().is_empty());
        assert!(manager.clipboard_send_targets().is_empty());
    }
}
