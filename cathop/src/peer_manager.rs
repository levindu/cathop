//! Peer storage keyed by a stable handle. Every saved peer is active for
//! clipboard fan-out; connection state is kept separately under
//! `PeerRuntime` so a peer can appear in `peers`/`status` before its TLS
//! session is live.

use std::{cell::RefCell, net::SocketAddr, rc::Rc};

use slab::Slab;

use cathop_ipc::PeerRecord;

pub type PeerHandle = u64;

/// Runtime state for one saved peer. `peers`/`status` render a peer
/// before its TLS session is live, so this is kept separate from the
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
    /// The handle is the slab key, so it stays stable and slots freed by
    /// removal are reused without aliasing another peer.
    pub fn add_peer(&self, record: PeerRecord) -> PeerHandle {
        let mut slab = self.peers.borrow_mut();
        slab.insert((record, PeerRuntime::default())) as PeerHandle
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

    /// Mark a peer connected and remember the endpoint its live TLS
    /// session is using.
    pub fn set_runtime(&self, handle: PeerHandle, active_addr: SocketAddr) {
        let mut slab = self.peers.borrow_mut();
        if let Some((_, runtime)) = slab.get_mut(handle as usize) {
            runtime.connected = true;
            runtime.active_addr = Some(active_addr);
        }
    }

    /// Mark a peer disconnected. The peer stays saved and eligible for
    /// fan-out; only its live session state is dropped.
    pub fn clear_runtime(&self, handle: PeerHandle) {
        let mut slab = self.peers.borrow_mut();
        if let Some((_, runtime)) = slab.get_mut(handle as usize) {
            runtime.connected = false;
            runtime.active_addr = None;
        }
    }

    /// Clear the runtime of every peer whose live session used `addr`.
    /// Saved peers are keyed by the endpoint the dialer uses
    /// (`HOST:listening-port`), while inbound sessions come from the
    /// same host on an ephemeral port, so a session is matched when the
    /// recorded `active_addr` matches exactly or the stored endpoint
    /// names the same IP.
    pub fn clear_runtime_by_addr(&self, addr: SocketAddr) {
        let mut slab = self.peers.borrow_mut();
        for (_, (record, runtime)) in slab.iter_mut() {
            let stored_ip = record
                .id
                .rsplit_once(':')
                .and_then(|(host, _)| host.parse::<std::net::IpAddr>().ok());
            let same_host = stored_ip == Some(addr.ip());
            if runtime.active_addr == Some(addr) || same_host {
                runtime.connected = false;
                runtime.active_addr = None;
            }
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

    #[test]
    fn handle_resolves_to_the_right_peer_across_removals() {
        // A handle must be the slab key, not the slab length: after a
        // removal a length-based handle would alias the wrong slot.
        let manager = super::PeerManager::default();
        let first = manager.add_peer(record("192.168.1.20:4252"));
        let _second = manager.add_peer(record("192.168.1.21:4252"));
        manager.remove_peer(first);
        let third = manager.add_peer(record("192.168.1.22:4252"));
        let (record, _) = manager.peer(third).expect("new handle resolves");
        assert_eq!(record.id, "192.168.1.22:4252");
        assert_eq!(manager.peers().len(), 2);
    }

    #[test]
    fn clear_runtime_marks_peer_disconnected() {
        let manager = super::PeerManager::default();
        let handle = manager.add_peer(record("192.168.1.20:4252"));
        manager.set_runtime(handle, "192.168.1.20:54000".parse().unwrap());
        manager.clear_runtime(handle);
        let (_, runtime) = manager.peer(handle).unwrap();
        assert!(!runtime.connected);
        assert_eq!(runtime.active_addr, None);
    }

    #[test]
    fn clear_runtime_by_addr_matches_inbound_source_ip() {
        // An inbound session comes from an ephemeral port, while the
        // stored endpoint keeps the peer's listening port; the peer must
        // still flip to disconnected when that session dies.
        let manager = super::PeerManager::default();
        let handle = manager.add_peer(record("192.168.1.20:4252"));
        manager.set_runtime(handle, "192.168.1.20:4252".parse().unwrap());
        manager.clear_runtime_by_addr("192.168.1.20:51000".parse().unwrap());
        let (_, runtime) = manager.peer(handle).unwrap();
        assert!(!runtime.connected);
        assert_eq!(runtime.active_addr, None);
    }

    #[test]
    fn clear_runtime_by_addr_ignores_other_hosts() {
        let manager = super::PeerManager::default();
        let handle = manager.add_peer(record("192.168.1.20:4252"));
        manager.set_runtime(handle, "192.168.1.20:54000".parse().unwrap());
        manager.clear_runtime_by_addr("10.0.0.9:54000".parse().unwrap());
        let (_, runtime) = manager.peer(handle).unwrap();
        assert!(runtime.connected);
        assert_eq!(
            runtime.active_addr,
            Some("192.168.1.20:54000".parse().unwrap())
        );
    }

    #[test]
    fn clear_runtime_by_addr_matches_exact_active_addr() {
        let manager = super::PeerManager::default();
        // A peer whose stored endpoint is a hostname: only the live
        // session address can identify it.
        let handle = manager.add_peer(record("desktop.local:4252"));
        manager.set_runtime(handle, "192.168.1.30:54000".parse().unwrap());
        manager.clear_runtime_by_addr("192.168.1.30:54000".parse().unwrap());
        let (_, runtime) = manager.peer(handle).unwrap();
        assert!(!runtime.connected);
    }
}
