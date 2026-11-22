use cathop::{
    pairing::{PairTicket, invite_command, parse_endpoint},
    state::{PeerRecord, PeerStore},
};
use tempfile::TempDir;

const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn invite_command_format_has_exact_shape() {
    let ticket = PairTicket::new(FP.to_owned()).unwrap();
    let command = invite_command("192.168.1.20", 4252, &ticket);
    assert_eq!(
        command,
        format!("cathop pair 192.168.1.20:4252 {}", ticket.encode())
    );
}

#[test]
fn unpair_is_local_record_removal() {
    let dir = TempDir::new().unwrap();
    let store = PeerStore::load_or_create(dir.path().join("state.json")).unwrap();
    store
        .upsert_peer(PeerRecord {
            id: "192.168.1.20:4252".to_owned(),
            fingerprint: FP.to_owned(),
            clipboard_send: true,
        })
        .unwrap();
    assert!(store.remove_peer("192.168.1.20:4252").unwrap());
    assert!(store.get_peer("192.168.1.20:4252").is_none());
    assert!(!store.remove_peer("192.168.1.20:4252").unwrap());
}

#[test]
fn parse_endpoint_rejects_invalid_forms() {
    assert!(parse_endpoint("no-port").is_err());
    assert!(parse_endpoint("host:0").is_err());
    assert_eq!(
        parse_endpoint("desktop.local:4252").unwrap(),
        ("desktop.local".to_owned(), 4252)
    );
}
