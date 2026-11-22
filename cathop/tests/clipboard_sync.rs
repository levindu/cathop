use cathop_clipboard::SuppressionList;
use cathop_ipc::AppIdent;
use cathop_proto::{ClipboardEvent, ProtoEvent, decode_clipboard_event, encode_clipboard_event};

#[test]
fn clipboard_proto_round_trips_originator_and_text() {
    let event = ProtoEvent::Clipboard {
        from_fingerprint: "0123456789abcdef".to_owned(),
        content: "cathop clipboard ✂".to_owned(),
    };

    let bytes = encode_clipboard_event(&event).expect("clipboard event should encode");
    let decoded = decode_clipboard_event(&bytes).expect("encoded event should decode");

    assert_eq!(decoded, event);
}

#[test]
fn clipboard_event_preserves_unicode_text() {
    let text = "café — 日本語 🧀";
    let event = ClipboardEvent::Text(text.to_owned());

    assert_eq!(event, ClipboardEvent::Text(text.to_owned()));
}

#[test]
fn suppression_list_is_shared_by_handle() {
    let suppressed: SuppressionList = Default::default();
    let shared = suppressed.clone();
    let app = AppIdent::LinuxWayland("org.keepassxc.KeePassXC".to_owned());

    assert!(!shared.lock().expect("suppression lock").contains(&app));
    suppressed
        .lock()
        .expect("suppression lock")
        .insert(app.clone());
    assert!(shared.lock().expect("suppression lock").contains(&app));
}

#[test]
fn suppression_matches_are_case_insensitive_by_app_identity() {
    let stored = AppIdent::LinuxX11("keepassxc".to_owned());
    let candidate = AppIdent::LinuxX11("KeepAssXC".to_owned());

    assert!(stored.matches(&candidate));
    assert!(!stored.matches(&AppIdent::LinuxWayland("keepassxc".to_owned())));
}
