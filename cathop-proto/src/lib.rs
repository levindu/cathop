use num_enum::{IntoPrimitive, TryFromPrimitive, TryFromPrimitiveError};
use paste::paste;
use std::{
    fmt::{Debug, Display, Formatter},
    mem::size_of,
};
use thiserror::Error;

/// Defines the maximum size a fixed-buffer encoded event can take up.
/// Clipboard frames use their dedicated variable-length codec; every
/// remaining fixed event fits in this size.
pub const MAX_EVENT_SIZE: usize =
    size_of::<u8>() + size_of::<u32>() + size_of::<u8>() + size_of::<u32>() + 2 * size_of::<f64>();

/// Maximum total clipboard payload size on the wire (originator
/// fingerprint + content + length prefixes). Raised to 16 MiB now that
/// frames travel over a length-prefixed TLS-over-TCP stream rather than
/// MTU-bound UDP datagrams.
pub const MAX_CLIPBOARD_SIZE: usize = 16 * 1024 * 1024;

/// Maximum length of any variable string carried by a pairing event.
pub const MAX_PAIR_STRING_SIZE: usize = 1024;

/// Protocol magic exchanged in every [`ProtoEvent::Hello`]. The `magic`
/// must equal [`PROTOCOL_MAGIC`]; a peer that does not present a valid
/// `Hello` within the handshake window has its connection refused.
pub const PROTOCOL_MAGIC: [u8; 8] = *b"CATHOP\0\0";

#[derive(Debug, Error)]
pub enum ProtocolError {
    /// event type does not exist
    #[error("invalid event id: `{0}`")]
    InvalidEventId(#[from] TryFromPrimitiveError<EventType>),
    /// clipboard payload exceeds [`MAX_CLIPBOARD_SIZE`]
    #[error("clipboard payload too large: {0} bytes")]
    ClipboardTooLarge(usize),
    /// clipboard text is not valid UTF-8
    #[error("invalid UTF-8 in clipboard payload")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
    /// fixed-size event has a non-canonical or truncated wire length
    #[error("invalid {event_type:?} event length: got {actual}, expected {expected}")]
    InvalidEventLength {
        event_type: EventType,
        actual: usize,
        expected: &'static str,
    },
    /// not enough bytes left in the buffer
    #[error("buffer too small for protocol payload")]
    BufferTooSmall,
    /// a pairing string exceeds [`MAX_PAIR_STRING_SIZE`]
    #[error("pairing string too long: {0} bytes")]
    PairStringTooLong(usize),
    /// a pairing boolean flag had a value other than 0 or 1
    #[error("invalid pairing flag: {0}")]
    InvalidPairFlag(u8),
}

/// A clipboard content change carried between peers.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum ClipboardEvent {
    /// text content from clipboard
    Text(String),
}

impl Display for ClipboardEvent {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ClipboardEvent::Text(text) => {
                // Char-based truncation: a byte slice at 50 can split a
                // multi-byte character and panic (see the CJK test).
                let head: String = text.chars().take(50).collect();
                let preview = if head.len() < text.len() {
                    format!("{head}...")
                } else {
                    head
                };
                write!(f, "clipboard(text: {preview})")
            }
        }
    }
}

/// main cathop protocol event type
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProtoEvent {
    /// Clipboard text content propagated from the originating peer.
    /// `from_fingerprint` is the TLS fingerprint of the peer that
    /// originally read the clipboard (not necessarily the sender —
    /// intermediate peers preserve the originator field when they
    /// fan-out to other peers). The receiver uses it to short-circuit
    /// the N-peer forwarding loop along with a recent-content cache.
    /// `content` is the clipboard text. Encoded with the variable-
    /// length [`encode_clipboard_event`] / [`decode_clipboard_event`]
    /// helpers; the fixed-buffer codec panics on this variant.
    Clipboard {
        from_fingerprint: String,
        content: String,
    },
    /// Ping event for tracking unresponsive clients.
    /// A client has to respond with [`ProtoEvent::Pong`].
    Ping,
    /// Response to [`ProtoEvent::Ping`], true if the service is alive.
    Pong(bool),
    /// Protocol handshake. Sent by the connect side immediately
    /// after the TLS connection authenticates — retransmitted until
    /// the peer echoes one back — and mirrored by the listen side.
    /// `magic` must equal [`PROTOCOL_MAGIC`]; a peer that does not
    /// present a valid `Hello` within the handshake window has its
    /// connection refused. `commit` is the 8-byte ASCII short commit
    /// hash. Construct via [`ProtoEvent::hello`].
    Hello {
        magic: [u8; 8],
        commit: [u8; 8],
        /// Feature bitmap. Appended after the legacy 17-byte Hello
        /// prefix; older peers ignore the trailing field.
        capabilities: u32,
    },
    /// One-shot pairing request. `token` authorizes the request on the
    /// host; `connect_addr` is the joining daemon's advertised endpoint.
    PairRequest {
        token: [u8; 32],
        connect_addr: String,
    },
    /// Pairing acceptance. `host_fingerprint` is the accepting host's
    /// certificate fingerprint; `clipboard_send` enables clipboard
    /// fan-out to the new peer by default.
    PairAccepted {
        host_fingerprint: String,
        clipboard_send: bool,
    },
    /// Pairing rejection carrying a human-readable reason.
    PairRejected { reason: String },
}

impl ProtoEvent {
    /// Construct a [`ProtoEvent::Hello`] stamped with this build's
    /// [`PROTOCOL_MAGIC`] and the given short commit hash.
    pub fn hello(commit: [u8; 8]) -> Self {
        ProtoEvent::Hello {
            magic: PROTOCOL_MAGIC,
            commit,
            capabilities: 0,
        }
    }

    fn event_type(&self) -> EventType {
        match self {
            ProtoEvent::Clipboard { .. } => EventType::Clipboard,
            ProtoEvent::Ping => EventType::Ping,
            ProtoEvent::Pong(_) => EventType::Pong,
            ProtoEvent::Hello { .. } => EventType::Hello,
            ProtoEvent::PairRequest { .. } => EventType::PairRequest,
            ProtoEvent::PairAccepted { .. } => EventType::PairAccepted,
            ProtoEvent::PairRejected { .. } => EventType::PairRejected,
        }
    }
}

impl Display for ProtoEvent {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ProtoEvent::Ping => write!(f, "ping"),
            ProtoEvent::Pong(alive) => {
                write!(
                    f,
                    "pong: {}",
                    if *alive { "alive" } else { "not available" }
                )
            }
            ProtoEvent::Hello {
                magic,
                commit,
                capabilities,
            } => {
                let s = std::str::from_utf8(commit).unwrap_or("????????");
                if *magic == PROTOCOL_MAGIC {
                    write!(f, "Hello({s}, capabilities=0x{capabilities:08x})")
                } else {
                    write!(f, "Hello(foreign:{s}, capabilities=0x{capabilities:08x})")
                }
            }
            ProtoEvent::Clipboard {
                from_fingerprint,
                content,
            } => {
                let head: String = content.chars().take(40).collect();
                let preview = if head.len() < content.len() {
                    format!("{head}…")
                } else {
                    head
                };
                write!(
                    f,
                    "Clipboard(from={}…, {}b: {preview})",
                    &from_fingerprint[..from_fingerprint.len().min(8)],
                    content.len(),
                )
            }
            ProtoEvent::PairRequest { connect_addr, .. } => {
                write!(f, "PairRequest(addr={connect_addr})")
            }
            ProtoEvent::PairAccepted {
                host_fingerprint,
                clipboard_send,
            } => {
                write!(
                    f,
                    "PairAccepted(fp={}, clipboard_send={clipboard_send})",
                    &host_fingerprint[..host_fingerprint.len().min(8)]
                )
            }
            ProtoEvent::PairRejected { reason } => write!(f, "PairRejected({reason})"),
        }
    }
}

/// Protocol event type tag on the wire.
#[derive(Clone, Copy, TryFromPrimitive, IntoPrimitive, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum EventType {
    // Wire-stable tag numbers: 6-16 and 18 are the historical values of
    // these transport events. The numeric values matter for older
    // peers, so they are pinned explicitly below.
    /// fixed-size event tracking unresponsive clients
    Ping = 6,
    /// response to [`EventType::Ping`]
    Pong = 7,
    /// protocol handshake
    Hello = 16,
    /// Variable-length clipboard frame; not decodable through the
    /// fixed-size [`MAX_EVENT_SIZE`] buffer path. See
    /// [`decode_clipboard_event`].
    Clipboard = 18,
    /// One-shot pairing request.
    PairRequest = 32,
    /// Pairing acceptance.
    PairAccepted = 33,
    /// Pairing rejection.
    PairRejected = 34,
}

impl TryFrom<[u8; MAX_EVENT_SIZE]> for ProtoEvent {
    type Error = ProtocolError;

    fn try_from(buf: [u8; MAX_EVENT_SIZE]) -> Result<Self, Self::Error> {
        let mut buf = &buf[..];
        let event_type = decode_u8(&mut buf)?;
        match EventType::try_from(event_type)? {
            EventType::Ping => Ok(Self::Ping),
            EventType::Pong => Ok(Self::Pong(decode_u8(&mut buf)? != 0)),
            EventType::Hello => {
                let mut magic = [0u8; 8];
                for b in magic.iter_mut() {
                    *b = decode_u8(&mut buf)?;
                }
                let mut commit = [0u8; 8];
                for b in commit.iter_mut() {
                    *b = decode_u8(&mut buf)?;
                }
                Ok(Self::Hello {
                    magic,
                    commit,
                    capabilities: decode_u32(&mut buf)?,
                })
            }
            // Clipboard and pairing frames are variable-length and never
            // arrive through the fixed-size buffer path; callers route
            // them through `decode_proto_datagram` / `decode_fixed_event`.
            EventType::Clipboard
            | EventType::PairRequest
            | EventType::PairAccepted
            | EventType::PairRejected => Err(ProtocolError::BufferTooSmall),
        }
    }
}

/// Decode one canonical fixed-size protocol datagram.
///
/// Unlike [`TryFrom<[u8; MAX_EVENT_SIZE]>`], this entry point retains the
/// datagram's received length and rejects both truncated and overlong frames.
/// A legacy 17-byte [`ProtoEvent::Hello`] is the sole exception: its omitted
/// trailing capability bitmap is decoded as zero. Variable-length Clipboard
/// frames must use their dedicated decoder.
pub fn decode_fixed_event(bytes: &[u8]) -> Result<ProtoEvent, ProtocolError> {
    let Some(&tag) = bytes.first() else {
        return Err(ProtocolError::BufferTooSmall);
    };
    let event_type = EventType::try_from(tag)?;
    match event_type {
        EventType::PairRequest => return decode_pair_request(bytes),
        EventType::PairAccepted => return decode_pair_accepted(bytes),
        EventType::PairRejected => return decode_pair_rejected(bytes),
        EventType::Clipboard => {
            return Err(ProtocolError::InvalidEventLength {
                event_type,
                actual: bytes.len(),
                expected: "a dedicated variable-length frame",
            });
        }
        EventType::Ping | EventType::Pong | EventType::Hello => {}
    }

    let (length_is_valid, expected) = match event_type {
        EventType::Ping => (bytes.len() == 1, "1 byte"),
        EventType::Pong => (bytes.len() == 2, "2 bytes"),
        EventType::Hello => (matches!(bytes.len(), 17 | 21), "17 or 21 bytes"),
        _ => unreachable!("variable-length events handled above"),
    };
    if !length_is_valid {
        return Err(ProtocolError::InvalidEventLength {
            event_type,
            actual: bytes.len(),
            expected,
        });
    }

    let mut padded = [0u8; MAX_EVENT_SIZE];
    padded[..bytes.len()].copy_from_slice(bytes);
    padded.try_into()
}

/// Encode any protocol event into a fallible `Vec`-based buffer.
///
/// Legacy fixed events keep their byte-for-byte wire encoding; pairing
/// events use bounded variable strings and may exceed [`MAX_EVENT_SIZE`].
pub fn encode_fixed_event(event: &ProtoEvent) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::new();
    out.push(event.event_type() as u8);
    match event {
        ProtoEvent::PairRequest {
            token,
            connect_addr,
        } => {
            out.extend_from_slice(token);
            encode_pair_string(&mut out, connect_addr)?;
        }
        ProtoEvent::PairAccepted {
            host_fingerprint,
            clipboard_send,
        } => {
            encode_pair_string(&mut out, host_fingerprint)?;
            out.push(*clipboard_send as u8);
        }
        ProtoEvent::PairRejected { reason } => encode_pair_string(&mut out, reason)?,
        ProtoEvent::Ping
        | ProtoEvent::Pong(_)
        | ProtoEvent::Hello { .. }
        | ProtoEvent::Clipboard { .. } => encode_legacy_fixed_into(event, &mut out),
    }
    Ok(out)
}

fn encode_legacy_fixed_into(event: &ProtoEvent, out: &mut Vec<u8>) {
    match event {
        ProtoEvent::Ping => {}
        ProtoEvent::Pong(alive) => out.push(*alive as u8),
        ProtoEvent::Hello {
            magic,
            commit,
            capabilities,
        } => {
            out.extend_from_slice(magic);
            out.extend_from_slice(commit);
            out.extend_from_slice(&capabilities.to_be_bytes());
        }
        ProtoEvent::Clipboard { .. } => {
            panic!("ProtoEvent::Clipboard cannot use the fixed-buffer encoder")
        }
        ProtoEvent::PairRequest { .. }
        | ProtoEvent::PairAccepted { .. }
        | ProtoEvent::PairRejected { .. } => {
            unreachable!("pairing events are encoded by encode_fixed_event")
        }
    }
}

fn encode_pair_string(out: &mut Vec<u8>, value: &str) -> Result<(), ProtocolError> {
    let bytes = value.as_bytes();
    if bytes.len() > MAX_PAIR_STRING_SIZE || bytes.len() > u16::MAX as usize {
        return Err(ProtocolError::PairStringTooLong(bytes.len()));
    }
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn decode_pair_string(bytes: &[u8]) -> Result<(&str, usize), ProtocolError> {
    if bytes.len() < 2 {
        return Err(ProtocolError::BufferTooSmall);
    }
    let len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if len > MAX_PAIR_STRING_SIZE {
        return Err(ProtocolError::PairStringTooLong(len));
    }
    if bytes.len() < 2 + len {
        return Err(ProtocolError::BufferTooSmall);
    }
    let raw = &bytes[2..2 + len];
    let value = std::str::from_utf8(raw)
        .map_err(|_| ProtocolError::InvalidUtf8(String::from_utf8(raw.to_vec()).unwrap_err()))?;
    Ok((value, 2 + len))
}

fn decode_pair_request(bytes: &[u8]) -> Result<ProtoEvent, ProtocolError> {
    if bytes.len() < 35 {
        return Err(ProtocolError::BufferTooSmall);
    }
    let mut token = [0u8; 32];
    token.copy_from_slice(&bytes[1..33]);
    let (connect_addr, consumed) = decode_pair_string(&bytes[33..])?;
    if bytes.len() != 1 + 32 + consumed {
        return Err(ProtocolError::InvalidEventLength {
            event_type: EventType::PairRequest,
            actual: bytes.len(),
            expected: "canonical PairRequest length",
        });
    }
    Ok(ProtoEvent::PairRequest {
        token,
        connect_addr: connect_addr.to_owned(),
    })
}

fn decode_pair_accepted(bytes: &[u8]) -> Result<ProtoEvent, ProtocolError> {
    if bytes.is_empty() {
        return Err(ProtocolError::BufferTooSmall);
    }
    let (fp, consumed) = decode_pair_string(&bytes[1..])?;
    if bytes.len() != 1 + consumed + 1 {
        return Err(ProtocolError::InvalidEventLength {
            event_type: EventType::PairAccepted,
            actual: bytes.len(),
            expected: "canonical PairAccepted length",
        });
    }
    let clipboard_send = match bytes[1 + consumed] {
        0 => false,
        1 => true,
        other => return Err(ProtocolError::InvalidPairFlag(other)),
    };
    Ok(ProtoEvent::PairAccepted {
        host_fingerprint: fp.to_owned(),
        clipboard_send,
    })
}

fn decode_pair_rejected(bytes: &[u8]) -> Result<ProtoEvent, ProtocolError> {
    if bytes.is_empty() {
        return Err(ProtocolError::BufferTooSmall);
    }
    let (reason, consumed) = decode_pair_string(&bytes[1..])?;
    if bytes.len() != 1 + consumed {
        return Err(ProtocolError::InvalidEventLength {
            event_type: EventType::PairRejected,
            actual: bytes.len(),
            expected: "canonical PairRejected length",
        });
    }
    Ok(ProtoEvent::PairRejected {
        reason: reason.to_owned(),
    })
}

/// Decode one datagram, routing variable-length clipboard frames to
/// their dedicated decoder and everything else to [`decode_fixed_event`].
pub fn decode_proto_datagram(bytes: &[u8]) -> Result<ProtoEvent, ProtocolError> {
    let Some(&tag) = bytes.first() else {
        return Err(ProtocolError::BufferTooSmall);
    };
    if EventType::try_from(tag)? == EventType::Clipboard {
        return decode_clipboard_event(bytes);
    }
    decode_fixed_event(bytes)
}

impl From<ProtoEvent> for ([u8; MAX_EVENT_SIZE], usize) {
    fn from(event: ProtoEvent) -> Self {
        let mut buf = [0u8; MAX_EVENT_SIZE];
        let mut len = 0usize;
        {
            let mut buf = &mut buf[..];
            let buf = &mut buf;
            let len = &mut len;
            encode_u8(buf, len, event.event_type() as u8);
            match event {
                ProtoEvent::Ping => {}
                ProtoEvent::Pong(alive) => encode_u8(buf, len, alive as u8),
                ProtoEvent::Hello {
                    magic,
                    commit,
                    capabilities,
                } => {
                    for b in magic.iter() {
                        encode_u8(buf, len, *b);
                    }
                    for b in commit.iter() {
                        encode_u8(buf, len, *b);
                    }
                    encode_u32(buf, len, capabilities);
                }
                ProtoEvent::Clipboard { .. } => {
                    panic!(
                        "ProtoEvent::Clipboard cannot use the fixed-buffer encoder; \
                         route via encode_clipboard_event"
                    );
                }
                ProtoEvent::PairRequest { .. }
                | ProtoEvent::PairAccepted { .. }
                | ProtoEvent::PairRejected { .. } => {
                    panic!(
                        "pairing events cannot use the fixed-buffer encoder; \
                         route via encode_fixed_event"
                    );
                }
            }
        }
        (buf, len)
    }
}

macro_rules! decode_impl {
    ($t:ty) => {
        paste! {
            fn [<decode_ $t>](data: &mut &[u8]) -> Result<$t, ProtocolError> {
                let (int_bytes, rest) = data.split_at(size_of::<$t>());
                *data = rest;
                Ok($t::from_be_bytes(int_bytes.try_into().unwrap()))
            }
        }
    };
}

decode_impl!(u8);
decode_impl!(u32);

macro_rules! encode_impl {
    ($t:ty) => {
        paste! {
            fn [<encode_ $t>](buf: &mut &mut [u8], amt: &mut usize, n: $t) {
                let src = n.to_be_bytes();
                let data = std::mem::take(buf);
                let (int_bytes, rest) = data.split_at_mut(size_of::<$t>());
                int_bytes.copy_from_slice(&src);
                *amt += size_of::<$t>();
                *buf = rest
            }
        }
    };
}

encode_impl!(u8);
encode_impl!(u32);

/// Encode a clipboard frame for the wire.
///
/// Wire format:
/// `[event_type: u8][fp_len: u32][fp bytes][text_len: u32][text bytes]`.
/// The total payload is bounded by [`MAX_CLIPBOARD_SIZE`].
pub fn encode_clipboard_event(event: &ProtoEvent) -> Result<Vec<u8>, ProtocolError> {
    let (from_fingerprint, content) = match event {
        ProtoEvent::Clipboard {
            from_fingerprint,
            content,
        } => (from_fingerprint.as_str(), content.as_str()),
        _ => panic!("encode_clipboard_event called on non-clipboard event"),
    };
    let fp_bytes = from_fingerprint.as_bytes();
    let text_bytes = content.as_bytes();
    let total = 1 + 4 + fp_bytes.len() + 4 + text_bytes.len();
    if total > MAX_CLIPBOARD_SIZE {
        return Err(ProtocolError::ClipboardTooLarge(total));
    }
    let mut buf = Vec::with_capacity(total);
    buf.push(EventType::Clipboard as u8);
    buf.extend_from_slice(&(fp_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(fp_bytes);
    buf.extend_from_slice(&(text_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(text_bytes);
    Ok(buf)
}

/// Decode a clipboard frame produced by [`encode_clipboard_event`].
pub fn decode_clipboard_event(buf: &[u8]) -> Result<ProtoEvent, ProtocolError> {
    if buf.len() > MAX_CLIPBOARD_SIZE {
        return Err(ProtocolError::ClipboardTooLarge(buf.len()));
    }
    if buf.is_empty() {
        return Err(ProtocolError::BufferTooSmall);
    }
    let tag = buf[0];
    let event_type = EventType::try_from(tag)?;
    if !matches!(event_type, EventType::Clipboard) {
        // Wrong-type tag in the clipboard channel — treat as a buffer
        // mismatch rather than silently producing some other variant.
        return Err(ProtocolError::BufferTooSmall);
    }
    let mut cursor = 1usize;
    if buf.len() < cursor + 4 {
        return Err(ProtocolError::BufferTooSmall);
    }
    let fp_len = u32::from_be_bytes([
        buf[cursor],
        buf[cursor + 1],
        buf[cursor + 2],
        buf[cursor + 3],
    ]) as usize;
    cursor += 4;
    if buf.len() < cursor + fp_len + 4 {
        return Err(ProtocolError::BufferTooSmall);
    }
    let from_fingerprint = String::from_utf8(buf[cursor..cursor + fp_len].to_vec())?;
    cursor += fp_len;
    let text_len = u32::from_be_bytes([
        buf[cursor],
        buf[cursor + 1],
        buf[cursor + 2],
        buf[cursor + 3],
    ]) as usize;
    cursor += 4;
    if buf.len() < cursor + text_len {
        return Err(ProtocolError::BufferTooSmall);
    }
    let content = String::from_utf8(buf[cursor..cursor + text_len].to_vec())?;
    Ok(ProtoEvent::Clipboard {
        from_fingerprint,
        content,
    })
}

/// Maximum frame payload size on the wire (16 MiB).
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

/// Encode a length-prefixed frame: 4-byte BE length + payload.
pub fn encode_frame(event: &ProtoEvent) -> Result<Vec<u8>, ProtocolError> {
    let payload = match event {
        ProtoEvent::Clipboard { .. } => encode_clipboard_event(event)?,
        _ => encode_fixed_event(event)?,
    };
    let len = payload.len() as u32;
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&payload);
    Ok(buf)
}

/// Read one length-prefixed frame from an async reader.
pub async fn read_frame<S: tokio::io::AsyncRead + Unpin>(
    reader: &mut S,
) -> Result<ProtoEvent, ProtocolError> {
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|_| ProtocolError::BufferTooSmall)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(ProtocolError::ClipboardTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|_| ProtocolError::BufferTooSmall)?;
    decode_proto_datagram(&buf)
}

/// Read one length-prefixed frame from a synchronous reader.
pub fn read_frame_from<R: std::io::Read>(reader: &mut R) -> Result<ProtoEvent, ProtocolError> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|_| ProtocolError::BufferTooSmall)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(ProtocolError::ClipboardTooLarge(len));
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|_| ProtocolError::BufferTooSmall)?;
    decode_proto_datagram(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_of_multibyte_text_does_not_panic_on_char_boundary() {
        // A 100-char CJK string is 300 UTF-8 bytes; a byte-slice
        // preview at 50 bytes lands mid-character and panics.
        let text: String = "漢".repeat(100);
        let rendered = ClipboardEvent::Text(text).to_string();
        assert!(rendered.contains("clipboard(text:"));
    }

    #[test]
    fn stream_frame_round_trips_clipboard() {
        let event = ProtoEvent::Clipboard {
            from_fingerprint: "aa:bb".into(),
            content: "hello clipboard".into(),
        };
        let bytes = encode_frame(&event).expect("encode");
        let decoded = read_frame_from(&mut std::io::Cursor::new(bytes)).expect("decode");
        assert_eq!(decoded, event);
    }

    #[test]
    fn clipboard_round_trip() {
        let event = ProtoEvent::Clipboard {
            from_fingerprint: "abcd1234".into(),
            content: "hello, world".into(),
        };
        let bytes = encode_clipboard_event(&event).expect("encode");
        let decoded = decode_clipboard_event(&bytes).expect("decode");
        match decoded {
            ProtoEvent::Clipboard {
                from_fingerprint,
                content,
            } => {
                assert_eq!(from_fingerprint, "abcd1234");
                assert_eq!(content, "hello, world");
            }
            other => panic!("expected Clipboard, got {other}"),
        }
    }

    #[test]
    fn clipboard_event_round_trip() {
        let event = ProtoEvent::Clipboard {
            from_fingerprint: "fp123".to_string(),
            content: "hello cathop".to_string(),
        };
        let encoded = encode_clipboard_event(&event).expect("encode");
        let decoded = decode_clipboard_event(&encoded).expect("decode");
        match decoded {
            ProtoEvent::Clipboard {
                from_fingerprint,
                content,
            } => {
                assert_eq!(from_fingerprint, "fp123");
                assert_eq!(content, "hello cathop");
            }
            other => panic!("expected Clipboard, got {other:?}"),
        }
    }

    #[test]
    fn clipboard_event_rejects_oversize() {
        let event = ProtoEvent::Clipboard {
            from_fingerprint: "fp".to_string(),
            content: "x".repeat(MAX_CLIPBOARD_SIZE + 1),
        };
        assert!(encode_clipboard_event(&event).is_err());
    }

    #[test]
    fn clipboard_event_rejects_oversize_decode() {
        let buf = vec![0u8; MAX_CLIPBOARD_SIZE + 1];
        assert!(decode_clipboard_event(&buf).is_err());
    }

    #[test]
    fn clipboard_too_large_rejected() {
        let event = ProtoEvent::Clipboard {
            from_fingerprint: "fp".into(),
            content: "x".repeat(MAX_CLIPBOARD_SIZE),
        };
        assert!(matches!(
            encode_clipboard_event(&event),
            Err(ProtocolError::ClipboardTooLarge(_))
        ));
    }

    #[test]
    fn clipboard_decode_truncated() {
        // Encode then truncate the trailing content bytes; decoder
        // must surface BufferTooSmall instead of returning a bogus
        // string with random capture from the underlying memory.
        let event = ProtoEvent::Clipboard {
            from_fingerprint: "fp".into(),
            content: "some text".into(),
        };
        let bytes = encode_clipboard_event(&event).expect("encode");
        let truncated = &bytes[..bytes.len() - 1];
        assert!(matches!(
            decode_clipboard_event(truncated),
            Err(ProtocolError::BufferTooSmall)
        ));
    }

    #[test]
    fn hello_round_trip_carries_magic_and_capabilities() {
        let (buf, len): ([u8; MAX_EVENT_SIZE], usize) = ProtoEvent::hello(*b"abcd1234").into();
        assert_eq!(len, 21);
        match decode_fixed_event(&buf[..len]).expect("decode") {
            ProtoEvent::Hello {
                magic,
                commit,
                capabilities,
            } => {
                assert_eq!(magic, PROTOCOL_MAGIC);
                assert_eq!(&commit, b"abcd1234");
                assert_eq!(capabilities, 0);
            }
            other => panic!("expected Hello, got {other}"),
        }
    }

    #[test]
    fn hello_wire_prefix_remains_legacy_compatible() {
        let commit = *b"abcd1234";
        let (buf, len): ([u8; MAX_EVENT_SIZE], usize) = ProtoEvent::hello(commit).into();

        // Legacy decoders consume only the unchanged 17-byte prefix and
        // ignore the trailing capability bitmap.
        assert_eq!(len, 21);
        assert_eq!(buf[0], EventType::Hello as u8);
        assert_eq!(&buf[1..9], &PROTOCOL_MAGIC);
        assert_eq!(&buf[9..17], &commit);
    }

    #[test]
    fn legacy_hello_decodes_with_no_capabilities() {
        let (buf, _): ([u8; MAX_EVENT_SIZE], usize) = ProtoEvent::hello(*b"abcd1234").into();
        match decode_fixed_event(&buf[..17]).expect("decode legacy Hello") {
            ProtoEvent::Hello {
                magic,
                commit,
                capabilities,
            } => {
                assert_eq!(magic, PROTOCOL_MAGIC);
                assert_eq!(&commit, b"abcd1234");
                assert_eq!(capabilities, 0);
            }
            other => panic!("expected Hello, got {other}"),
        }
    }

    #[test]
    fn foreign_hello_decodes_but_magic_mismatches() {
        // A Hello from a non-cathop peer still decodes — the
        // connection layer is what rejects it, on the magic.
        let foreign = ProtoEvent::Hello {
            magic: *b"LAN-MOUS",
            commit: *b"00000000",
            capabilities: 0,
        };
        let (buf, len): ([u8; MAX_EVENT_SIZE], usize) = foreign.into();
        let decoded = decode_fixed_event(&buf[..len]).expect("decode");
        assert!(!matches!(
            decoded,
            ProtoEvent::Hello { magic, .. } if magic == PROTOCOL_MAGIC
        ));
    }

    #[test]
    fn fixed_decoder_rejects_truncated_and_overlong_frames() {
        // Ping is 1 byte; a 0-byte or 2-byte frame is malformed.
        assert!(decode_fixed_event(&[]).is_err());
        assert!(decode_fixed_event(&[0, 0]).is_err());
        // Hello must be exactly 17 or 21 bytes.
        let (buf, _): ([u8; MAX_EVENT_SIZE], usize) = ProtoEvent::hello(*b"abcd1234").into();
        assert!(decode_fixed_event(&buf[..16]).is_err());
        assert!(decode_fixed_event(&buf[..22]).is_err());
    }

    #[test]
    fn pair_request_round_trips_token_and_connect_addr() {
        let event = ProtoEvent::PairRequest {
            token: [7u8; 32],
            connect_addr: "192.168.1.20:4252".to_owned(),
        };
        let bytes = encode_fixed_event(&event).expect("encode pair request");
        let decoded = decode_fixed_event(&bytes).expect("decode pair request");
        assert_eq!(decoded, event);
    }

    #[test]
    fn pair_accepted_round_trips_fingerprint_and_send_flag() {
        let event = ProtoEvent::PairAccepted {
            host_fingerprint: "bc:05:ab".to_owned(),
            clipboard_send: true,
        };
        let bytes = encode_fixed_event(&event).expect("encode pair accepted");
        let decoded = decode_fixed_event(&bytes).expect("decode pair accepted");
        assert_eq!(decoded, event);
    }

    #[test]
    fn pair_rejected_round_trips_reason() {
        let event = ProtoEvent::PairRejected {
            reason: "ticket expired".to_owned(),
        };
        let bytes = encode_fixed_event(&event).expect("encode pair rejected");
        let decoded = decode_fixed_event(&bytes).expect("decode pair rejected");
        assert_eq!(decoded, event);
    }

    #[test]
    fn pair_variable_strings_are_bounded() {
        let event = ProtoEvent::PairRejected {
            reason: "x".repeat(1025),
        };
        assert!(encode_fixed_event(&event).is_err());
    }

    #[test]
    fn pair_events_reject_overlong_frames() {
        let event = ProtoEvent::PairRequest {
            token: [0u8; 32],
            connect_addr: "127.0.0.1:4252".to_owned(),
        };
        let mut bytes = encode_fixed_event(&event).expect("encode pair request");
        bytes.push(0);
        assert!(decode_fixed_event(&bytes).is_err());
    }

    #[test]
    fn decode_proto_datagram_routes_clipboard_and_fixed() {
        let clipboard = ProtoEvent::Clipboard {
            from_fingerprint: "fp".into(),
            content: "hello".into(),
        };
        let bytes = encode_clipboard_event(&clipboard).expect("encode clipboard");
        assert_eq!(
            decode_proto_datagram(&bytes).expect("decode clipboard"),
            clipboard
        );

        let ping = ProtoEvent::Ping;
        let bytes = encode_fixed_event(&ping).expect("encode ping");
        assert_eq!(decode_proto_datagram(&bytes).expect("decode ping"), ping);
    }
}
