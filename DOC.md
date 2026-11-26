# Cathop architecture

Cathop synchronizes clipboard text between paired peers. The workspace has four crates:

- **`cathop`** — daemon, startup config, peer state, pairing, networking, CLI, and service loop.
- **`cathop-clipboard`** — platform clipboard monitor/emulation, frontmost-application detection, and suppression checks.
- **`cathop-ipc`** — the local IPC request/event protocol and Unix/named-pipe transport used by the CLI.
- **`cathop-proto`** — the TLS-over-TCP payload codec, event enum, and protocol magic.

## Commands and IPC

The CLI exposes exactly six commands: `daemon`, `invite`, `pair HOST:PORT TICKET`, `peers`, `unpair HOST:PORT`, and `status`. Only the daemon binds the TLS listener; every other command opens a short-lived IPC connection and returns after a single response event. There is no second daemon instance and no daemon prompt.

IPC carries `FrontendRequest` (Sync/Invite/Pair/Peers/Unpair/Status) and `FrontendEvent` (Sync/Invited/PeerAdded/PeerRemoved/Peers/Status/Error). `PeerRuntimeSnapshot` is runtime-only and is never persisted.

## Transport and sessions

Clipboard payloads and control events use TLS over TCP on one port, normally `4252`.

Each peer has at most one outbound connection and the listener accepts inbound sessions independently. A connection starts with a `Hello` carrying the `CATHOP\0\0` protocol magic; both sides echo it, and a peer that does not present a matching magic is refused. `Ping`/`Pong` events keep sessions alive.

There is exactly one endpoint per peer: the `HOST:PORT` stored in its peer record. There is no mDNS discovery, DNS resolution, address racing, latency probing, or network locking. There is no mDNS discovery or address racing. The one automatic exception is endpoint self-healing: when an already-paired peer re-dials the host, the host rewrites that peer's stored IP to the inbound source IP (keeping the stored listening port), so outbound fan-out recovers after a peer's address changes without manual intervention. A peer that never redials — e.g. its address changed while it is only receiving — still requires editing `state.json` and restarting, or unpairing and pairing again.

## Pairing

`cathop invite` asks the daemon for a one-shot ticket: a 32-byte random token plus the host certificate fingerprint, encoded as opaque base64url. It expires after exactly 10 minutes and is single-use. The daemon prints the complete `cathop pair HOST:PORT TICKET` command.

The joining daemon dials the host, verifies the TLS certificate fingerprint against the ticket, and sends `PairRequest`. The host checks the token against its pending invites, persists the joining peer under the address the joiner advertises, and replies `PairAccepted` with the joiner's fingerprint. The joiner validates that echo against its own fingerprint, persists the host under the user-entered endpoint, and reports `PeerAdded`.

Pairing is pairwise: a third machine needs an independent invite from each existing machine. `unpair` removes only the local record.

The wire events are `PairRequest` (tag 32), `PairAccepted` (tag 33), and `PairRejected` (tag 34). Their variable strings are bounded at 1024 bytes and every frame has a canonical length check.

## Clipboard flow

1. `ClipboardMonitor` polls the local clipboard and emits `ClipboardEvent::Text`.
2. Before emission, the monitor checks `clipboard_suppress_apps` against the frontmost application. Suppressed content is not sent.
3. The service fans a frame out to peers with `clipboard_send` enabled, dialing each exact endpoint lazily.
4. An accepted inbound peer can deliver `ProtoEvent::Clipboard`. The service applies the text through `ClipboardEmulation`.
5. The monitor's last-known content is refreshed to avoid echoing the frame back, and the frame is forwarded to other eligible peers once. The originator fingerprint and content hash are kept briefly in a recent-forward cache to stop loops.

Clipboard frames have a 16 MiB wire limit. There is currently no image or rich-format support.

## Identity, state, and configuration

Each instance generates or loads `cathop.pem` and identifies peers by the certificate's SHA-256 fingerprint. Incoming TLS connections are rejected unless their fingerprint belongs to a saved peer or a pending one-shot invite.

`config.toml` is user-owned and startup-only: it accepts only `port` and is never watched or rewritten. `state.json` is daemon-owned, read once at startup, and holds `peers` plus `clipboard_suppress_apps`. Daemon changes are written via a temp file, fsync, and rename. Manual edits require a restart; malformed config or state is fatal. Suppression remains hand-edited in `state.json`.

## Extension notes

Protocol serialization is hand-coded and wire-stable. Do not change field order, event tags, or magic without a deliberate compatibility break and a crate-version bump. Clipboard text is currently UTF-8 only; richer content would require a new event representation and negotiated capability bits.
