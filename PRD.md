# Cathop PRD and Technical Design v0.1

## 1. Summary

`cathop` is a headless encrypted clipboard-sync daemon for trusted machines on a
local network. It synchronizes clipboard text peer-to-peer over a single
TLS-over-TCP port, with mutual certificate authentication and one-shot invite
tickets. There is no relay, no cloud service, and no GTK frontend, keyboard, or
mouse capture or emulation.

Cathop is a breaking fork of Mousehop that keeps only clipboard sync. The wire
protocol is incompatible with Mousehop.

## 2. Goals

- Synchronize clipboard text between paired peers on Linux, macOS, and Windows.
- Authenticate peers with mutual TLS certificates and fingerprint checks.
- Establish pairing with one-shot, time-limited invite tickets.
- Give each peer one exact `HOST:PORT` endpoint.
- Let the user enable or disable clipboard-send per peer.
- Suppress clipboard sync by the frontmost application.
- Expose a short-lived local IPC socket for CLI control.
- Provide a firewall helper for the listening port.

## 3. Non-Goals for v1

- No keyboard or mouse forwarding, capture, or emulation.
- No GTK, GUI, tray, or frontend application.
- No mDNS discovery, DNS resolution, address racing, or latency probing.
- No relay or cloud service; transport is strictly peer-to-peer.
- No image or rich-format clipboard content; clipboard is UTF-8 text only.
- No image, file, or command sync.
- No second daemon instance and no daemon prompt.
- No config watching; `config.toml` is startup-only.
- No JSON CLI output or shell completions.

## 4. Core Concepts

- **Daemon**: The long-running `cathop daemon` process that owns the TLS
  listener, the IPC listener, peer state, and the clipboard monitor.
- **Peer**: A remote cathop instance paired with this host, stored locally.
- **Endpoint**: The exact `HOST:PORT` recorded for a peer, used for outbound
  fan-out.
- **Fingerprint**: The SHA-256 of a peer's leaf certificate, colon-separated
  hex. It is the stable identity used for authentication and authorization.
- **Invite ticket**: A one-shot, 10-minute-lived token that embeds the host
  fingerprint, encoded as opaque base64url. It authorizes exactly one join.
- **Pairing**: The mutual, one-time process that adds a peer record to both
  the host and the joining side.
- **Clipboard frame**: A `ProtoEvent::Clipboard` carrying the originator
  fingerprint and the clipboard text.
- **Suppression**: A per-host list of frontmost applications that block local
  clipboard emission.

## 5. Configuration Format

The config directory is `$XDG_CONFIG_HOME/cathop` on Unix and
`%LOCALAPPDATA%\cathop` on Windows. `--config PATH` redirects it globally.

Three files live there:

- **`config.toml`** — user-owned, startup-only. Accepts only `port`; an empty
  file is valid and unknown fields are rejected. It is read once at startup and
  never watched or rewritten.
- **`state.json`** — daemon-owned. Holds `peers` and
  `clipboard_suppress_apps`. Written atomically (temp file, fsync, rename) after
  pairing and unpairing. Manual edits require a restart.
- **`cathop.pem`** — the local certificate identity (leaf cert + PKCS#8 key,
  PEM-encoded, concatenated). Generated on first run with restrictive permissions.

```toml
port = 4252
```

Rules:

- `port` is optional and defaults to `4252`. `port = 0` is a fatal error.
- Unknown fields in `config.toml` are fatal.
- Malformed `config.toml` or `state.json` is fatal at startup.

## 6. Directory Layout

```text
$XDG_CONFIG_HOME/cathop/
  config.toml        # user-owned, startup-only
  state.json         # daemon-owned, atomic writes
  cathop.pem         # local certificate identity (0o400 on Unix)
```

## 7. Commands

### `cathop daemon`

The default command when no subcommand is given. Binds the TLS listener on
`port`, starts the clipboard monitor and service loop, and serves IPC clients.
Fails if another daemon already holds the IPC socket.

### `cathop invite`

Asks the daemon for a one-shot ticket and prints the complete
`cathop pair HOST:PORT TICKET` command. The ticket expires after exactly 10
minutes and is single-use.

### `cathop pair HOST:PORT TICKET`

Dial the host, verify the TLS certificate fingerprint against the ticket, send
the pair request, and persist the host peer under the user-entered endpoint.
Requires a running daemon.

### `cathop peers`

List saved peers with id, fingerprint, and per-peer clipboard-send state.

### `cathop unpair HOST:PORT`

Remove a peer from this machine's `state.json` only. Other peers are unaffected.

### `cathop status`

Show the local fingerprint and each peer's connection state.

### `cathop firewall [--remove] [--dry-run]`

Detect the active host firewall and add or remove an inbound allow rule for the
listening TCP port. Requires elevation where the backend needs it. `--dry-run`
prints the commands without running them.

Every command except `daemon` and `firewall` requires a running daemon and
talks to it over local IPC.

## 8. Transport and Session Rules

- Clipboard payloads and control events use TLS over TCP on one port.
- Each peer has at most one outbound connection; the listener accepts inbound
  sessions independently.
- A connection starts with a `Hello` carrying the `CATHOP\0\0` protocol magic.
  Both sides echo it; a peer that does not present matching magic is refused.
- `Ping`/`Pong` events keep sessions alive.
- There is exactly one endpoint per peer. No mDNS, DNS, address racing, or
  latency probing.
- Endpoint self-healing: when an already-paired peer re-dials the host, the
  host rewrites that peer's stored IP to the inbound source IP, keeping the
  stored listening port, so outbound fan-out recovers after an address change.
  A peer that only receives never redials, so its address change still requires
  editing `state.json` and restarting, or unpairing and pairing again.

## 9. Pairing Rules

- `cathop invite` returns a 32-byte random token plus the host certificate
  fingerprint, encoded as opaque base64url.
- The ticket expires after exactly 10 minutes and is single-use.
- The joining side dials the host and verifies the TLS certificate fingerprint
  against the ticket before sending `PairRequest`.
- The host checks the token against its pending invites, persists the joining
  peer, and replies `PairAccepted` with the joiner's fingerprint.
- The joiner validates the echo against its own fingerprint, persists the host
  under the user-entered endpoint, and reports `PeerAdded`.
- Pairing is pairwise: a third machine needs an independent invite from each
  existing machine.
- Unknown fingerprints cannot connect. An incoming TLS connection is rejected
  unless its fingerprint belongs to a saved peer or a pending one-shot invite.
- Wire events: `PairRequest` (tag 32), `PairAccepted` (tag 33),
  `PairRejected` (tag 34). Their variable strings are bounded at 1024 bytes.

## 10. Clipboard Rules

1. `ClipboardMonitor` polls the local clipboard and emits `ClipboardEvent::Text`.
2. Before emission, the monitor checks `clipboard_suppress_apps` against the
   frontmost application. Suppressed content is not sent.
3. The service fans a frame out to peers with `clipboard_send` enabled,
   dialing each exact endpoint lazily.
4. An accepted inbound peer can deliver `ProtoEvent::Clipboard`. The service
   applies the text through `ClipboardEmulation`.
5. The monitor's last-known content is refreshed to avoid echoing the frame
   back, and the frame is forwarded to other eligible peers once. The
   originator fingerprint and content hash are kept briefly in a
   recent-forward cache to stop loops.
6. Clipboard frames have a 16 MiB wire limit. Text is UTF-8 only.

## 11. IPC Rules

- IPC carries `FrontendRequest` (Sync/Invite/Pair/Peers/Unpair/Status) and
  `FrontendEvent` (Sync/Invited/PeerAdded/PeerRemoved/Peers/Status/Error).
- The daemon broadcasts events to every connected client; the CLI ignores
  events that answer a different request and errors always answer the in-flight
  request.
- `PeerRuntimeSnapshot` is runtime-only and is never persisted.
- The CLI waits up to a bounded timeout for its answering event.

## 12. Technical Design

The workspace has four crates:

- **`cathop`** — daemon, startup config, peer state, pairing, networking, CLI,
  and service loop.
- **`cathop-clipboard`** — platform clipboard monitor/emulation,
  frontmost-application detection, and suppression checks.
- **`cathop-ipc`** — the local IPC request/event protocol and Unix/named-pipe
  transport used by the CLI.
- **`cathop-proto`** — the TLS-over-TCP payload codec, event enum, and
  protocol magic.

Model async work as streams or async methods on the existing Tokio/local-task
service loop. Prefer module-level OS cfg gates and keep clipboard platform
behavior isolated in `cathop-clipboard`.

Protocol serialization is hand-coded and wire-stable. Protocol tags, field
order, and `PROTOCOL_MAGIC` are breaking compatibility boundaries: do not
change them without a deliberate compatibility break and a crate-version bump.

## 13. State Files

- `config.toml` is read once at startup and never watched.
- `state.json` is read once at startup; daemon writes are atomic and require a
  restart for manual edits to take effect.
- `cathop.pem` is generated on first run and loaded on subsequent runs.
- Peer records carry a validated `HOST:PORT` id and a 64-hex fingerprint.
- Suppression lists remain hand-edited in `state.json`.

## 14. Testing Plan

Unit tests:

- `config.toml` parsing, default port, and unknown-field rejection.
- `state.json` peer round-trip, atomic replacement, id/fingerprint validation,
  and endpoint rewrite by fingerprint.
- Pair ticket encode/decode, expiry, and invite command shape.
- Protocol codec round-trips: clipboard frames, pairing events, fixed events.
- CLI command parsing and event-to-command routing.
- Suppression matching by app identity.

Integration tests:

- Clipboard frame encode/decode preserves originator and text.
- Pairing is local-record removal on `unpair`.
- Endpoint parsing rejects invalid forms.

Manual tests on the target OS:

- Clipboard monitor and emulation on Linux (X11/Wayland), macOS, and Windows.
- Frontmost-application suppression behavior.
- End-to-end pairing and clipboard sync between two live daemons.

## 15. Open Assumptions

- The binary name is `cathop`.
- The default port `4252` is stable and shared by peers.
- A single daemon instance per machine is the intended deployment.
- Clipboard text is UTF-8 only; richer content is a future feature.
- Endpoint self-healing only helps peers that redial the host.
- Protocol compatibility with Mousehop is intentionally broken.
