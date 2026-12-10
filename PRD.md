# Cathop PRD and Technical Design v0.1

## 1. Summary

`cathop` is a headless encrypted clipboard-sync daemon for trusted machines on a
local network. It synchronizes clipboard text peer-to-peer over a single
TLS-over-TCP port, with mutual certificate authentication and one-shot,
three-minute six-digit pairing codes. There is no relay, no cloud service, and
no GTK frontend, keyboard, or mouse capture or emulation.

Cathop is a breaking fork of Mousehop that keeps only clipboard sync. The wire
protocol is incompatible with Mousehop.

## 2. Goals

- Synchronize clipboard text between paired peers on Linux, macOS, and Windows.
- Authenticate peers with mutual TLS certificates and fingerprint checks.
- Establish pairing with one-shot, three-minute six-digit codes.
- Give each peer one exact `HOST:PORT` endpoint.
- Let the user enable or disable clipboard-send per peer.
- Suppress clipboard sync by the frontmost application.
- Expose a short-lived local IPC socket for CLI control.
- Provide a firewall helper for the listening port.

## 3. Non-Goals for v1

- No keyboard or mouse forwarding, capture, or emulation.
- No GTK, GUI, tray, or frontend application.
- No mDNS discovery, DNS resolution, address racing, latency probing, or
  network locking.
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
- **Pairing code**: A one-shot, three-minute-lived six-digit code. The daemon
  derives the 32-byte wire token from the code; the code authorizes exactly one
  join.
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

### `cathop invite [--host HOST[:PORT]]`

Asks the daemon for a one-shot six-digit code and prints the complete
`cathop pair HOST:PORT CODE` command plus the host fingerprint. The code expires
after three minutes and is single-use. The advertised `HOST` defaults to a
normal LAN IPv4 address (loopback, link-local, and benchmark ranges such as
198.18.0.0/15 are skipped); `--host` overrides it for VPN or multi-NIC hosts.

### `cathop pair HOST:PORT CODE`

Dial the host, send the code as a derived 32-byte token, and persist the host
peer under the user-entered endpoint with the fingerprint observed from the TLS
handshake. The fingerprint is printed so the user can compare it with the host's
`invite` output. Requires a running daemon.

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
talks to it over local IPC. Only the daemon binds the TLS listener; every other
command opens a short-lived IPC connection and returns after a single response
event. There is no second daemon instance and no daemon prompt.

## 8. Transport and Session Rules

- Clipboard payloads and control events use TLS over TCP on one port, normally
  `4252`.
- Each peer has at most one outbound connection; the listener accepts inbound
  sessions independently.
- A connection starts with a `Hello` carrying the `CATHOP\0\0` protocol magic.
  Both sides echo it; a peer that does not present matching magic is refused.
- `Ping`/`Pong` events keep sessions alive: each side pings an established
  session every 30 seconds, answers an inbound `Ping` with `Pong`, and drops a
  cached session after three consecutive missed `Pong`s (the next clipboard
  send re-dials, and `status` shows the peer as disconnected).
- There is exactly one endpoint per peer. No mDNS, DNS, address racing, latency
  probing, or network locking.
- Endpoint self-healing: when an already-paired peer re-dials the host, the
  host rewrites that peer's stored IP to the inbound source IP, keeping the
  stored listening port, so outbound fan-out recovers after an address change.
  A peer that only receives never redials, so its address change still requires
  editing `state.json` and restarting, or unpairing and pairing again.

## 9. Pairing Rules

- `cathop invite` returns a six-digit code (leading zeros preserved) that
  expires after three minutes and is single-use.
- The 32-byte wire token is derived from the code with SHA-256 and a domain
  separator, so the `PairRequest` wire format and event tags are unchanged.
- The joining side dials `HOST:PORT`, accepts the host certificate presented
  there (trust on first use), and records the observed fingerprint. The code is
  the credential, not the fingerprint.
- The host checks the token against its pending invites, persists the joining
  peer under the connection's source IP and the advertised port, and replies
  `PairAccepted` with the joiner's fingerprint.
- The joiner validates the echo against its own fingerprint, persists the host
  under the user-entered endpoint, and reports `PeerAdded` with the observed
  host fingerprint so the user can compare it with the host's `invite` output.
- Five bad attempts from one source address lock an invite for 60 seconds;
  expired invites are pruned at the three-minute boundary. A new invite resets
  the counters.
- Trust on first use means a first-time machine-in-the-middle could go
  unnoticed; users should compare the printed fingerprints. Subsequent
  connections pin the saved fingerprint, so later MITM attempts are rejected.
- Pairing is pairwise: a third machine needs an independent invite from each
  existing machine.
- Unknown fingerprints cannot connect. An incoming TLS connection is rejected
  unless its fingerprint belongs to a saved peer or a pending one-shot invite.
- Wire events: `PairRequest` (tag 32), `PairAccepted` (tag 33),
  `PairRejected` (tag 34). Their variable strings are bounded at 1024 bytes and
  every frame has a canonical length check.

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

- IPC carries `FrontendRequest` (Invite/Pair/Peers/Unpair/Status) and
  `FrontendEvent` (Invited/PeerAdded/PeerRemoved/Peers/Status/Error).
  `Invited` carries the full command, the six-digit code, the host fingerprint,
  and the time to live.
- Every IPC request must carry the daemon's IPC auth token: a random 32-byte
  value generated on each daemon start and stored with owner-only permissions
  next to the IPC socket. A request with a missing or wrong token is answered
  with an `Error` event and otherwise ignored.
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
- **`cathop-ipc`** — the token-authenticated local IPC request/event protocol
  and transport used by the CLI (Unix domain socket; localhost TCP on
  Windows).
- **`cathop-proto`** — the TLS-over-TCP payload codec, event enum, and
  protocol magic.

Model async work as streams or async methods on the existing Tokio/local-task
service loop. Prefer module-level OS cfg gates and keep clipboard platform
behavior isolated in `cathop-clipboard`.

Protocol serialization is hand-coded and wire-stable. Protocol tags, field
order, and `PROTOCOL_MAGIC` are breaking compatibility boundaries: do not
change them without a deliberate compatibility break and a crate-version bump.
Clipboard text is currently UTF-8 only; richer content would require a new
event representation and negotiated capability bits.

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
- Pairing code parsing (six digits, leading zeros), token derivation,
  three-minute TTL, invite command shape, and bad-attempt lockout.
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
