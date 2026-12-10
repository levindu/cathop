# Cathop

Cathop is a small headless daemon that synchronizes clipboard text between trusted machines on a local network. Clipboard transfers are encrypted with TLS (rustls) and sent peer-to-peer over TCP—there is no relay or cloud service.

Cathop is a breaking fork of [Mousehop v0.7.1](https://github.com/jondkinney/mousehop). The keyboard and mouse forwarding code has been removed; the wire protocol is incompatible with Mousehop.

## Features

- Clipboard text sync between paired peers on Linux, macOS, and Windows
- One-shot, three-minute six-digit codes for peer setup
- Mutual TLS certificate authentication and fingerprint verification
- Exact `HOST:PORT` endpoints per peer
- Per-peer clipboard-send control
- Clipboard privacy suppression by frontmost application
- CLI control over a token-authenticated local IPC socket (Unix domain
  socket; an authenticated localhost TCP port on Windows)

## Quick start

Build from source:

```sh
cargo build --release
sudo cp target/release/cathop /usr/local/bin/
```

Start the daemon on both machines:

```sh
cathop daemon
```

Create an invite on the host:

```sh
cathop invite
```

Type the printed command on the peer:

```sh
cathop pair 192.168.1.20:4252 123456
```

The six-digit code expires after three minutes and is single-use. Compare the
host fingerprint printed by `cathop invite` with the one `cathop pair` reports.
Repeat pairwise for every machine. `cathop peers`, `cathop unpair HOST:PORT`,
and `cathop status` manage local state.

## Commands

```sh
cathop daemon                     # run the daemon (default with no subcommand)
cathop invite [--host HOST[:PORT]]
                                    # print a one-shot pairing command
                                    # (--host overrides the advertised address)
cathop pair HOST:PORT CODE       # pair with an inviting host
cathop peers                      # list saved peers
cathop unpair HOST:PORT           # remove a peer from this machine only
cathop status                     # show daemon and peer status
cathop firewall [--remove] [--dry-run]
```

All commands except `daemon` and `firewall` require a running daemon and talk to it over local IPC. Pass `--config PATH` (global) to use an alternate configuration file (a `config.toml` path; by default the file is read from the configuration directory below).

## Configuration

Cathop uses three files in its config directory (`$XDG_CONFIG_HOME/cathop` on Unix, `%LOCALAPPDATA%\cathop` on Windows):

- `config.toml` — user-owned, startup-only. Accepts only `port`; an empty file is valid and unknown fields are rejected. It is read once at startup and never watched.
- `state.json` — daemon-owned. Holds the peer records and the `clipboard_suppress_apps` policy. The daemon writes it atomically after pairing and unpairing; manual edits require a restart.
- `cathop.pem` — the local certificate identity.

There is no mDNS discovery, DNS resolution, latency probing, or config watching. Peers are configured pairwise through invites.

## Security

- Clipboard frames travel through TLS-over-TCP with mutual certificate authentication.
- Local IPC is token-authenticated: the daemon generates a random 32-byte token at every start and stores it with owner-only permissions next to the IPC socket; every CLI request must carry it, and requests with a missing or wrong token are rejected. On Unix the channel is a Unix domain socket; on Windows it is an authenticated localhost TCP port (`127.0.0.1:5252`), not a named pipe.
- Pairing uses a one-shot six-digit code valid for three minutes; five bad attempts from one source address lock that invite for 60 seconds.
- Established sessions exchange a Ping/Pong keepalive every 30 seconds; a session that misses three consecutive Pongs is dropped so the next clipboard send re-dials, and `cathop status` reflects the disconnect.
- The joining side trusts the host certificate on first use and prints its fingerprint for comparison; later connections pin the saved fingerprint.
- Unknown fingerprints cannot connect.
- Clipboard messages are limited to 16 MiB.
- Received clipboard text is applied locally and forwarded at most once; a short originator/hash cache prevents rebroadcast loops.

Treat every machine in the sync group as trusted: any paired peer can read what you copy.

## Firewall

Cathop uses TCP port `4252`. The repository includes a firewalld service definition:

```sh
sudo cp firewall/cathop.xml /etc/firewalld/services/
sudo firewall-cmd --permanent --add-service=cathop
sudo firewall-cmd --reload
```

## Packaging

A Nix package is available from this flake:

```sh
nix run . -- daemon
```

Release archives and AUR packaging are maintained for Linux, macOS, and Windows. The daemon still needs a desktop session for clipboard access; it has no GUI.

## Development

```sh
cargo build --workspace
cargo test --workspace
cargo fmt
cargo clippy --workspace --all-targets --all-features
```

See [`PRD.md`](PRD.md) for product requirements and technical design.
