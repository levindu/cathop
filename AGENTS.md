# Cathop Agent Instructions

The agent workflow for this repository is documented in [AGENT_WORKFLOW.md](AGENT_WORKFLOW.md).
Read and follow that file before planning or changing implementation work.
The product spec and behavior scenarios live in [PRD.md](PRD.md) and [BDD.md](BDD.md).

---

## Overview

Cathop is a headless encrypted clipboard-sync daemon for local networks. It deliberately has no GTK frontend and no keyboard/mouse capture or emulation.

## Workspace

- `cathop` — daemon, config, networking, peer state, CLI.
- `cathop-clipboard` — clipboard monitor/emulation and privacy suppression.
- `cathop-ipc` — local IPC requests/events and frontend-style transport.
- `cathop-proto` — TLS-over-TCP payload codec and wire protocol.

## Scope and design

- Keep the product clipboard-only; do not reintroduce input capture or injection.
- Preserve mutual TLS authentication and fingerprint authorization.
- Treat protocol tags, field order, and `PROTOCOL_MAGIC` as breaking compatibility boundaries.
- Prefer module-level OS cfg gates; keep clipboard platform behavior isolated in `cathop-clipboard`.
- Model async work as streams or async methods on the existing Tokio/local-task service loop.

## Commands

```sh
cargo build --workspace
cargo test --workspace
cargo fmt
cargo clippy --workspace --all-targets --all-features
```

Run commands from the repository root.

## Tests and documentation

- Add unit tests for codecs and pure helpers; integration tests live under `cathop/tests`.
- Test platform clipboard behavior manually on the target OS when practical.
- Update `README.md` and `PRD.md` for public commands, configuration, protocol, or platform-support changes.
