# Cathop BDD Specification v1

These scenarios describe externally observable v1 behavior. Output assertions are
semantic unless an exact token is shown in backticks.

## Conventions

- A "peer" is a remote cathop instance paired with this host.
- "Fingerprint" means the SHA-256 of a peer's leaf certificate, colon-separated
  lowercase hex.
- "Confirmed" means the user approved an action, or the action is non-interactive
  by design.
- "Clean state" means a config directory whose `state.json` has no peers and no
  suppression entries.
- "Running daemon" means a `cathop daemon` process bound to the configured port
  and its IPC socket.
- Unless a scenario states otherwise, `config.toml` is empty and the daemon uses
  the default port `4252`.

Feature: Configuration and startup

  Scenario: Empty config uses the default port
    Given a config directory with an empty `config.toml`
    When the daemon starts
    Then it listens on port `4252`

  Scenario: Explicit port is honored
    Given `config.toml` contains `port = 5000`
    When the daemon starts
    Then it listens on port `5000`

  Scenario: Unknown config field is fatal
    Given `config.toml` contains an unknown field
    When the daemon starts
    Then it fails before binding any listener
    And the error names the offending field

  Scenario: Port zero is fatal
    Given `config.toml` contains `port = 0`
    When the daemon starts
    Then it fails with an invalid-port error

  Scenario: Certificate is generated on first run
    Given a config directory without `cathop.pem`
    When the daemon starts
    Then `cathop.pem` exists
    And it contains a leaf certificate and a PKCS#8 private key
    And its permissions are restrictive on Unix

  Scenario: Second daemon is rejected
    Given a running daemon
    When a second `cathop daemon` starts against the same IPC socket
    Then it fails
    And the error says the service is already running
    And the original daemon is unaffected

Feature: Pairing and invites

  Scenario: Invite prints a complete pair command
    Given a running daemon
    When I run `cathop invite`
    Then it prints a `cathop pair HOST:PORT TICKET` command
    And the ticket is opaque base64url

  Scenario: Invite ticket embeds the host fingerprint
    Given a running daemon with local fingerprint F
    When I run `cathop invite`
    Then the printed ticket encodes F

  Scenario: Invite ticket expires after ten minutes
    Given an invite ticket issued at time T
    When T advances past ten minutes
    Then the ticket is no longer accepted

  Scenario: Ticket is single-use
    Given an invite ticket
    When a peer pairs successfully with it
    Then a second attempt with the same ticket is rejected

  Scenario: Joiner verifies host fingerprint against ticket
    Given an invite ticket encoding host fingerprint F
    When a peer with certificate fingerprint F' pairs, where F' differs from F
    Then the pairing fails
    And the error is a host certificate fingerprint mismatch

  Scenario: Host accepts a matching ticket
    Given an invite ticket encoding the joiner's certificate fingerprint
    When the joiner dials the host and sends the pair request
    Then the host persists the joiner under its connection source IP
      and advertised port
    And replies `PairAccepted` with the joiner's fingerprint

  Scenario: Joiner validates the echoed fingerprint
    Given a host that replies to pairing
    When the joiner receives `PairAccepted`
    Then it validates the echoed fingerprint against its own
    And persists the host under the user-entered endpoint
    And reports `PeerAdded`

  Scenario: Unknown fingerprint cannot connect
    Given a saved-peer list without the connecting peer's fingerprint
    When a TLS connection arrives from that fingerprint
    Then the connection is refused

  Scenario: Unknown ticket is rejected
    Given a host with no pending invite matching the supplied token
    When a peer sends a pair request with that token
    Then the host replies `PairRejected`
    And no peer record is created

  Scenario: Pairing is pairwise
    Given two hosts A and B already paired
    When a third machine C tries to pair
    Then C must be invited by both A and B independently
    And C cannot reach a peer it has not been invited by

Feature: Peer management

  Scenario: Pair adds a local peer record
    Given a clean `state.json`
    When pairing with a host succeeds
    Then `state.json` contains that host peer
    And the record has a valid `HOST:PORT` id and a 64-hex fingerprint

  Scenario: Peers lists saved peers
    Given two saved peers
    When I run `cathop peers`
    Then it prints each peer id and fingerprint
    And shows the per-peer clipboard-send state

  Scenario: Peers shows empty state
    Given no saved peers
    When I run `cathop peers`
    Then it prints that there are no peers

  Scenario: Unpair removes only the local record
    Given a saved peer
    When I run `cathop unpair HOST:PORT`
    Then the peer is removed from `state.json`
    And the remote peer's own record is unaffected

  Scenario: Unpair of an unknown peer reports no change
    Given a saved peer list without `HOST:PORT`
    When I run `cathop unpair HOST:PORT`
    Then it succeeds without mutation
    And reports that nothing was removed

  Scenario: Status shows the local fingerprint and peer state
    Given a running daemon with one connected peer and one disconnected peer
    When I run `cathop status`
    Then it prints the local fingerprint
    And it lists both peers with their connection state

  Scenario: Status shows no peers
    Given a running daemon with no saved peers
    When I run `cathop status`
    Then it prints the local fingerprint
    And it prints that there are no peers

Feature: Endpoint self-healing

  Scenario: Re-dialing peer self-heals its stored address
    Given a saved peer whose address has changed
    When the peer re-dials the host from a new source IP
    Then the host rewrites the stored endpoint to that source IP
    And keeps the stored listening port
    And outbound fan-out can reach the peer again

  Scenario: Receiving-only peer does not self-heal
    Given a saved peer whose address changed while it only received
    When it never redials the host
    Then the stored endpoint is unchanged
    And the change requires editing `state.json` and restarting, or
    re-pairing

Feature: Clipboard sync

  Scenario: Local clipboard is fanned out to send-enabled peers
    Given a running daemon with two send-enabled peers
    When the local clipboard changes to text T
    Then a clipboard frame carrying the local fingerprint and T is sent to
      both peers

  Scenario: Clipboard-send disabled peers are skipped
    Given a running daemon with a peer whose `clipboard_send` is disabled
    When the local clipboard changes to text T
    Then no clipboard frame is sent to that peer

  Scenario: Inbound clipboard is applied locally
    Given a running daemon
    When an accepted peer sends a clipboard frame with text T
    Then T is applied to the local clipboard

  Scenario: Inbound clipboard is forwarded once to other peers
    Given a running daemon with a second eligible peer
    When an accepted peer sends a clipboard frame with text T
    Then the frame is forwarded once to the second peer
    And the originator is not echoed back to itself

  Scenario: Rebroadcast loops are stopped
    Given a clipboard frame just forwarded from originator O
    When the same frame content and originator return to the daemon
    Then it is not forwarded again

  Scenario: Clipboard frames respect the wire size limit
    Given a clipboard frame larger than 16 MiB
    When it is encoded or decoded
    Then it is rejected with a too-large error

  Scenario: Clipboard text must be UTF-8
    Given a clipboard payload with invalid UTF-8
    When it is decoded
    Then it is rejected with a UTF-8 error

Feature: Clipboard suppression

  Scenario: Suppressed frontmost app blocks local emission
    Given a suppression list containing the current frontmost application
    When the local clipboard changes to text T
    Then no clipboard frame is sent

  Scenario: Unsuppressed frontmost app allows local emission
    Given a suppression list without the current frontmost application
    When the local clipboard changes to text T
    Then a clipboard frame is sent to send-enabled peers

  Scenario: Suppressed inbound clipboard is still applied locally
    Given the current frontmost application is suppressed
    When an accepted peer sends a clipboard frame
    Then it is applied to the local clipboard

  Scenario: Suppression matching is case-insensitive by app identity
    Given a suppression entry with one casing of an app identity
    When the frontmost application is the same identity in different casing
    Then the entry matches

Feature: Transport and protocol

  Scenario: Hello handshake requires protocol magic
    Given a TCP connection that presents a Hello without the `CATHOP\0\0`
      magic
    When the peer connects
    Then the connection is refused

  Scenario: Peer without a matching magic is refused
    Given a TCP connection that never sends a valid Hello within the
      handshake window
    When the peer connects
    Then the connection is refused

  Scenario: Ping and Pong keep sessions alive
    Given an established session
    When a Ping is sent
    Then a Pong is returned

  Scenario: Fixed events have canonical wire lengths
    Given a fixed-size protocol event
    When it is decoded
    Then a truncated or overlong frame is rejected
    And a canonical frame decodes correctly

  Scenario: Pairing string length is bounded
    Given a pairing event whose variable string exceeds 1024 bytes
    When it is decoded
    Then it is rejected

Feature: IPC and CLI

  Scenario: CLI requires a running daemon
    Given no running daemon
    When I run `cathop peers`
    Then it fails
    And the error says the daemon is not running

  Scenario: CLI routes the answering event to the request
    Given a running daemon
    When I run `cathop peers`
    Then it returns only when a `Peers` event arrives

  Scenario: CLI ignores events for other requests
    Given an in-flight `Status` request
    When a `Peers` event arrives
    Then it is ignored
    And the request waits for its own `Status` event

  Scenario: CLI error event fails the in-flight request
    Given an in-flight CLI request
    When an `Error` event arrives
    Then the request fails with that daemon error

  Scenario: CLI times out without an answer
    Given a running daemon that never answers
    When I run a CLI command
    Then it fails with a timeout after the bounded wait

  Scenario: Global config override is accepted
    Given the global `--config PATH` argument
    When a CLI command runs
    Then it uses the config directory at PATH

Feature: Firewall

  Scenario: Firewall dry-run prints commands without running them
    Given a host with a supported firewall
    When I run `cathop firewall --dry-run`
    Then it prints the exact commands
    And runs nothing

  Scenario: Firewall remove reverses the add plan
    Given a firewall rule added for the listening port
    When I run `cathop firewall --remove`
    Then it removes the allow rule for that port

  Scenario: Unsupported firewall prints guidance
    Given a host with no supported firewall detected
    When I run `cathop firewall`
    Then it prints manual guidance for the listening port
    And exits without changing the firewall
