use std::{path::PathBuf, time::Duration};

use cathop_ipc::{FrontendEvent, FrontendRequest, connect_async};
use clap::{Parser, Subcommand};
use futures::StreamExt;
use thiserror::Error;

use crate::config::StartupConfigError;

#[derive(Debug, Error)]
pub enum CliError {
    #[error("could not connect to daemon: `{0}` - is it running?")]
    ServiceNotRunning(#[from] cathop_ipc::ConnectionError),
    #[error("daemon error: `{0}`")]
    Daemon(String),
    #[error("ipc error: `{0}`")]
    Ipc(String),
    #[error("config error: `{0}`")]
    Config(#[from] StartupConfigError),
    #[error("timed out waiting for response")]
    Timeout,
}

#[derive(Debug, Parser)]
#[command(name = "cathop", version, about = "Headless encrypted clipboard sync")]
pub struct Cli {
    /// Path to config.toml
    #[arg(short, long, global = true)]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<TopCommand>,
}

#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum TopCommand {
    /// Run the clipboard daemon (default)
    Daemon,
    /// Print a one-shot six-digit pairing code
    Invite {
        /// Advertise this HOST (or HOST:PORT) instead of the
        /// auto-detected LAN address
        #[arg(long)]
        host: Option<String>,
    },
    /// Pair with a host using a six-digit code
    Pair { endpoint: String, code: String },
    /// List saved peers
    Peers,
    /// Remove a local peer
    Unpair { id: String },
    /// Show daemon and peer status
    Status,
    /// Firewall helper
    Firewall(crate::config::FirewallArgs),
}

impl TopCommand {
    pub fn parse_from(args: &[&str]) -> Result<Self, clap::Error> {
        Ok(Cli::try_parse_from(args)?
            .command
            .unwrap_or(TopCommand::Daemon))
    }
}

pub async fn run(command: TopCommand, config_override: Option<PathBuf>) -> Result<(), CliError> {
    match command {
        TopCommand::Daemon | TopCommand::Firewall(_) => unreachable!("handled by main"),
        TopCommand::Invite { .. }
        | TopCommand::Pair { .. }
        | TopCommand::Peers
        | TopCommand::Unpair { .. }
        | TopCommand::Status => execute(command, config_override).await,
    }
}

async fn execute(command: TopCommand, config_override: Option<PathBuf>) -> Result<(), CliError> {
    crate::config::StartupConfig::new(config_override)?;
    let (mut rx, mut tx) = connect_async(Some(Duration::from_secs(2))).await?;
    let request = match &command {
        TopCommand::Invite { host } => FrontendRequest::Invite { host: host.clone() },
        TopCommand::Pair { endpoint, code } => FrontendRequest::Pair {
            endpoint: endpoint.clone(),
            code: code.clone(),
        },
        TopCommand::Peers => FrontendRequest::Peers,
        TopCommand::Unpair { id } => FrontendRequest::Unpair { id: id.clone() },
        TopCommand::Status => FrontendRequest::Status,
        _ => unreachable!(),
    };
    tx.request(request)
        .await
        .map_err(|e| CliError::Ipc(e.to_string()))?;
    let deadline = tokio::time::sleep(Duration::from_secs(15));
    tokio::pin!(deadline);
    loop {
        let event = tokio::select! {
            _ = &mut deadline => return Err(CliError::Timeout),
            event = rx.next() => {
                let Some(event) = event else { return Err(CliError::Timeout) };
                event.map_err(|e| CliError::Ipc(e.to_string()))?
            }
        };
        // The daemon broadcasts to every connected client, so ignore
        // events that answer somebody else's request.
        match respond(&command, event) {
            Some(result) => return result,
            None => continue,
        }
    }
}

/// Renders the event that answers `command`, or `None` when the event
/// belongs to a different request.
fn respond(command: &TopCommand, event: FrontendEvent) -> Option<Result<(), CliError>> {
    let relevant = match event {
        FrontendEvent::Invited { .. } => matches!(command, TopCommand::Invite { .. }),
        FrontendEvent::PeerAdded { .. } => matches!(command, TopCommand::Pair { .. }),
        FrontendEvent::PeerRemoved { .. } => matches!(command, TopCommand::Unpair { .. }),
        FrontendEvent::Peers(_) => matches!(command, TopCommand::Peers),
        FrontendEvent::Status { .. } => matches!(command, TopCommand::Status),
        // An error always answers the request that is in flight.
        FrontendEvent::Error(_) => true,
        _ => false,
    };
    if !relevant {
        return None;
    }
    Some(print_event(event))
}

fn print_event(event: FrontendEvent) -> Result<(), CliError> {
    match event {
        FrontendEvent::Invited {
            command,
            code,
            host_fingerprint,
            expires_in_secs,
        } => {
            println!("{command}");
            println!(
                "code {code} expires in {} minutes; host fingerprint {host_fingerprint}",
                expires_in_secs / 60
            );
            Ok(())
        }
        FrontendEvent::PeerAdded { peer } => {
            println!("paired {} (host fingerprint {})", peer.id, peer.fingerprint);
            Ok(())
        }
        FrontendEvent::PeerRemoved { id } => {
            println!("unpaired {id}");
            Ok(())
        }
        FrontendEvent::Peers(peers) => {
            if peers.is_empty() {
                println!("no peers");
            }
            for p in peers {
                println!(
                    "{}\t{}\tclipboard-send: {}",
                    p.id, p.fingerprint, p.clipboard_send
                );
            }
            Ok(())
        }
        FrontendEvent::Status { fingerprint, peers } => {
            println!("fingerprint: {fingerprint}");
            if peers.is_empty() {
                println!("no peers");
            }
            for p in peers {
                let state = if p.connected {
                    "connected"
                } else {
                    "disconnected"
                };
                println!("{}\t{}\t{state}", p.id, p.fingerprint);
            }
            Ok(())
        }
        FrontendEvent::Error(message) => Err(CliError::Daemon(message)),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_exact_command_surface() {
        assert_eq!(
            TopCommand::parse_from(&["cathop", "daemon"]).unwrap(),
            TopCommand::Daemon
        );
        assert_eq!(
            TopCommand::parse_from(&["cathop", "invite"]).unwrap(),
            TopCommand::Invite { host: None }
        );
        assert_eq!(
            TopCommand::parse_from(&["cathop", "invite", "--host", "192.168.1.5"]).unwrap(),
            TopCommand::Invite {
                host: Some("192.168.1.5".into())
            }
        );
        assert_eq!(
            TopCommand::parse_from(&["cathop", "invite", "--host", "192.168.1.5:9000"]).unwrap(),
            TopCommand::Invite {
                host: Some("192.168.1.5:9000".into())
            }
        );
        assert_eq!(
            TopCommand::parse_from(&["cathop", "pair", "desktop:4252", "000123"]).unwrap(),
            TopCommand::Pair {
                endpoint: "desktop:4252".into(),
                code: "000123".into()
            }
        );
        assert_eq!(
            TopCommand::parse_from(&["cathop", "peers"]).unwrap(),
            TopCommand::Peers
        );
        assert_eq!(
            TopCommand::parse_from(&["cathop", "unpair", "desktop:4252"]).unwrap(),
            TopCommand::Unpair {
                id: "desktop:4252".into()
            }
        );
        assert_eq!(
            TopCommand::parse_from(&["cathop", "status"]).unwrap(),
            TopCommand::Status
        );
    }

    #[test]
    fn old_client_commands_are_rejected() {
        assert!(TopCommand::parse_from(&["cathop", "cli", "add-client"]).is_err());
        assert!(TopCommand::parse_from(&["cathop", "authorize-key", "a", "b"]).is_err());
    }

    #[test]
    fn respond_ignores_events_for_other_commands() {
        // The daemon broadcasts to every client, so a `Status` answer
        // must not satisfy an in-flight `Peers` request (and vice versa).
        let peers = FrontendEvent::Peers(vec![]);
        assert!(respond(&TopCommand::Status, peers).is_none());

        let status = || FrontendEvent::Status {
            fingerprint: "f".into(),
            peers: vec![],
        };
        assert!(respond(&TopCommand::Peers, status()).is_none());
        assert!(respond(&TopCommand::Status, status()).is_some());
        assert!(respond(&TopCommand::Peers, FrontendEvent::Peers(vec![])).is_some());

        // Errors always answer whichever request is in flight.
        assert!(
            respond(
                &TopCommand::Invite { host: None },
                FrontendEvent::Error("x".into())
            )
            .is_some()
        );
    }

    #[test]
    fn global_config_override_is_accepted() {
        assert_eq!(
            TopCommand::parse_from(&["cathop", "--config", "/tmp/c", "status"]).unwrap(),
            TopCommand::Status
        );
    }
}
