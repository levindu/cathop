use std::{env, fs, io, path::PathBuf};

use clap::Args;
use serde::Deserialize;
use shadow_rs::shadow;
use thiserror::Error;

use cathop_ipc::DEFAULT_PORT;

shadow!(build);

/// Local build's 8-byte ASCII short commit hash, suitable for use
/// in the protocol `Hello` handshake.
pub fn local_commit() -> [u8; 8] {
    let bytes = build::SHORT_COMMIT.as_bytes();
    let mut out = [b'?'; 8];
    let n = bytes.len().min(8);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

const CONFIG_FILE_NAME: &str = "config.toml";
const STATE_FILE_NAME: &str = "state.json";
const CERT_FILE_NAME: &str = "cathop.pem";

#[derive(Debug, Args, Clone, Eq, PartialEq)]
pub struct FirewallArgs {
    #[arg(long)]
    pub remove: bool,
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Error)]
pub enum StartupConfigError {
    #[error("failed to read {path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("failed to parse {path}: {source}")]
    Toml {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("port must be non-zero in {path}")]
    InvalidPort { path: PathBuf },
    #[error("could not determine config directory: `{0}`")]
    Var(#[from] env::VarError),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigToml {
    port: Option<u16>,
}

#[derive(Debug)]
pub struct StartupConfig {
    config_path: PathBuf,
    state_path: PathBuf,
    cert_path: PathBuf,
    port: u16,
}

impl StartupConfig {
    pub fn new(path_override: Option<PathBuf>) -> Result<Self, StartupConfigError> {
        let config_path = match path_override {
            Some(path) => path,
            None => default_config_path()?,
        };
        Self::from_path(config_path)
    }

    pub fn from_path(config_path: PathBuf) -> Result<Self, StartupConfigError> {
        let config_dir = config_path
            .parent()
            .expect("config path has a parent")
            .to_path_buf();
        fs::create_dir_all(&config_dir).map_err(|source| StartupConfigError::Io {
            path: config_dir.clone(),
            source,
        })?;
        if !config_path.exists() {
            fs::write(&config_path, "").map_err(|source| StartupConfigError::Io {
                path: config_path.clone(),
                source,
            })?;
        }
        let raw = fs::read_to_string(&config_path).map_err(|source| StartupConfigError::Io {
            path: config_path.clone(),
            source,
        })?;
        let parsed: ConfigToml =
            toml::from_str(&raw).map_err(|source| StartupConfigError::Toml {
                path: config_path.clone(),
                source,
            })?;
        if parsed.port == Some(0) {
            return Err(StartupConfigError::InvalidPort { path: config_path });
        }
        Ok(Self {
            state_path: config_dir.join(STATE_FILE_NAME),
            cert_path: config_dir.join(CERT_FILE_NAME),
            port: parsed.port.unwrap_or(DEFAULT_PORT),
            config_path,
        })
    }

    pub fn config_path(&self) -> &std::path::Path {
        &self.config_path
    }
    pub fn state_path(&self) -> PathBuf {
        self.state_path.clone()
    }
    pub fn cert_path(&self) -> PathBuf {
        self.cert_path.clone()
    }
    pub fn port(&self) -> u16 {
        self.port
    }
}

fn default_config_path() -> Result<PathBuf, StartupConfigError> {
    #[cfg(unix)]
    let base = env::var("XDG_CONFIG_HOME").unwrap_or(format!("{}/.config", env::var("HOME")?));
    #[cfg(not(unix))]
    let base = env::var("LOCALAPPDATA").unwrap_or(format!("{}/.config", env::var("USERPROFILE")?));
    Ok(PathBuf::from(base).join("cathop").join(CONFIG_FILE_NAME))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn temp_config(toml: &str) -> (TempDir, StartupConfig) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, toml).unwrap();
        let cfg = StartupConfig::from_path(path).unwrap();
        (dir, cfg)
    }

    #[test]
    fn empty_config_is_valid_and_uses_default_port() {
        let (_dir, cfg) = temp_config("");
        assert_eq!(cfg.port(), 4252);
    }

    #[test]
    fn explicit_port_is_read_once() {
        let (_dir, cfg) = temp_config("port = 5000\n");
        assert_eq!(cfg.port(), 5000);
    }

    #[test]
    fn unknown_fields_are_fatal() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "mdns_discovery = true\n").unwrap();
        assert!(StartupConfig::from_path(path.clone()).is_err());
        std::fs::write(&path, "clients = []\n").unwrap();
        assert!(StartupConfig::from_path(path).is_err());
    }

    #[test]
    fn malformed_config_is_fatal() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "port =").unwrap();
        assert!(StartupConfig::from_path(path).is_err());
    }
}
