use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;
use std::{fs::File, io::BufReader};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use sha2::{Digest, Sha256};
use thiserror::Error;

/// A self-signed certificate plus its PKCS#8 private key, PEM-encoded
/// and concatenated (certificate first, then key). This is exactly what
/// `rustls_pemfile::certs` / `pkcs8_private_keys` consume, so every
/// consumer (server acceptor, client connector, fingerprint) parses the
/// same blob.
pub type Certificate = Vec<u8>;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Rustls(#[from] rustls::Error),
    #[error("invalid certificate: {0}")]
    InvalidCert(String),
}

pub fn generate_fingerprint(cert: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(cert);
    let bytes = hash
        .finalize()
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>();
    bytes.join(":").to_lowercase()
}

/// Fingerprint of the first (leaf) certificate in a PEM blob.
pub fn certificate_fingerprint(cert: &Certificate) -> String {
    let leaf = rustls_pemfile::certs(&mut cert.as_slice())
        .next()
        .and_then(|c| c.ok())
        .expect("certificate missing");
    generate_fingerprint(leaf.as_ref())
}

pub fn load_certificate(path: &Path) -> Result<Certificate, Error> {
    let f = File::open(path)?;
    let mut reader = BufReader::new(f);
    let mut pem = String::new();
    reader.read_to_string(&mut pem)?;
    // Reject a file with no certificate section.
    let has_cert = rustls_pemfile::certs(&mut pem.as_bytes()).next().is_some();
    if !has_cert {
        return Err(Error::InvalidCert("no certificates found in PEM".into()));
    }
    Ok(pem.into_bytes())
}

pub(crate) fn load_or_generate_key_and_cert(path: &Path) -> Result<Certificate, Error> {
    if path.exists() && path.is_file() {
        load_certificate(path)
    } else {
        generate_key_and_cert(path)
    }
}

pub(crate) fn generate_key_and_cert(path: &Path) -> Result<Certificate, Error> {
    let key_pair = rcgen::generate_simple_self_signed(vec!["ignored".to_string()])
        .map_err(|e| Error::InvalidCert(e.to_string()))?;
    let cert_pem = key_pair.cert.pem();
    let key_pem = key_pair.key_pair.serialize_pem();
    let blob = format!("{cert_pem}\n{key_pem}").into_bytes();
    let parent = path.parent().expect("is a path");
    fs::create_dir_all(parent)?;
    let f = File::create(path)?;
    #[cfg(unix)]
    {
        let mut perm = f.metadata()?.permissions();
        perm.set_mode(0o400);
        f.set_permissions(perm)?;
    }
    let mut writer = BufWriter::new(f);
    writer.write_all(&blob)?;
    Ok(blob)
}
