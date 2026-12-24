//! The service's Ed25519 + X25519 keys, and did:key helpers.

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{pkcs8::DecodePrivateKey, SigningKey};
use owt_didcomm::{did, PublicKey, X25519KeyPair};
use rand_core::OsRng;

/// An Ed25519 signing key plus an X25519 key-agreement key.
pub struct KeyPair {
    pub ed25519: SigningKey,
    pub x25519: X25519KeyPair,
}

impl KeyPair {
    pub fn generate() -> Self {
        Self { ed25519: SigningKey::generate(&mut OsRng), x25519: X25519KeyPair::generate() }
    }

    /// From PKCS#8 PEM files (`openssl genpkey -algorithm ED25519 / X25519`).
    pub fn from_pems(ed25519_pem: &str, x25519_pem: &str) -> Result<Self> {
        let ed25519 = SigningKey::from_pkcs8_pem(ed25519_pem).map_err(|e| anyhow!("Ed25519 key: {e}"))?;
        Ok(Self { ed25519, x25519: x25519_from_pkcs8_pem(x25519_pem)? })
    }
}

/// An X25519 private key from PKCS#8 PEM. OpenSSL's encoding is 48 bytes:
/// a fixed 16-byte header followed by the 32-byte key.
fn x25519_from_pkcs8_pem(pem: &str) -> Result<X25519KeyPair> {
    const HEADER: [u8; 16] = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20];
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = STANDARD.decode(b64.trim()).context("X25519 key PEM")?;
    if der.len() != 48 || der[..16] != HEADER {
        bail!("not an X25519 PKCS#8 private key");
    }
    Ok(X25519KeyPair::from_secret(der[16..].try_into()?))
}

/// `did:key` for an Ed25519 public key (`did:key:z6Mk…`).
pub fn did_key(ed25519_public: &[u8; 32]) -> String {
    did::key::did_key(&PublicKey::Ed25519(*ed25519_public))
}

/// The key id did:key uses for its only verification method
/// (`did:key:z6Mk…#z6Mk…`).
pub fn did_key_kid(did: &str) -> Result<String> {
    let id = did.strip_prefix("did:key:").ok_or_else(|| anyhow!("not a did:key"))?;
    Ok(format!("{did}#{id}"))
}

/// The Ed25519 public key of a `did:key` (or one of its key ids).
pub fn did_key_ed25519(did_or_kid: &str) -> Result<[u8; 32]> {
    let did = did::did_of(did_or_kid);
    let id = did.strip_prefix("did:key:").ok_or_else(|| anyhow!("not a did:key: {did}"))?;
    match PublicKey::from_multibase(id)? {
        PublicKey::Ed25519(key) => Ok(key),
        _ => bail!("{did} is not an Ed25519 did:key"),
    }
}
