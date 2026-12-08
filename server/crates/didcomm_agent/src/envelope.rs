//! Authcrypt packing/unpacking shared by the agent and the test wallet.

use anyhow::{anyhow, bail, Result};
use didcomm::{Message, PackEncryptedOptions, UnpackOptions};

use crate::resolver::{Resolver, SecretStore};

pub const MEDIA_TYPE_ENCRYPTED: &str = "application/didcomm-encrypted+json";

/// Encrypts `msg` from `from` to `to` with authcrypt (sender authenticated).
pub async fn pack(msg: &Message, to: &str, from: &str, resolver: &Resolver, secrets: &SecretStore) -> Result<String> {
    pack_signed(msg, to, from, None, resolver, secrets).await
}

/// As [`pack`], and with `sign_by` (a DID or key id, e.g. a did:key) also
/// signs the message before encrypting it (sign-then-encrypt), so the
/// signature can be shown to third parties.
pub async fn pack_signed(msg: &Message, to: &str, from: &str, sign_by: Option<&str>, resolver: &Resolver, secrets: &SecretStore) -> Result<String> {
    let options = PackEncryptedOptions { forward: false, ..Default::default() };
    let (packed, _) = msg
        .pack_encrypted(to, Some(from), sign_by, resolver, secrets, &options)
        .await
        .map_err(|e| anyhow!("pack: {e}"))?;
    Ok(packed)
}

/// An unpacked, authenticated message.
pub struct Received {
    pub message: Message,
    /// Sender DID (authenticated by authcrypt).
    pub from: String,
    /// Our DID the message was encrypted to.
    pub to: String,
    /// Key id that signed the message (sign-then-encrypt), if it was signed.
    /// The didcomm crate has verified the signature.
    pub signed_by: Option<String>,
}

/// Decrypts `packed` and requires authcrypt: the message's `from` must be
/// the DID whose key encrypted it. Anonymous or plaintext messages are
/// refused.
pub async fn unpack(packed: &str, resolver: &Resolver, secrets: &SecretStore) -> Result<Received> {
    let (message, meta) = Message::unpack(packed, resolver, secrets, &UnpackOptions::default()).await.map_err(|e| anyhow!("unpack: {e}"))?;
    if !meta.encrypted || !meta.authenticated || meta.anonymous_sender {
        bail!("only authcrypt messages are accepted");
    }
    let from = message.from.clone().ok_or_else(|| anyhow!("message has no `from`"))?;
    let sender_kid = meta.encrypted_from_kid.ok_or_else(|| anyhow!("no sender key"))?;
    if !sender_kid.starts_with(&format!("{from}#")) {
        bail!("`from` {from} does not match the encrypting key {sender_kid}");
    }
    let to_kid = meta.encrypted_to_kids.and_then(|k| k.into_iter().next()).ok_or_else(|| anyhow!("no recipient key"))?;
    let to = to_kid.split_once('#').map_or(to_kid.as_str(), |(d, _)| d).to_string();
    let signed_by = if meta.non_repudiation { meta.sign_from } else { None };
    Ok(Received { message, from, to, signed_by })
}
