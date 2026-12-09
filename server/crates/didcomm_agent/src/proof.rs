//! Message proofs: a `did:key` signature over a DIDComm message, carried in
//! a `proof` attachment.
//!
//! CAWG Sign-off's `consent`, `grant` and `revoke` must be provable to third
//! parties and bound to the wallet's certificate key, which is a `did:key`,
//! not the connection's peer DID. DIDComm v2.1 requires a signed message's
//! signer to be its `from` and discourages signing inside authcrypt, so the
//! signature goes in an attachment instead ("the signature need not come
//! from the author of the message"). The message itself stays a plain
//! authcrypted DIDComm message.
//!
//! The attachment `{ "id": "proof", "data": { "json": <statement>, "jws": … } }`
//! holds a statement naming the message (`id`, `type`, `thid`, `from`, `to`)
//! and the SHA-256 of its body and of every other attachment, and a compact
//! JWS with detached payload (`EdDSA`, `kid` = the did:key verification
//! method) over the statement's JCS.

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use didcomm::{Attachment, AttachmentData, JsonAttachmentData, Message};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::keys;

/// The attachment id.
pub const ATTACHMENT_ID: &str = "proof";
/// The statement's `type`.
pub const STATEMENT_TYPE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/proof";

/// Adds a proof by `key` (whose did:key signs) to `msg`. `from` and `to`
/// must already be set; they are part of what is signed.
pub fn attach(msg: &mut Message, key: &SigningKey) -> Result<()> {
    if msg.from.is_none() || msg.to.is_none() {
        bail!("set `from` and `to` before adding a proof");
    }
    remove(msg);
    let statement = statement(msg)?;
    let kid = keys::did_key_kid(&keys::did_key(&key.verifying_key().to_bytes()))?;
    let header = B64URL.encode(json!({ "alg": "EdDSA", "kid": kid }).to_string());
    let input = format!("{header}.{}", B64URL.encode(jcs(&statement)?));
    let signature = B64URL.encode(key.sign(input.as_bytes()).to_bytes());
    let attachment = Attachment {
        id: Some(ATTACHMENT_ID.into()),
        media_type: Some("application/json".into()),
        data: AttachmentData::Json { value: JsonAttachmentData { json: statement, jws: Some(format!("{header}..{signature}")) } },
        description: Some("did:key signature over this message".into()),
        filename: None,
        format: None,
        lastmod_time: None,
        byte_count: None,
    };
    msg.attachments.get_or_insert_with(Vec::new).push(attachment);
    Ok(())
}

/// Checks `msg`'s proof, if it has one, for a message whose authenticated
/// sender is `from`. Returns the did:key verification method that signed
/// it, `None` without a proof, and an error for a proof that doesn't hold.
pub fn verify(msg: &Message, from: &str) -> Result<Option<String>> {
    let Some(attachment) = msg.attachments.iter().flatten().find(|a| a.id.as_deref() == Some(ATTACHMENT_ID)) else {
        return Ok(None);
    };
    let AttachmentData::Json { value: JsonAttachmentData { json: claimed, jws: Some(jws) } } = &attachment.data else {
        bail!("the proof attachment needs `json` and `jws`");
    };
    if msg.from.as_deref() != Some(from) {
        bail!("the proof is for a message from {:?}, not {from}", msg.from);
    }
    let mut unsigned = msg.clone();
    remove(&mut unsigned);
    if *claimed != statement(&unsigned)? {
        bail!("the proof doesn't match this message");
    }
    let (header, rest) = jws.split_once('.').ok_or_else(|| anyhow!("malformed JWS"))?;
    let signature = rest.strip_prefix('.').ok_or_else(|| anyhow!("the JWS payload must be detached"))?;
    let header_json: Value = serde_json::from_slice(&B64URL.decode(header).context("JWS header")?).context("JWS header")?;
    if header_json["alg"] != "EdDSA" {
        bail!("the proof must be EdDSA");
    }
    let kid = header_json["kid"].as_str().filter(|k| k.starts_with("did:key:")).ok_or_else(|| anyhow!("the proof's kid must be a did:key"))?;
    let key = VerifyingKey::from_bytes(&keys::did_key_ed25519(kid)?).context("did:key")?;
    let signature = Signature::from_slice(&B64URL.decode(signature).context("JWS signature")?).context("JWS signature")?;
    let input = format!("{header}.{}", B64URL.encode(jcs(claimed)?));
    key.verify(input.as_bytes(), &signature).map_err(|_| anyhow!("the proof's signature doesn't verify"))?;
    Ok(Some(kid.to_string()))
}

fn remove(msg: &mut Message) {
    if let Some(list) = msg.attachments.as_mut() {
        list.retain(|a| a.id.as_deref() != Some(ATTACHMENT_ID));
    }
}

/// What a proof signs: the message's addressing and threading, and digests
/// of its body and attachments.
fn statement(msg: &Message) -> Result<Value> {
    let mut attachments = Map::new();
    for (n, a) in msg.attachments.iter().flatten().enumerate() {
        let id = a.id.clone().unwrap_or_else(|| format!("#{n}"));
        attachments.insert(id, json!(digest(&serde_json::to_value(&a.data)?)?));
    }
    Ok(json!({
        "type": STATEMENT_TYPE,
        "message": { "id": msg.id, "type": msg.type_, "thid": msg.thid, "from": msg.from, "to": msg.to },
        "body_sha256": digest(&msg.body)?,
        "attachments_sha256": attachments,
    }))
}

fn digest(v: &Value) -> Result<String> {
    Ok(B64URL.encode(Sha256::digest(jcs(v)?)))
}

fn jcs(v: &Value) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(v).map_err(|e| anyhow!("JCS: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    const FROM: &str = "did:peer:2.Ez6LSwallet";

    fn signed(key: &SigningKey) -> Message {
        let mut msg = Message::build("m1".into(), "https://cawg.io/protocols/cawg-signoff/1.0/consent".into(), json!({ "challenge": "abc" }))
            .thid("t1".into())
            .from(FROM.into())
            .to("did:peer:2.Ez6LSserver".into())
            .attachment(Attachment::json(json!(["b64cert"])).id("x5c".into()).finalize())
            .finalize();
        attach(&mut msg, key).unwrap();
        msg
    }

    #[test]
    fn a_proof_verifies_and_names_the_did_key() {
        let key = SigningKey::generate(&mut OsRng);
        let msg = signed(&key);
        let kid = verify(&msg, FROM).unwrap().unwrap();
        assert_eq!(kid, keys::did_key_kid(&keys::did_key(&key.verifying_key().to_bytes())).unwrap());
        // It survives the wire.
        let round: Message = serde_json::from_str(&serde_json::to_string(&msg).unwrap()).unwrap();
        assert_eq!(verify(&round, FROM).unwrap(), Some(kid));
    }

    #[test]
    fn no_proof_is_none() {
        let msg = Message::build("m".into(), "t".into(), json!({})).from(FROM.into()).finalize();
        assert_eq!(verify(&msg, FROM).unwrap(), None);
    }

    #[test]
    fn any_change_breaks_the_proof() {
        let key = SigningKey::generate(&mut OsRng);
        let mut body = signed(&key);
        body.body["challenge"] = json!("abd");
        assert!(verify(&body, FROM).is_err());

        let mut attachment = signed(&key);
        attachment.attachments.as_mut().unwrap()[0] = Attachment::json(json!(["other"])).id("x5c".into()).finalize();
        assert!(verify(&attachment, FROM).is_err());

        let mut thread = signed(&key);
        thread.thid = Some("t2".into());
        assert!(verify(&thread, FROM).is_err());

        // Replayed by another connection.
        let replayed = signed(&key);
        assert!(verify(&replayed, "did:peer:2.Ez6LSother").is_err());
    }

    #[test]
    fn a_swapped_kid_fails() {
        let (key, other) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
        let mut msg = signed(&key);
        let AttachmentData::Json { value } = &mut msg.attachments.as_mut().unwrap()[1].data else { panic!() };
        let jws = value.jws.clone().unwrap();
        let other_kid = keys::did_key_kid(&keys::did_key(&other.verifying_key().to_bytes())).unwrap();
        let header = B64URL.encode(json!({ "alg": "EdDSA", "kid": other_kid }).to_string());
        value.jws = Some(format!("{header}{}", &jws[jws.find('.').unwrap()..]));
        assert!(verify(&msg, FROM).is_err());
    }
}
