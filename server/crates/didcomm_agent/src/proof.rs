//! Message proofs (draft revision 3 of
//! `docs/protocols/cawg-didcomm-common-1.0.md`): a signature over a DIDComm
//! message, carried in a `proof` attachment.
//!
//! CAWG Sign-off's `consent`, `grant`, `acceptance` and `revoke` must be provable to third
//! parties and bound to the wallet's certificate key, which is a `did:key`,
//! not the connection's peer DID. DIDComm v2.1 requires a signed message's
//! signer to be its `from` and discourages signing inside authcrypt, so the
//! signature goes in an attachment instead ("the signature need not come
//! from the author of the message"). The message itself stays a plain
//! authcrypted DIDComm message.
//!
//! The attachment `{ "id": "proof", "data": { "json": <statement>, "jws": … } }`
//! holds a statement naming the message (its id, type, threads, addresses and
//! times) and the SHA-256 of its body and of every other attachment, and a
//! compact JWS with detached payload (`EdDSA`, `kid` = the did:key
//! verification method) over the statement's JCS.
//!
//! The requester signs its `request` in the same way, with its did:web key
//! and in an attachment of its own, `requester-proof`. Its `revoke` has a
//! `proof` by that did:web key.

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine as _};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use owt_didcomm::{
    did::{did_of, DidDoc},
    Attachment, Message, PublicKey,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::keys;

/// The attachment id.
pub const ATTACHMENT_ID: &str = "proof";
/// The attachment id of the requester's proof.
pub const REQUESTER_ATTACHMENT_ID: &str = "requester-proof";
/// The statement's `type`.
pub const STATEMENT_TYPE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/proof";
/// The draft revision the statement is of. No other is accepted.
pub const REVISION: u64 = 3;

/// Adds a proof by `key` (whose did:key signs) to `msg`. Its addresses and
/// times must already be set; they are part of what is signed.
pub fn attach(msg: &mut Message, key: &SigningKey) -> Result<()> {
    let kid = keys::did_key_kid(&keys::did_key(&key.verifying_key().to_bytes()))?;
    attach_as(msg, ATTACHMENT_ID, &kid, key)
}

/// Adds a `proof` by the requester's did:web key `kid` (for its `revoke`).
pub fn attach_web(msg: &mut Message, kid: &str, key: &SigningKey) -> Result<()> {
    attach_as(msg, ATTACHMENT_ID, kid, key)
}

/// Adds the requester's proof to a `request`: by `key`, which the
/// requester's did:web document lists as `kid` under `assertionMethod`.
pub fn attach_requester(msg: &mut Message, kid: &str, key: &SigningKey) -> Result<()> {
    attach_as(msg, REQUESTER_ATTACHMENT_ID, kid, key)
}

fn attach_as(msg: &mut Message, id: &str, kid: &str, key: &SigningKey) -> Result<()> {
    remove(msg, id);
    let statement = statement(msg, id)?;
    let header = B64URL.encode(json!({ "alg": "EdDSA", "kid": kid }).to_string());
    let input = format!("{header}.{}", B64URL.encode(jcs(&statement)?));
    let signature = B64URL.encode(key.sign(input.as_bytes()).to_bytes());
    let mut attachment = Attachment::json(id, statement);
    attachment.data["jws"] = json!(format!("{header}..{signature}"));
    msg.attachments.get_or_insert_with(Vec::new).push(attachment);
    Ok(())
}

/// Checks `msg`'s proof, if it has one, for a message whose authenticated
/// sender is `from`. Returns the did:key verification method that signed
/// it, `None` without a proof, and an error for a proof that doesn't hold.
pub fn verify(msg: &Message, from: &str) -> Result<Option<String>> {
    verify_as(msg, from, ATTACHMENT_ID, |kid| {
        // Exactly did:key:M#M: no bare DID, and no other fragment
        if keys::did_key_kid(kid.split('#').next().unwrap_or_default())? != kid {
            bail!("the proof's kid must be a did:key's verification method");
        }
        keys::did_key_ed25519(kid)
    })
}

/// Checks the requester's proof on a `request` whose authenticated sender is
/// `from`, against the document of the did:web it says it is. `None` without
/// a proof: then nothing shows who asks.
pub fn verify_requester(msg: &Message, from: &str, document: &DidDoc) -> Result<Option<String>> {
    let requester = msg.body.get("requester_did").and_then(Value::as_str).unwrap_or_default();
    verify_web(msg, from, REQUESTER_ATTACHMENT_ID, requester, document)
}

/// Checks the proof `id` by a key that `document`, of the did:web
/// `requester`, lists under `assertionMethod`.
pub fn verify_web(msg: &Message, from: &str, id: &str, requester: &str, document: &DidDoc) -> Result<Option<String>> {
    verify_as(msg, from, id, |kid| {
        if did_of(kid) != requester || document.id != requester {
            bail!("the proof is by {kid}, not {requester}");
        }
        match document.assertion_key(kid).map(|method| &method.key) {
            Some(PublicKey::Ed25519(key)) => Ok(*key),
            _ => bail!("{requester} lists no such Ed25519 key"),
        }
    })
}

fn verify_as(msg: &Message, from: &str, id: &str, key_of: impl Fn(&str) -> Result<[u8; 32]>) -> Result<Option<String>> {
    let Some(attachment) = msg.attachment(id) else {
        return Ok(None);
    };
    let (Some(claimed), Some(jws)) = (attachment.data.get("json"), attachment.data.get("jws").and_then(Value::as_str)) else {
        bail!("the proof attachment needs `json` and `jws`");
    };
    if msg.from.as_deref() != Some(from) {
        bail!("the proof is for a message from {:?}, not {from}", msg.from);
    }
    if *claimed != statement(msg, id)? {
        bail!("the proof doesn't match this message");
    }
    let (header, rest) = jws.split_once('.').ok_or_else(|| anyhow!("malformed JWS"))?;
    let signature = rest.strip_prefix('.').ok_or_else(|| anyhow!("the JWS payload must be detached"))?;
    let header_json: Value = serde_json::from_slice(&B64URL.decode(header).context("JWS header")?).context("JWS header")?;
    if header_json["alg"] != "EdDSA" || header_json.get("crit").is_some() {
        bail!("the proof must be EdDSA");
    }
    let kid = header_json["kid"].as_str().ok_or_else(|| anyhow!("the proof names no key"))?;
    let key = VerifyingKey::from_bytes(&key_of(kid)?).context("the proof's key")?;
    let signature = Signature::from_slice(&B64URL.decode(signature).context("JWS signature")?).context("JWS signature")?;
    let input = format!("{header}.{}", B64URL.encode(jcs(claimed)?));
    key.verify(input.as_bytes(), &signature).map_err(|_| anyhow!("the proof's signature doesn't verify"))?;
    Ok(Some(kid.to_string()))
}

fn remove(msg: &mut Message, id: &str) {
    if let Some(list) = msg.attachments.as_mut() {
        list.retain(|a| a.id.as_deref() != Some(id));
    }
}

/// What the proof `proof_id` signs: the message's addressing, threads and
/// times, and digests of its body and of every other attachment.
fn statement(msg: &Message, proof_id: &str) -> Result<Value> {
    let mut attachments = Map::new();
    let mut proofs = 0;
    for a in msg.attachments.iter().flatten() {
        let id = a.id.clone().ok_or_else(|| anyhow!("an attachment has no id"))?;
        if id == proof_id {
            proofs += 1;
        } else if attachments.insert(id.clone(), json!(digest(&a.data)?)).is_some() {
            bail!("several attachments are called `{id}`");
        }
    }
    if proofs > 1 {
        bail!("the message has several `{proof_id}` attachments");
    }
    let (Some(from), Some([to]), Some(created), Some(expires)) = (&msg.from, msg.to.as_deref(), msg.created_time, msg.expires_time) else {
        bail!("a message with a proof needs `from`, one `to`, `created_time` and `expires_time`");
    };
    let mut message = json!({ "id": msg.id, "type": msg.type_, "from": from, "to": [to], "created_time": created, "expires_time": expires });
    // Present exactly when the message has them, never null
    for (name, value) in [("thid", &msg.thid), ("pthid", &msg.pthid)] {
        if let Some(value) = value {
            message[name] = json!(value);
        }
    }
    Ok(json!({
        "type": STATEMENT_TYPE,
        "revision": REVISION,
        "message": message,
        "body_sha256": digest(&msg.body)?,
        "attachments_sha256": attachments,
    }))
}

pub(crate) fn digest(v: &Value) -> Result<String> {
    Ok(B64URL.encode(Sha256::digest(jcs(v)?)))
}

pub(crate) fn jcs(v: &Value) -> Result<Vec<u8>> {
    serde_json_canonicalizer::to_vec(v).map_err(|e| anyhow!("JCS: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    const FROM: &str = "did:peer:2.Ez6LSwallet";

    fn signed(key: &SigningKey) -> Message {
        let mut msg = Message::new("https://cawg.io/protocols/cawg-signoff/1.0/consent", json!({ "challenge": "abc" }))
            .thid("t1")
            .expires_time(owt_didcomm::message::now_seconds() + 60)
            .attach(Attachment::json("x5c", json!(["b64cert"])));
        msg.from = Some(FROM.into());
        msg.to = Some(vec!["did:peer:2.Ez6LSserver".into()]);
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
        let mut msg = Message::new("t", json!({}));
        msg.from = Some(FROM.into());
        assert_eq!(verify(&msg, FROM).unwrap(), None);
    }

    #[test]
    fn any_change_breaks_the_proof() {
        let key = SigningKey::generate(&mut OsRng);
        let mut body = signed(&key);
        body.body["challenge"] = json!("abd");
        assert!(verify(&body, FROM).is_err());

        let mut attachment = signed(&key);
        attachment.attachments.as_mut().unwrap()[0] = Attachment::json("x5c", json!(["other"]));
        assert!(verify(&attachment, FROM).is_err());

        let mut thread = signed(&key);
        thread.thid = Some("t2".into());
        assert!(verify(&thread, FROM).is_err());

        // Times and a parent thread are signed too.
        let changes: [fn(&mut Message); 4] = [
            |m| m.created_time = m.created_time.map(|t| t + 1),
            |m| m.expires_time = m.expires_time.map(|t| t + 1),
            |m| m.expires_time = None,
            |m| m.pthid = Some("p1".into()),
        ];
        for change in changes {
            let mut changed = signed(&key);
            change(&mut changed);
            assert!(verify(&changed, FROM).is_err());
        }

        // An attachment that comes twice.
        let mut twice = signed(&key);
        let again = twice.attachments.as_ref().unwrap()[0].clone();
        twice.attachments.as_mut().unwrap().push(again);
        assert!(verify(&twice, FROM).is_err());

        // Replayed by another connection.
        let replayed = signed(&key);
        assert!(verify(&replayed, "did:peer:2.Ez6LSother").is_err());
    }

    #[test]
    fn a_requester_proves_its_did_web() {
        let (key, other) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
        let web = |did: &str, key: &SigningKey| owt_didcomm::did::web::WebDid {
            did: did.into(),
            authentication: PublicKey::Ed25519(key.verifying_key().to_bytes()),
            key_agreement: owt_didcomm::X25519KeyPair::generate().public(),
            endpoints: vec![],
        };
        let requester = web("did:web:requester.example", &key);
        let document = |web: &owt_didcomm::did::web::WebDid| DidDoc::from_json(&web.did, &web.document()).unwrap();
        let request = |key: &SigningKey, kid: &str| {
            let mut msg = Message::new("https://cawg.io/protocols/cawg-signoff/1.0/request", json!({ "requester_did": "did:web:requester.example" }))
                .expires_time(owt_didcomm::message::now_seconds() + 60)
                .attach(Attachment::json("consent", json!({ "a": 1 })));
            msg.from = Some(FROM.into());
            msg.to = Some(vec!["did:peer:2.Ez6LSwallet2".into()]);
            attach_requester(&mut msg, kid, key).unwrap();
            msg
        };
        let kid = requester.authentication_kid();
        let good = request(&key, &kid);
        assert_eq!(verify_requester(&good, FROM, &document(&requester)).unwrap(), Some(kid.clone()));
        assert_eq!(verify(&good, FROM).unwrap(), None, "it is not a `proof`");

        // Somebody else's key, and somebody else's DID
        assert!(verify_requester(&request(&other, &kid), FROM, &document(&requester)).is_err());
        let fake = web("did:web:fake.example", &other);
        assert!(verify_requester(&request(&other, &fake.authentication_kid()), FROM, &document(&fake)).is_err());
        // Passed on to another wallet, or by another sender
        let mut passed_on = good.clone();
        passed_on.to = Some(vec!["did:peer:2.Ez6LSvictim".into()]);
        assert!(verify_requester(&passed_on, FROM, &document(&requester)).is_err());
        assert!(verify_requester(&good, "did:peer:2.Ez6LSfake", &document(&requester)).is_err());
        // Without one
        let mut without = good;
        remove(&mut without, REQUESTER_ATTACHMENT_ID);
        assert_eq!(verify_requester(&without, FROM, &document(&requester)).unwrap(), None);
    }

    /// The protocol's own test vectors: the same statements, and proofs that verify.
    #[test]
    fn the_proofs_of_the_protocols_vectors() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/protocols/revision-3-vectors");
        let trust: Value = serde_json::from_slice(&std::fs::read(dir.join("trust.json")).unwrap()).unwrap();
        let requester = DidDoc::from_json("did:web:example.org", &trust["requester"]).unwrap();
        let (mut wallets, mut requesters) = (0, 0);
        for name in ["direct-preview", "direct-consent", "remote", "delegated", "revoke"] {
            let vector: Value = serde_json::from_slice(&std::fs::read(dir.join(format!("{name}.json"))).unwrap()).unwrap();
            for message in vector["messages"].as_array().unwrap() {
                let msg: Message = serde_json::from_value(message.clone()).unwrap();
                let from = msg.from.clone().unwrap();
                if msg.attachment(REQUESTER_ATTACHMENT_ID).is_some() {
                    verify_requester(&msg, &from, &requester).unwrap_or_else(|e| panic!("{name} {}: {e:#}", msg.type_));
                    requesters += 1;
                }
                if msg.attachment(ATTACHMENT_ID).is_some() {
                    verify(&msg, &from).unwrap_or_else(|e| panic!("{name} {}: {e:#}", msg.type_));
                    wallets += 1;
                }
            }
        }
        assert!(wallets >= 6 && requesters >= 5, "{wallets} {requesters}");
    }

    #[test]
    fn a_swapped_kid_fails() {
        let (key, other) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
        let mut msg = signed(&key);
        let data = &mut msg.attachments.as_mut().unwrap()[1].data;
        let jws = data["jws"].as_str().unwrap().to_string();
        let other_kid = keys::did_key_kid(&keys::did_key(&other.verifying_key().to_bytes())).unwrap();
        let header = B64URL.encode(json!({ "alg": "EdDSA", "kid": other_kid }).to_string());
        data["jws"] = json!(format!("{header}{}", &jws[jws.find('.').unwrap()..]));
        assert!(verify(&msg, FROM).is_err());
    }
}
