//! The status authority (`docs/protocols/cawg-didcomm-common-1.0.md`): a
//! did:web of its own that signs did-com-o-tron's status lists, and how to
//! read a list that one signed.
//!
//! A credential names it in `credentialStatus.statusListIssuer`, so that a
//! list counts only if that DID signed it, wherever it was fetched from. It
//! is on the service's host, with a path, and shares no key with the
//! service: a status key can't sign requests, nor the other way around.

use anyhow::{anyhow, bail, ensure, Context as _, Result};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use owt_didcomm::{
    did::{web::did_web_of, DidDoc},
    PublicKey,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::proof::jcs;

const CRYPTOSUITE: &str = "eddsa-jcs-2022";
/// How long a list without `validUntil` is fresh.
const MAX_AGE_HOURS: i64 = 24;

/// The DID that signs the status lists, and its key.
pub struct StatusAuthority {
    pub did: String,
    /// Where lists are, by their ids: `https`, as a did:web's host always is.
    base: String,
    key: SigningKey,
}

impl StatusAuthority {
    /// The authority `<service DID>:status` of the service at `origin`,
    /// which publishes its document at `<origin>/status/did.json`.
    pub fn new(origin: &str, key: SigningKey, service_key: &SigningKey) -> Result<Self> {
        ensure!(key.verifying_key() != service_key.verifying_key(), "the status lists need a key of their own, not the service's");
        let origin = origin.trim_end_matches('/');
        let host = origin.split_once("://").map_or(origin, |(_, host)| host);
        Ok(Self { did: format!("{}:status", did_web_of(origin)), base: format!("https://{host}/status"), key })
    }

    /// The URL (and id) of the list `name`.
    pub fn list_url(&self, name: &str) -> String {
        format!("{}/{name}", self.base)
    }

    fn kid(&self) -> String {
        format!("{}#key-1", self.did)
    }

    /// The document to publish.
    pub fn document(&self) -> Value {
        let key = PublicKey::Ed25519(self.key.verifying_key().to_bytes()).to_multibase();
        json!({
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/suites/ed25519-2020/v1"],
            "id": self.did,
            "verificationMethod": [{ "id": self.kid(), "type": "Ed25519VerificationKey2020", "controller": self.did, "publicKeyMultibase": key }],
            "assertionMethod": [self.kid()],
        })
    }

    /// The Bitstring Status List credential `name`, with the bits `revoked` set.
    pub fn list(&self, name: &str, revoked: &[usize]) -> Result<Value> {
        let mut list = cawg_consent_test::build_status_list(&self.list_url(name), &self.did, revoked)?;
        let mut proof = json!({
            "@context": list["@context"],
            "type": "DataIntegrityProof",
            "cryptosuite": CRYPTOSUITE,
            "created": cawg_consent_test::now(),
            "verificationMethod": self.kid(),
            "proofPurpose": "assertionMethod",
        });
        let signature = self.key.sign(&hash_data(&list, &proof)?);
        proof["proofValue"] = json!(format!("z{}", bs58::encode(signature.to_bytes()).into_string()));
        list["proof"] = json!([proof]);
        Ok(list)
    }
}

/// What an `eddsa-jcs-2022` proof signs.
fn hash_data(document: &Value, proof: &Value) -> Result<Vec<u8>> {
    let mut config = proof.as_object().context("the proof is not an object")?.clone();
    config.remove("proofValue");
    config.insert("@context".into(), document["@context"].clone());
    let mut out = Sha256::digest(jcs(&Value::Object(config))?).to_vec();
    out.extend_from_slice(&Sha256::digest(jcs(&cawg_consent_test::unsecured(document)?)?));
    Ok(out)
}

/// Whether `entry` (a `credentialStatus`) is set in `list`. An error is
/// *unknown*: the list is not the entry's, or not by the authority that the
/// entry names, whose current DID document is `document`.
pub fn is_set(entry: &Value, list: &Value, document: &Value) -> Result<bool> {
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let issuer = text(&entry["statusListIssuer"]);
    ensure!(!issuer.is_empty(), "the credential doesn't say who signs its status list");
    ensure!(list["issuer"] == issuer.as_str(), "the list is by {}, not {issuer}", list["issuer"]);
    ensure!(list["id"].is_string() && list["id"] == entry["statusListCredential"], "the list is not the credential's");
    let subject = &list["credentialSubject"];
    ensure!(
        list["type"].as_array().is_some_and(|t| t.iter().any(|t| t == "BitstringStatusListCredential"))
            && subject["type"] == "BitstringStatusList"
            && subject["statusPurpose"] == "revocation",
        "not a revocation status list"
    );
    let time = |v: &Value| chrono::DateTime::parse_from_rfc3339(v.as_str().unwrap_or_default());
    let from = time(&list["validFrom"]).context("validFrom")?;
    let until = match &list["validUntil"] {
        Value::Null => from + chrono::Duration::hours(MAX_AGE_HOURS),
        until => time(until).context("validUntil")?,
    };
    let now = chrono::Utc::now();
    ensure!(from <= now + chrono::Duration::seconds(60) && now < until, "the list is stale");

    let proofs = match &list["proof"] {
        Value::Array(proofs) => proofs.as_slice(),
        proof => std::slice::from_ref(proof),
    };
    let [proof] = proofs else { bail!("the list needs one proof") };
    ensure!(
        proof["type"] == "DataIntegrityProof" && proof["cryptosuite"] == CRYPTOSUITE && proof["proofPurpose"] == "assertionMethod",
        "the list's proof is of another kind"
    );
    ensure!(proof.get("@context").is_none_or(|c| *c == list["@context"]), "the proof has another @context");
    ensure!(document["id"] == issuer.as_str(), "the DID document is not {issuer}'s");
    let kid = text(&proof["verificationMethod"]);
    ensure!(kid.starts_with(&format!("{issuer}#")), "the proof is not by {issuer}");
    let document = DidDoc::from_json(&issuer, document)?;
    let method = document.assertion_key(&kid).ok_or_else(|| anyhow!("{issuer} doesn't list {kid} under assertionMethod"))?;
    let PublicKey::Ed25519(key) = method.key else { bail!("{kid} is not an Ed25519 key") };
    let signature = proof["proofValue"].as_str().and_then(|v| v.strip_prefix('z')).ok_or_else(|| anyhow!("proofValue"))?;
    let signature = Signature::from_slice(&bs58::decode(signature).into_vec()?)?;
    VerifyingKey::from_bytes(&key)?.verify_strict(&hash_data(list, proof)?, &signature).context("the list's proof does not verify")?;

    let index = text(&entry["statusListIndex"]).parse().context("statusListIndex")?;
    cawg_consent_test::status_bit(&text(&subject["encodedList"]), index)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn authority() -> StatusAuthority {
        StatusAuthority::new("http://localhost:8080", key(1), &key(2)).unwrap()
    }

    fn entry(a: &StatusAuthority, index: usize) -> Value {
        json!({ "statusListCredential": a.list_url("l"), "statusListIndex": index.to_string(), "statusListIssuer": a.did })
    }

    #[test]
    fn is_a_did_of_its_own_on_the_services_host() {
        let a = authority();
        assert_eq!(a.did, "did:web:localhost%3A8080:status");
        assert_eq!(a.document()["id"], a.did.as_str());
        assert_eq!(a.list_url("l"), "https://localhost:8080/status/l");
        assert!(StatusAuthority::new("https://a.example", key(1), &key(1)).is_err());
    }

    #[test]
    fn a_list_counts_only_when_the_named_authority_signed_it() {
        let a = authority();
        let list = a.list("l", &[3]).unwrap();
        assert!(is_set(&entry(&a, 3), &list, &a.document()).unwrap());
        assert!(!is_set(&entry(&a, 4), &list, &a.document()).unwrap());

        // Changed, for another list, or by an authority it doesn't name
        let mut changed = list.clone();
        changed["credentialSubject"]["encodedList"] = a.list("l", &[]).unwrap()["credentialSubject"]["encodedList"].clone();
        assert!(is_set(&entry(&a, 3), &changed, &a.document()).is_err());
        assert!(is_set(&entry(&a, 3), &a.list("m", &[]).unwrap(), &a.document()).is_err());
        let other = StatusAuthority::new("https://other.example", key(1), &key(2)).unwrap();
        let mut theirs = entry(&a, 3);
        theirs["statusListIssuer"] = json!(other.did);
        assert!(is_set(&theirs, &list, &other.document()).is_err());
        theirs.as_object_mut().unwrap().remove("statusListIssuer");
        assert!(is_set(&theirs, &list, &a.document()).is_err());

        // Its key was replaced, or is not one for assertions
        let rotated = StatusAuthority::new("http://localhost:8080", key(5), &key(2)).unwrap();
        assert!(is_set(&entry(&a, 3), &list, &rotated.document()).is_err());
        assert!(is_set(&entry(&a, 3), &rotated.list("l", &[3]).unwrap(), &rotated.document()).unwrap());
        let mut unlisted = a.document();
        unlisted["assertionMethod"] = json!([]);
        assert!(is_set(&entry(&a, 3), &list, &unlisted).is_err());
    }
}
