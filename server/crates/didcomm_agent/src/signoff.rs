//! CAWG Sign-off 1.0 message types and bodies
//! (`docs/protocols/cawg-signoff-1.0.md`).
//!
//! Draft revision 3 (`docs/protocols/revision-3.md`): the modes `direct`,
//! `delegate` (credential form), `accept` and `delegated`. Bodies refuse
//! fields they don't have, and [`expect_attachments`] does so for
//! attachments.

use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, engine::general_purpose::STANDARD, Engine as _};
use owt_didcomm::{Attachment, Message};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PIURI: &str = "https://cawg.io/protocols/cawg-signoff/1.0";
pub const REQUEST: &str = "https://cawg.io/protocols/cawg-signoff/1.0/request";
pub const CONSENT: &str = "https://cawg.io/protocols/cawg-signoff/1.0/consent";
pub const SIGN_REQUEST: &str = "https://cawg.io/protocols/cawg-signoff/1.0/sign-request";
pub const SIGNATURE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/signature";
pub const ACK: &str = "https://cawg.io/protocols/cawg-signoff/1.0/ack";
pub const DECLINE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/decline";
pub const GRANT: &str = "https://cawg.io/protocols/cawg-signoff/1.0/grant";
pub const ACCEPTANCE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/acceptance";
pub const NOTICE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/notice";
pub const REVOKE: &str = "https://cawg.io/protocols/cawg-signoff/1.0/revoke";

pub const MODE_DIRECT: &str = "direct";
pub const MODE_DELEGATE: &str = "delegate";
pub const MODE_DELEGATED: &str = "delegated";
/// A remote agent accepts the delegation a person granted it.
pub const MODE_ACCEPT: &str = "accept";

/// The proposed assertion carrying a delegation (and the signer's status check).
pub const DELEGATION_LABEL: &str = "cawg.delegation";
/// `evidence[].type` on consent given under a delegation.
pub const DELEGATION_EVIDENCE: &str = "DelegationEvidence";

/// The delegation credential's type and context.
pub const DELEGATION_TYPE: &str = "CawgDelegationCredential";
pub const DELEGATION_CONTEXT: &str = "https://cawg.io/delegation/v1";
/// Defines `statusListIssuer`.
pub const STATUS_CONTEXT: &str = "https://cawg.io/delegation/status/v3";
/// The delegation credential's `@context`, exactly.
pub const DELEGATION_CONTEXTS: [&str; 3] = ["https://www.w3.org/ns/credentials/v2", DELEGATION_CONTEXT, STATUS_CONTEXT];
/// Longest delegation window: one calendar month (31 days).
pub const MAX_DELEGATION_DAYS: i64 = 31;
pub const ALG_ED25519: &str = "Ed25519";

/// Attachment ids used by the protocol.
pub const ATTACH_THUMB: &str = "thumb";
pub const ATTACH_X5C: &str = "x5c";
/// The principal's certificate chain, in an `accept` request.
pub const ATTACH_PRINCIPAL_X5C: &str = "principal_x5c";
/// The consent credential (issuer proof in `request`; plus the participant
/// proof in `consent`).
pub const ATTACH_CONSENT: &str = "consent";
/// `{ salt, agreement }`: the private agreement, so the participant can
/// check the credential's `privateTermsDigest`.
pub const ATTACH_AGREEMENT: &str = "agreement";
pub const MEDIA_TYPE_VC: &str = "application/vc";
/// The delegation credential (principal's proof in `grant`; both proofs in `ack`).
pub const ATTACH_DELEGATION: &str = "delegation";

/// The finished `cawg.identity` assertion, CBOR, in a `signed` `ack`.
pub const ATTACH_IDENTITY: &str = "identity";
pub const MEDIA_TYPE_CBOR: &str = "application/cbor";

/// Problem codes (Report Problem 2.0).
pub mod problem {
    pub const EXPIRED: &str = "e.p.msg.cawg-signoff.expired";
    pub const INVALID_CHALLENGE: &str = "e.p.msg.cawg-signoff.invalid-challenge";
    pub const STATUS_UNAVAILABLE: &str = "e.p.msg.cawg-signoff.status-unavailable";
    pub const UNTRUSTED_CERT: &str = "e.p.msg.cawg-signoff.untrusted-cert";
    pub const KEY_BINDING: &str = "e.p.msg.cawg-signoff.key-binding";
    pub const EMAIL_MISMATCH: &str = "e.p.msg.cawg-signoff.email-mismatch";
    /// The principal's DID isn't bound to the certificate's key.
    pub const DID_MISMATCH: &str = "e.p.msg.cawg-signoff.did-mismatch";
    /// The principal's DID can't be resolved.
    pub const DID_UNAVAILABLE: &str = "e.p.msg.cawg-signoff.did-unavailable";
    pub const CONSENT_TAMPERED: &str = "e.p.msg.cawg-signoff.consent-tampered";
    pub const PAYLOAD_MISMATCH: &str = "e.p.msg.cawg-signoff.payload-mismatch";
    pub const UNSUPPORTED_MODE: &str = "e.p.msg.cawg-signoff.unsupported-mode";
    pub const TIMEOUT: &str = "e.p.msg.cawg-signoff.timeout";
    pub const SIGNING_FAILED: &str = "e.p.me.cawg-signoff.signing-failed";
    pub const DELEGATION_INVALID: &str = "e.p.msg.cawg-signoff.delegation-invalid";
    pub const DELEGATION_REVOKED: &str = "e.p.msg.cawg-signoff.delegation-revoked";
    pub const OUT_OF_SCOPE: &str = "e.p.msg.cawg-signoff.out-of-scope";
    /// The identity assertion returned in `ack` is not what the wallet signed.
    pub const ASSERTION_MISMATCH: &str = "e.p.msg.cawg-signoff.assertion-mismatch";
    /// The `requester-proof` of our `request` doesn't hold.
    pub const REQUESTER_UNVERIFIED: &str = "e.p.msg.cawg-signoff.requester-unverified";
    pub const TOO_LARGE: &str = "e.p.msg.cawg-signoff.too-large";
    pub const REVOCATION_FAILED: &str = "e.p.msg.cawg-signoff.revocation-failed";
}

/// Whether `type_` belongs to this protocol.
pub fn is_signoff(type_: &str) -> bool {
    type_.starts_with(PIURI) && type_[PIURI.len()..].starts_with('/')
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestBody {
    pub mode: String,
    pub purpose: String,
    pub requester_did: String,
    /// base64url of 32 random bytes; single use.
    pub challenge: String,
    /// The asset to sign (`direct`, `delegated`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset: Option<AssetInfo>,
    /// Labels the identity assertion will reference (besides the hard
    /// binding), with a human summary of each.
    /// `direct` and `delegated` only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assertions: Vec<AssertionSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub role: Vec<String>,
    pub x509: X509Params,
    /// `#consent` when a consent credential to cosign is attached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent: Option<String>,
    /// `delegate`, `accept`: what is being granted. `delegated`: what the
    /// agent must hold.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<DelegationRequest>,
}

/// What a `delegate` request asks the principal to grant, or (`delegated`)
/// what the agent must hold.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DelegationRequest {
    /// The agent's did:key (its CAWG certificate's key).
    pub agent: String,
    /// `delegated` and `accept` only: whose grant (their
    /// [principal identifier](crate::principal)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// `delegate`: the scope granted. `delegated`: the use needed for this
    /// asset (must be within the held delegation's scope).
    pub scope: Scope,
    /// RFC 3339, whole seconds, UTC (`…Z`).
    pub valid_from: String,
    pub valid_until: String,
    /// The status list entry the requester assigned to this grant.
    pub status: StatusEntry,
}

/// What a delegation allows: one domain and production, a set of uses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// `identity` or `asset`.
    pub domain: String,
    /// A URI naming the production, e.g. `urn:example:production:summer-shoot`.
    pub production: String,
    pub uses: Vec<String>,
}

impl Scope {
    pub fn validate(&self) -> Result<()> {
        if !["identity", "asset"].contains(&self.domain.as_str()) {
            return Err(anyhow!("domain must be `identity` or `asset`"));
        }
        if self.production.trim() != self.production || !self.production.contains(':') || self.production.len() > 512 {
            return Err(anyhow!("production must be a URI, e.g. urn:example:production:summer-shoot"));
        }
        if self.uses.is_empty() || self.uses.len() > 50 {
            return Err(anyhow!("between 1 and 50 uses"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for u in &self.uses {
            if u.is_empty() || u.trim() != u || u.len() > 128 || !seen.insert(u) {
                return Err(anyhow!("invalid or duplicate use `{u}`"));
            }
        }
        Ok(())
    }

    /// Whether this (granted) scope covers `requested`: same domain and
    /// production, and every requested use is granted.
    pub fn permits(&self, requested: &Scope) -> bool {
        self.domain == requested.domain && self.production == requested.production && requested.uses.iter().all(|u| self.uses.contains(u))
    }
}

/// A Bitstring Status List entry (`credentialStatus`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StatusEntry {
    #[serde(rename = "statusListCredential")]
    pub list: String,
    #[serde(rename = "statusListIndex")]
    pub index: String,
    /// The did:web that may sign the list: the requester's status DID.
    #[serde(rename = "statusListIssuer")]
    pub issuer: String,
}

impl StatusEntry {
    pub fn credential_status(&self) -> Value {
        serde_json::json!({
            "id": format!("{}#{}", self.list, self.index),
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": self.index,
            "statusListCredential": self.list,
            "statusListIssuer": self.issuer,
        })
    }
}

/// The delegation credential a principal issues in `grant`, before proofs.
pub fn delegation_credential(id: &str, principal_did_key: &str, principal: &str, request_id: &str, challenge: &str, d: &DelegationRequest) -> Value {
    serde_json::json!({
        "@context": DELEGATION_CONTEXTS,
        "type": ["VerifiableCredential", DELEGATION_TYPE],
        "id": id,
        "issuer": principal_did_key,
        "validFrom": d.valid_from,
        "validUntil": d.valid_until,
        "credentialSubject": {
            "id": d.agent,
            "principal": principal,
            "scope": d.scope,
            "onwardDelegation": false,
        },
        "credentialStatus": d.status.credential_status(),
        "evidence": [{ "type": "CawgSignoffRequest", "request": request_id, "challenge": challenge }],
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantBody {
    pub challenge: String,
    /// The principal's did:key; must be the leaf certificate's key.
    pub signer_key: String,
}

/// A remote agent's answer to `accept`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptanceBody {
    pub challenge: String,
    pub grant_id: String,
    /// The agent's did:key; must be the leaf certificate's key.
    pub signer_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NoticeBody {
    pub grant_id: String,
    pub asset_sha256: String,
    pub manifest_label: String,
    pub signed_at: String,
    pub agent: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeBody {
    pub grant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// From the requester only: the `delegate` request the grant answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// The uses a consent credential allows: its `permittedUses`, plus
/// `aiTraining` and `digitalReplica` when it allows those. An agent may only
/// consent to what its delegation names, so these count as uses too.
pub fn consent_uses(credential: &Value) -> Vec<String> {
    let terms = &credential["credentialSubject"]["consent"];
    let mut uses: Vec<String> = terms["permittedUses"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
    for extra in ["aiTraining", "digitalReplica"] {
        if terms[extra] == "allowed" {
            uses.push(extra.to_string());
        }
    }
    uses
}

/// The delegation a consent credential names as `evidence`, if any.
pub fn consent_evidence(credential: &Value) -> Option<&Value> {
    credential["evidence"].as_array()?.iter().find(|e| e["type"] == DELEGATION_EVIDENCE).map(|e| &e["delegationCredential"])
}

impl RequestBody {
    pub fn announced_labels(&self) -> Vec<String> {
        self.assertions.iter().map(|a| a.label.clone()).collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssetInfo {
    pub format: String,
    /// base64url SHA-256 of the uploaded asset.
    pub sha256: String,
    /// `#thumb`: the thumbnail attachment.
    pub thumbnail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_manifest: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssertionSummary {
    pub label: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct X509Params {
    /// base64url SHA-256 of each accepted root certificate (DER).
    pub accepted_roots: Vec<String>,
    pub alg: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentBody {
    pub challenge: String,
    /// The did:key that signed the message; must be the leaf cert's key.
    pub signer_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignRequestBody {
    pub alg: String,
    /// base64url COSE `Sig_structure`.
    pub to_be_signed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureBody {
    /// base64url 64-byte Ed25519 signature over `to_be_signed`.
    pub signature: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AckBody {
    /// `signed`, `granted` or `revoked`.
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_sha256: Option<String>,
    /// `signed`: the label of the identity assertion in the `identity` attachment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_label: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclineBody {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Parses a message body into `T`.
pub fn body<T: for<'de> Deserialize<'de>>(msg: &Message) -> Result<T> {
    serde_json::from_value(msg.body.clone()).map_err(|e| anyhow!("malformed {} body: {e}", msg.type_))
}

pub fn b64url(bytes: &[u8]) -> String {
    B64URL.encode(bytes)
}

/// Unpadded base64url only.
pub fn from_b64url(s: &str) -> Result<Vec<u8>> {
    B64URL.decode(s).map_err(|e| anyhow!("base64url: {e}"))
}

/// A base64 attachment (e.g. the thumbnail): unpadded base64url, as DIDComm
/// v2.1 has it.
pub fn base64_attachment(id: &str, media_type: &str, bytes: &[u8]) -> Attachment {
    let mut attachment = Attachment::base64(id, &[]).media_type(media_type);
    attachment.data = serde_json::json!({ "base64": b64url(bytes) });
    attachment
}

/// How far ahead a sender's clock may be, in seconds.
const CLOCK_SKEW: u64 = 60;
/// The longest a `revoke` or `notice` may be valid, in seconds.
pub const DAY: u64 = 24 * 60 * 60;
/// The longest a `delegate` or `accept` request may be valid.
pub const WEEK: u64 = 7 * DAY;

/// Checks a message's times: made by now, and not expired. The error is a
/// problem code and why.
pub fn check_times(msg: &Message, now: u64) -> std::result::Result<(), (&'static str, String)> {
    let (Some(created), Some(expires)) = (msg.created_time, msg.expires_time) else {
        return Err((problem::PAYLOAD_MISMATCH, "the message needs `created_time` and `expires_time`".into()));
    };
    if created > now + CLOCK_SKEW {
        return Err((problem::PAYLOAD_MISMATCH, "the message is from the future".into()));
    }
    if now >= expires {
        return Err((problem::EXPIRED, "the message has expired".into()));
    }
    Ok(())
}

/// Refuses a message that outlasts the exchange it belongs to, which ends at
/// `deadline`.
pub fn check_deadline(msg: &Message, deadline: u64) -> Result<()> {
    if msg.expires_time.is_none_or(|t| t > deadline) {
        return Err(anyhow!("the message expires after the request it answers"));
    }
    Ok(())
}

/// Refuses a message that opens an exchange of more than `longest` seconds.
pub fn check_lifetime(msg: &Message, longest: u64) -> Result<()> {
    let lasts = msg.expires_time.unwrap_or(u64::MAX).saturating_sub(msg.created_time.unwrap_or_default());
    if lasts > longest {
        return Err(anyhow!("the message may be valid for at most {} hours", longest / 3600));
    }
    Ok(())
}

/// Refuses a message that doesn't have exactly these attachments.
pub fn expect_attachments(msg: &Message, expected: &[&str]) -> Result<()> {
    let mut seen: Vec<&str> = Vec::new();
    for a in msg.attachments.iter().flatten() {
        let id = a.id.as_deref().ok_or_else(|| anyhow!("an attachment has no id"))?;
        if !expected.contains(&id) {
            return Err(anyhow!("unexpected attachment `{id}`"));
        }
        if seen.contains(&id) {
            return Err(anyhow!("several attachments are called `{id}`"));
        }
        seen.push(id);
    }
    match expected.iter().find(|id| !seen.contains(id)) {
        Some(missing) => Err(anyhow!("the `{missing}` attachment is missing")),
        None => Ok(()),
    }
}

/// Adds an `eddsa-jcs-2022` proof to a credential, by `key`'s did:key. The
/// proof repeats the credential's `@context`, as the cryptosuite asks (it is
/// part of what is signed either way).
pub fn add_credential_proof(credential: &mut Value, key: &ed25519_dalek::SigningKey) -> Result<()> {
    cawg_consent_test::add_proof(credential, key, &cawg_consent_test::now())?;
    let context = credential["@context"].clone();
    if let Some(proof) = credential["proof"].as_array_mut().and_then(|p| p.last_mut()) {
        proof["@context"] = context;
    }
    Ok(())
}

/// The `x5c` attachment: the certificate chain, base64 DER, leaf first.
pub fn x5c_attachment(chain: &[Vec<u8>]) -> Attachment {
    let certs: Vec<String> = chain.iter().map(|c| STANDARD.encode(c)).collect();
    chain_attachment(ATTACH_X5C, &certs)
}

/// A chain that is already base64 DER, as the attachment `id`.
pub fn chain_attachment(id: &str, certs: &[String]) -> Attachment {
    json_attachment(id, "application/pkix-cert", serde_json::json!(certs))
}

/// A JSON attachment (e.g. the consent credential).
pub fn json_attachment(id: &str, media_type: &str, value: Value) -> Attachment {
    Attachment::json(id, value).media_type(media_type)
}

/// The value of a JSON attachment.
pub fn json_data(msg: &Message, id: &str) -> Option<Value> {
    msg.attachment(id)?.data.get("json").cloned()
}

/// The certificate chain from a message's `x5c` attachment.
pub fn x5c(msg: &Message) -> Result<Vec<Vec<u8>>> {
    let a = msg.attachment(ATTACH_X5C).ok_or_else(|| anyhow!("no x5c attachment"))?;
    let json = a.data.get("json").ok_or_else(|| anyhow!("x5c attachment must be JSON"))?;
    let certs = json.as_array().ok_or_else(|| anyhow!("x5c must be an array"))?;
    if certs.is_empty() {
        return Err(anyhow!("x5c is empty"));
    }
    certs
        .iter()
        .map(|c| c.as_str().ok_or_else(|| anyhow!("x5c entries must be strings")).and_then(|s| STANDARD.decode(s).map_err(|e| anyhow!("x5c: {e}"))))
        .collect()
}

/// The bytes of a base64 attachment, e.g. the thumbnail.
pub fn base64_data(msg: &Message, id: &str) -> Option<(String, Vec<u8>)> {
    let a = msg.attachment(id)?;
    let bytes = B64URL.decode(a.data.get("base64")?.as_str()?).ok()?;
    Some((a.media_type.clone().unwrap_or_default(), bytes))
}

/// The thread a message belongs to (its `thid`, or its own id).
pub fn thread_of(msg: &Message) -> &str {
    msg.thread_id()
}

/// `code` and `comment` of a problem report.
pub fn problem_of(msg: &Message) -> (String, String) {
    let field = |k: &str| msg.body.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    (field("code"), field("comment"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unknown_fields_and_attachments_are_refused() {
        let message = |body| Message::new(CONSENT, body);
        assert!(body::<ConsentBody>(&message(json!({ "challenge": "c", "signer_key": "k" }))).is_ok());
        assert!(body::<ConsentBody>(&message(json!({ "challenge": "c", "signer_key": "k", "extra": 1 }))).is_err());
        let with = |ids: &[&str]| ids.iter().fold(message(json!({})), |m, id| m.attach(Attachment::json(*id, json!({}))));
        assert!(expect_attachments(&with(&["proof", "x5c"]), &["x5c", "proof"]).is_ok());
        for ids in [&["x5c"][..], &["x5c", "proof", "consent"], &["x5c", "proof", "x5c"]] {
            assert!(expect_attachments(&with(ids), &["x5c", "proof"]).is_err(), "{ids:?}");
        }
    }

    #[test]
    fn a_status_entry_names_who_signs_the_list() {
        let entry = json!({ "statusListCredential": "https://a.example/status/1", "statusListIndex": "4", "statusListIssuer": "did:web:a.example:status" });
        let read: StatusEntry = serde_json::from_value(entry.clone()).unwrap();
        assert_eq!(read.credential_status()["statusListIssuer"], "did:web:a.example:status");
        let mut without = entry;
        without.as_object_mut().unwrap().remove("statusListIssuer");
        assert!(serde_json::from_value::<StatusEntry>(without).is_err());
    }
}
