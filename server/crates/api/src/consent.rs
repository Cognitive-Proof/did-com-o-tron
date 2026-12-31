//! Consent credentials (consent-a-tron's model) for flow 1.
//!
//! did-com-o-tron issues the credential: the subject is the person
//! (the email in their certificate as `mailto:`, or their DID), it is bound to the C2PA hard
//! binding the signed asset will carry, the public terms come from a
//! template, and the private agreement is only a salted digest. It adds
//! the issuer proof with its service key (as a did:key, which is also the
//! Ed25519 key in its did:web document). The person's wallet adds the
//! participant proof in `consent`; the credential then goes into the
//! manifest as `cawg.consent`, and the identity assertion references it.

use std::path::Path;

use anyhow::{anyhow, bail, Context as _, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use cawg_consent_test::{add_proof, build_credential, hard_binding_sha256, now, CredentialParams, Industry, GOVERNANCE_FRAMEWORK, TRUST_REGISTRY};
use ed25519_dalek::SigningKey;
use rand_core::RngCore as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

pub const CONSENT_LABEL: &str = cawg_consent_test::CONSENT_LABEL;

/// A consent template (consent-a-tron's format).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Template {
    pub id: String,
    pub title: String,
    pub description: String,
    #[serde(default)]
    pub category: String,
    pub public: Vec<Field>,
    pub private: Vec<Field>,
    pub agreement: String,
    #[serde(rename = "credentialType", default, skip_serializing_if = "Option::is_none")]
    pub credential_type: Option<String>,
    #[serde(rename = "schemaId", default, skip_serializing_if = "Option::is_none")]
    pub schema_id: Option<String>,
    #[serde(default)]
    pub expiry: bool,
    /// A license where the producer is the subject; not offered here.
    #[serde(rename = "selfSigned", default)]
    pub self_signed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub default: Value,
}

/// Loads `<dir>/*.json`, skipping self-signed templates.
pub fn load_templates(dir: &Path) -> Result<Vec<Template>> {
    let mut out = Vec::new();
    let entries = std::fs::read_dir(dir).with_context(|| format!("consent templates in {}", dir.display()))?;
    for entry in entries {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let t: Template = serde_json::from_str(&std::fs::read_to_string(&path)?).with_context(|| path.display().to_string())?;
        if !t.self_signed {
            out.push(t);
        }
    }
    out.sort_by(|a, b| a.title.cmp(&b.title));
    Ok(out)
}

/// What the requester fills in (`POST /api/sessions/{id}/signoff`, `consent`).
#[derive(Debug, Clone, Deserialize)]
pub struct ConsentForm {
    pub template: String,
    /// The person giving consent, by what is in their certificate: their
    /// email, or without one a DID.
    #[serde(alias = "subject_email")]
    pub subject: String,
    #[serde(default)]
    pub public: Map<String, Value>,
    #[serde(default)]
    pub private: Map<String, Value>,
    /// `YYYY-MM-DD`; consent lapses at the end of that day (UTC).
    #[serde(default)]
    pub valid_until: Option<String>,
}

/// An issued credential (issuer proof only) and its private agreement.
#[derive(Debug, Clone)]
pub struct Issued {
    pub credential: Value,
    pub template_title: String,
    /// `{ salt, agreement }`: lets the participant check `privateTermsDigest`.
    pub private_agreement: Value,
    pub agreement_text: String,
}

/// The credential's subject for an email or a DID, and how to write it in the
/// agreement.
fn subject_of(entered: &str) -> Result<(String, String)> {
    let entered = entered.trim();
    if entered.starts_with("did:") {
        let known = match entered.starts_with("did:key:") {
            true => didcomm_agent::keys::did_key_ed25519(entered).is_ok(),
            false => entered.starts_with("did:web:"),
        };
        if !known || entered.len() > 2048 || entered.contains(|c: char| c.is_whitespace() || c.is_control() || "/?#<>\"".contains(c)) {
            bail!("enter a did:key or did:web of the person giving consent, without a path or fragment");
        }
        return Ok((entered.into(), entered.into()));
    }
    let email = entered.to_lowercase();
    if email.len() > 254 || email.split('@').count() != 2 || email.starts_with('@') || email.ends_with('@') || email.contains(char::is_whitespace) {
        bail!("enter the email or DID of the person giving consent");
    }
    Ok((format!("mailto:{email}"), email))
}

/// Builds and signs (issuer proof) a consent credential for `asset`.
/// `evidence`, if given, is added as the credential's `evidence` before
/// the issuer signs (consent under a delegation: the delegation).
pub fn issue(
    templates: &[Template],
    form: &ConsentForm,
    format: &str,
    asset: &[u8],
    issuer: &SigningKey,
    producer: &str,
    evidence: Option<Value>,
) -> Result<Issued> {
    let t = templates.iter().find(|t| t.id == form.template).ok_or_else(|| anyhow!("unknown consent template `{}`", form.template))?;
    let (subject, participant) = subject_of(&form.subject)?;
    let valid_from = now();
    let valid_until = match form.valid_until.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(_) if !t.expiry => bail!("this template has no expiry date"),
        Some(day) => {
            let until = format!("{day}T23:59:59Z");
            if day.len() != 10 || !day.chars().all(|c| c.is_ascii_digit() || c == '-') || until <= valid_from {
                bail!("choose an expiry date after today");
            }
            Some(until)
        }
    };
    let public = values(&t.public, &form.public)?;
    let private = values(&t.private, &form.private)?;

    // The agreement text, rendered from both sets of terms.
    let mut text = t.agreement.clone();
    for (k, v) in public.iter().chain(private.iter()) {
        let v = match v {
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "),
            other => other.as_str().unwrap_or_default().to_string(),
        };
        text = text.replace(&format!("{{{{{k}}}}}"), &v);
    }
    text = text.replace("{{participant}}", &participant).replace("{{producer}}", producer);

    let mut salt = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut salt);
    let agreement = json!({ "template": t.id, "terms": private, "text": text, "producer": producer, "participant": participant });
    let ext = signer::SUPPORTED_FORMATS.iter().find(|(m, _)| *m == format).map(|(_, e)| *e).ok_or_else(|| anyhow!("unsupported format"))?;
    let asset_hash = hard_binding_sha256(asset, ext)?;
    let issuer_did = didcomm_agent::keys::did_key(&issuer.verifying_key().to_bytes());
    let industry = match (&t.credential_type, &t.schema_id) {
        (Some(credential_type), Some(schema_id)) => {
            Some(Industry { credential_type, schema_id, governance_framework: GOVERNANCE_FRAMEWORK, trust_registry: TRUST_REGISTRY })
        }
        _ => None,
    };
    let mut credential = build_credential(&CredentialParams {
        issuer_did: &issuer_did,
        subject_id: &subject,
        asset_hash_b64: &asset_hash,
        consent_domain: "identity",
        consent: (industry.is_some() || !public.is_empty()).then(|| Value::Object(public.clone())),
        industry,
        status: None,
        agreement: &agreement,
        salt: &salt,
        valid_from: &valid_from,
        valid_until: valid_until.as_deref(),
    })?;
    if let Some(evidence) = evidence {
        credential["evidence"] = evidence;
    }
    add_proof(&mut credential, issuer, &valid_from)?;
    Ok(Issued {
        credential,
        template_title: t.title.clone(),
        private_agreement: json!({ "salt": STANDARD.encode(salt), "agreement": agreement }),
        agreement_text: text,
    })
}

/// The template's fields filled from `given` (falling back to defaults),
/// checked against their options.
fn values(fields: &[Field], given: &Map<String, Value>) -> Result<Map<String, Value>> {
    let mut out = Map::new();
    for f in fields {
        let v = given.get(&f.name).cloned().unwrap_or_else(|| f.default.clone());
        let v = match f.kind.as_str() {
            "multiselect" => {
                let items: Vec<String> = v.as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
                if let Some(bad) = items.iter().find(|i| !f.options.contains(i)) {
                    bail!("{}: `{bad}` is not an option", f.label);
                }
                json!(items)
            }
            "select" => {
                let s = v.as_str().unwrap_or_default();
                if !f.options.iter().any(|o| o == s) {
                    bail!("{}: choose one of {}", f.label, f.options.join(", "));
                }
                json!(s)
            }
            _ => {
                let s = match &v {
                    Value::String(s) => s.trim().to_string(),
                    Value::Number(n) => n.to_string(),
                    _ => String::new(),
                };
                if s.chars().count() > 500 {
                    bail!("{}: at most 500 characters", f.label);
                }
                json!(s)
            }
        };
        out.insert(f.name.clone(), v);
    }
    Ok(out)
}

/// A one-line summary of the public terms, for the wallet's assertion list.
pub fn summary(issued: &Issued) -> String {
    let consent = &issued.credential["credentialSubject"]["consent"];
    let terms: Vec<String> = consent
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, v)| match v {
            Value::Array(a) => format!("{k}: {}", a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")),
            other => format!("{k}: {}", other.as_str().unwrap_or_default()),
        })
        .collect();
    if terms.is_empty() {
        format!("Consent: {}", issued.template_title)
    } else {
        format!("Consent: {} ({})", issued.template_title, terms.join("; "))
    }
}

/// Checks the credential the wallet returned in `consent`: unchanged except
/// for one added proof, which verifies and was made by `signer_key` (the
/// certificate's key); and every proof is valid. Who the subject may be is
/// for the caller to check.
pub fn check_cosigned(issued: &Value, returned: &Value, signer_key: &str) -> Result<Value, (&'static str, String)> {
    use cawg_consent_test::{did_of_vm, unsecured, verify_proofs};
    use didcomm_agent::signoff::problem;
    let tampered = |e: &str| (problem::CONSENT_TAMPERED, e.to_string());
    let (a, b) = (unsecured(issued).map_err(|e| tampered(&e.to_string()))?, unsecured(returned).map_err(|e| tampered(&e.to_string()))?);
    if a != b {
        return Err(tampered("the consent credential was changed"));
    }
    let proofs = |v: &Value| v["proof"].as_array().cloned().unwrap_or_default();
    let (before, after) = (proofs(issued), proofs(returned));
    if after.len() != before.len() + 1 || !before.iter().all(|p| after.contains(p)) {
        return Err(tampered("the wallet must add exactly one proof and keep the issuer's"));
    }
    let results = verify_proofs(returned).map_err(|e| tampered(&e.to_string()))?;
    if !results.iter().all(|p| p.valid) {
        return Err(tampered("a proof on the consent credential does not verify"));
    }
    let added = after.iter().find(|p| !before.contains(p)).and_then(|p| p["verificationMethod"].as_str()).unwrap_or_default();
    if did_of_vm(added) != signer_key {
        return Err((problem::KEY_BINDING, format!("the participant proof is by {added}, not {signer_key}")));
    }
    Ok(returned.clone())
}

/// consent-a-tron knows an email or a did:key as the participant, but no
/// did:web. This finds a did:web participant of the credential `id` in a
/// signed asset: the certificate of an identity assertion that covers the
/// consent names that DID, and its key made a proof on the credential. Then
/// consent-a-tron's participant outcomes are marked superseded.
pub fn merge_did_web(outcomes: Vec<OutcomeView>, inspection: &signer::Inspection, id: &str) -> Vec<OutcomeView> {
    let store = inspection.manifest_store.as_ref();
    let assertions = store.and_then(|s| s["manifests"][s["active_manifest"].as_str()?]["assertions"].as_array());
    let credentials = assertions.into_iter().flatten().filter(|a| a["label"] == CONSENT_LABEL).flat_map(|a| a["data"]["credentials"].as_array()).flatten();
    let ours: Vec<&Value> = credentials.filter(|c| c["id"] == id).collect();
    let signed_by_subject = |c: &&Value| {
        let subject = c["credentialSubject"]["id"].as_str().unwrap_or_default();
        inspection.identities.iter().any(|i| {
            let names_it = subject.starts_with("did:web:") && i.emails.is_empty() && i.dids.iter().any(|d| d == subject);
            let covers = i.chain_ok && i.status != "invalid" && i.referenced.iter().any(|r| r == CONSENT_LABEL);
            let key = i.ed25519_key.map(|k| didcomm_agent::keys::did_key(&k));
            let proofs = cawg_consent_test::verify_proofs(c).unwrap_or_default();
            names_it && covers && proofs.iter().any(|p| p.valid && Some(cawg_consent_test::did_of_vm(&p.verification_method)) == key.as_deref())
        })
    };
    if ours.is_empty() || !ours.iter().all(signed_by_subject) {
        return outcomes;
    }
    let supersede = |o: OutcomeView| match is_participant(&o) && !o.pass {
        true => OutcomeView { pass: true, explanation: format!("superseded: the participant signed, with the certificate that names their DID; {}", o.explanation), ..o },
        false => o,
    };
    outcomes.into_iter().map(supersede).collect()
}

/// Whether an outcome is about the participant having signed.
pub fn is_participant(o: &OutcomeView) -> bool {
    o.code.ends_with(".participant_mismatch") || o.code.ends_with(".participant_proof_missing")
}

/// What the UI shows about a session's consent credential.
#[derive(Debug, Clone, Serialize)]
pub struct ConsentView {
    pub template: String,
    pub subject: String,
    pub credential_id: String,
    pub public_terms: Value,
    pub valid_from: String,
    pub valid_until: Option<String>,
    /// The private agreement text (shown to the requester only).
    pub agreement_text: String,
    /// consent-a-tron's `verify_asset` outcomes on the signed asset.
    pub verification: Vec<OutcomeView>,
    pub valid: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OutcomeView {
    pub code: String,
    pub pass: bool,
    pub explanation: String,
}

impl ConsentView {
    pub fn new(issued: &Issued) -> Self {
        let c = &issued.credential;
        let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
        Self {
            template: issued.template_title.clone(),
            subject: s(&c["credentialSubject"]["id"]),
            credential_id: s(&c["id"]),
            public_terms: c["credentialSubject"]["consent"].clone(),
            valid_from: s(&c["validFrom"]),
            valid_until: c["validUntil"].as_str().map(str::to_string),
            agreement_text: issued.agreement_text.clone(),
            verification: vec![],
            valid: None,
        }
    }

    /// The outcomes of one credential in a `verify_asset` report.
    pub fn verified_credential(c: &cawg_consent_test::verify::CredentialReport) -> Vec<OutcomeView> {
        c.outcomes.iter().map(|o| OutcomeView { code: o.code.clone(), pass: o.pass, explanation: o.explanation.clone() }).collect()
    }

    /// The outcomes of the (single) credential in a `verify_asset` report.
    pub fn verified(report: &cawg_consent_test::verify::Report) -> Vec<OutcomeView> {
        report
            .credentials
            .iter()
            .flat_map(|c| &c.outcomes)
            .map(|o| OutcomeView { code: o.code.clone(), pass: o.pass, explanation: o.explanation.clone() })
            .collect()
    }
}
