//! Consent under a delegation (milestone 7), and the verifier for the chain
//! **human → agent → consent**.
//!
//! When did-com-o-tron signs under a grant with consent, it issues the
//! consent credential as producer (issuer proof, as in flow 1) with the
//! delegation credential as `evidence`, and its agent adds the participant
//! proof: the agent consents on the principal's behalf. The consent's uses
//! must be within the grant's scope.
//!
//! consent-a-tron's `verify_asset` expects the participant to have signed
//! the identity assertion themselves, so it reports a participant mismatch
//! for delegated consent. [`verify`] checks the chain instead:
//! 1. the principal: their CAWG certificate (carried in `cawg.delegation`)
//!    chains to the CAWG root, its key is the delegation's issuer and its
//!    email is the delegation's principal;
//! 2. the delegation: profile, proof set (principal, then agent), window;
//! 3. the agent: the identity assertion covering `cawg.delegation` is signed
//!    by the delegation's subject key; the asset's use is in scope; the
//!    grant's status;
//! 4. the consent: its evidence is this delegation, its subject is the
//!    principal, the agent made the participant proof, its uses are within
//!    the scope and it was given inside the window.
//!
//! When the chain holds, consent-a-tron's participant outcomes are marked
//! superseded ([`merge_consent_outcomes`]).

use base64::{engine::general_purpose::STANDARD, Engine as _};
use cawg_consent_test::{did_of_vm, verify_proofs};
use didcomm_agent::{
    keys,
    signoff::{problem, Scope, DELEGATION_CONTEXT, DELEGATION_TYPE, MAX_DELEGATION_DAYS},
};
use serde::Serialize;
use serde_json::{json, Value};
use signer::Inspection;

use crate::{
    consent::{OutcomeView, CONSENT_LABEL},
    grants::{Grant, Refused, DELEGATION_LABEL},
};

pub use didcomm_agent::signoff::{consent_uses, DELEGATION_EVIDENCE as EVIDENCE_TYPE};

/// The consent credential's `evidence`: the delegation it was given under.
pub fn evidence(delegation: &Value) -> Value {
    json!([{ "type": EVIDENCE_TYPE, "delegationCredential": delegation }])
}

/// Whether `evidence` names `delegation`: the same credential, carrying a
/// subset of its proofs (a remote agent countersigns the delegation in the
/// same exchange in which it cosigns the consent, so the consent may name
/// the delegation before the agent's proof was added).
pub fn same_delegation(evidence: &Value, delegation: &Value) -> bool {
    let unsecured = |v: &Value| cawg_consent_test::unsecured(v).ok();
    let proofs = |v: &Value| v["proof"].as_array().cloned().unwrap_or_default();
    let (theirs, ours) = (proofs(evidence), proofs(delegation));
    unsecured(evidence).is_some() && unsecured(evidence) == unsecured(delegation) && !theirs.is_empty() && theirs.iter().all(|p| ours.contains(p))
}

/// Before signing: may the agent give this consent under `grant`?
pub fn check_consent(credential: &Value, grant: &Grant) -> Result<(), Refused> {
    let subject = credential["credentialSubject"]["id"].as_str().unwrap_or_default();
    if !subject.eq_ignore_ascii_case(&grant.principal) {
        return Err((problem::EMAIL_MISMATCH, format!("consent under this grant must be for {}, not {subject}", grant.principal)));
    }
    let uses = consent_uses(credential);
    if uses.is_empty() {
        return Err((problem::OUT_OF_SCOPE, "consent under a delegation must state its permitted uses".into()));
    }
    let outside: Vec<&String> = uses.iter().filter(|u| !grant.scope.uses.contains(u)).collect();
    if !outside.is_empty() {
        let outside: Vec<&str> = outside.iter().map(|s| s.as_str()).collect();
        return Err((
            problem::OUT_OF_SCOPE,
            format!("the consent allows {} but the grant covers only {}", outside.join(", "), grant.scope.uses.join(", ")),
        ));
    }
    let from = credential["validFrom"].as_str().unwrap_or_default();
    if from < grant.valid_from.as_str() || from > grant.valid_until.as_str() {
        return Err((problem::DELEGATION_INVALID, "the consent falls outside the grant's window".into()));
    }
    Ok(())
}

/// The delegation chain in a signed asset, as checked by [`verify`].
#[derive(Debug, Clone, Serialize)]
pub struct DelegationView {
    pub grant_id: String,
    pub principal: String,
    pub principal_key: String,
    pub agent: String,
    pub verification: Vec<OutcomeView>,
    pub valid: bool,
    /// Whether every consent credential in the asset passed the consent
    /// checks of the chain (so consent-a-tron's participant outcomes are
    /// superseded).
    #[serde(skip)]
    pub consent_ok: bool,
}

/// Looks up a status entry: `Some(true)` if revoked, `None` if unknown.
pub type StatusLookup<'a> = &'a dyn Fn(&str, usize) -> Option<bool>;

/// Checks the chain human → agent → consent in a signed asset's active
/// manifest. `None` if the asset has no `cawg.delegation`.
pub fn verify(inspection: &Inspection, cawg_root_pem: &str, status: Option<StatusLookup>) -> Option<DelegationView> {
    let store = inspection.manifest_store.as_ref()?;
    let active = store["active_manifest"].as_str()?;
    let assertions = store["manifests"][active]["assertions"].as_array()?;
    let data = |label: &str| assertions.iter().find(|a| a["label"] == label).map(|a| &a["data"]);
    let assertion = data(DELEGATION_LABEL)?;
    let vc = &assertion["delegation"];
    let mut out = Vec::new();
    let mut check = |code: &str, pass: bool, explanation: String| out.push(OutcomeView { code: format!("cawg.delegation.{code}"), pass, explanation });

    let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let (issuer, agent, principal) = (s(&vc["issuer"]), s(&vc["credentialSubject"]["id"]), s(&vc["credentialSubject"]["principal"]));
    let (valid_from, valid_until) = (s(&vc["validFrom"]), s(&vc["validUntil"]));

    // The delegation's profile.
    let types = vc["type"].as_array().cloned().unwrap_or_default();
    let contexts = vc["@context"].as_array().cloned().unwrap_or_default();
    let window = parse(&valid_from).zip(parse(&valid_until)).map(|(a, b)| b - a);
    let profile = [
        (types.iter().any(|t| t == DELEGATION_TYPE), format!("type {DELEGATION_TYPE}")),
        (contexts.iter().any(|c| c == DELEGATION_CONTEXT), format!("@context {DELEGATION_CONTEXT}")),
        (vc["credentialSubject"]["onwardDelegation"] == false, "no onward delegation".into()),
        (window.is_some_and(|w| w > chrono::Duration::zero() && w <= chrono::Duration::days(MAX_DELEGATION_DAYS)), format!("a window of at most {MAX_DELEGATION_DAYS} days")),
        (keys::did_key_ed25519(&issuer).is_ok() && keys::did_key_ed25519(&agent).is_ok(), "did:key issuer and agent".into()),
    ];
    let missing: Vec<&str> = profile.iter().filter(|(ok, _)| !ok).map(|(_, what)| what.as_str()).collect();
    check(
        "profile_valid",
        missing.is_empty(),
        if missing.is_empty() { format!("{DELEGATION_TYPE} from {valid_from} to {valid_until}, no onward delegation") } else { format!("needs {}", missing.join(", ")) },
    );

    // Proof set: the principal, then the agent.
    let proofs = verify_proofs(vc).unwrap_or_default();
    let signers: Vec<&str> = proofs.iter().map(|p| did_of_vm(&p.verification_method)).collect();
    let proofs_ok = proofs.len() == 2 && proofs.iter().all(|p| p.valid) && signers == [issuer.as_str(), agent.as_str()];
    check(
        "signatures_valid",
        proofs_ok,
        if proofs_ok { "signed by the principal and countersigned by the agent".into() } else { format!("expected valid proofs by {issuer} then {agent}, got {}", signers.join(", ")) },
    );

    // The principal: CAWG certificate → issuer key and principal email.
    let chain: Result<Vec<Vec<u8>>, _> = assertion["principal_x5c"].as_array().into_iter().flatten().map(|c| STANDARD.decode(c.as_str().unwrap_or_default())).collect();
    let principal_check = match chain.map_err(anyhow::Error::from).and_then(|c| signer::x509::verify_chain(&c, cawg_root_pem)) {
        Ok(leaf) => {
            let key_ok = keys::did_key(&leaf.ed25519_key) == issuer;
            let email_ok = principal.strip_prefix("mailto:").is_some_and(|e| leaf.emails.iter().any(|m| m.eq_ignore_ascii_case(e)));
            match (key_ok, email_ok) {
                (true, true) => (true, format!("{} ({principal}) holds {issuer}: CAWG certificate verified", leaf.common_name.as_deref().unwrap_or("the principal"))),
                (false, _) => (false, "the certificate's key is not the delegation's issuer".to_string()),
                (_, false) => (false, format!("the certificate is for {}, not {principal}", leaf.emails.join(", "))),
            }
        }
        Err(e) => (false, format!("principal certificate: {e:#}")),
    };
    check("principal_verified", principal_check.0, principal_check.1);

    // The agent: the identity assertion covering cawg.delegation.
    let identity = inspection.identities.iter().find(|i| i.referenced.iter().any(|r| r == DELEGATION_LABEL));
    let agent_check = match identity {
        None => (false, "no identity assertion references cawg.delegation".to_string()),
        Some(id) if id.status == "invalid" || !id.chain_ok => (false, format!("{} did not validate", id.label)),
        Some(id) => match id.ed25519_key.map(|k| keys::did_key(&k)) {
            Some(k) if k == agent => (true, format!("{} is signed by the delegated agent ({})", id.label, id.signer.as_deref().unwrap_or("agent certificate"))),
            Some(k) => (false, format!("{} is signed by {k}, not the delegated agent {agent}", id.label)),
            None => (false, format!("{} has no Ed25519 signer key", id.label)),
        },
    };
    check("agent_match", agent_check.0, agent_check.1);

    // The use claimed for this asset, against the scope.
    let scope: Option<Scope> = serde_json::from_value(vc["credentialSubject"]["scope"].clone()).ok();
    let used: Option<Scope> = serde_json::from_value(assertion["use"].clone()).ok();
    let in_scope = match (&scope, &used) {
        (Some(scope), Some(used)) => (used.validate().is_ok() && scope.permits(used), format!("{} for {} (granted: {})", used.production, used.uses.join(", "), scope.uses.join(", "))),
        _ => (false, "no scope or use".to_string()),
    };
    check("use_in_scope", in_scope.0, in_scope.1);

    // When: the signer's status check, inside the window. Without a trusted
    // timestamp this is the signer's claim.
    let checked_at = s(&assertion["status_check"]["checked_at"]);
    let in_window = !checked_at.is_empty() && checked_at >= valid_from && checked_at <= valid_until && assertion["status_check"]["result"] == "active";
    check(
        "in_window",
        in_window,
        if in_window { format!("signer checked the grant active at {checked_at} (signer's claim, no trusted time)") } else { format!("status check at `{checked_at}` is not an active check inside the window") },
    );

    // Status now.
    let entry = &vc["credentialStatus"];
    let index = entry["statusListIndex"].as_str().and_then(|i| i.parse::<usize>().ok());
    let current = index.and_then(|i| status.and_then(|f| f(entry["statusListCredential"].as_str().unwrap_or_default(), i)));
    match current {
        Some(false) => check("not_revoked", true, "the grant's status bit is clear".into()),
        Some(true) => check("revoked", false, "the grant has since been revoked (assets signed before revocation keep it; authority at signing time is the signer's claim)".into()),
        None => check("status_unchecked", true, "status list not consulted".into()),
    }

    // Consent given under the delegation.
    let consents: Vec<&Value> = data(CONSENT_LABEL).and_then(|d| d["credentials"].as_array()).into_iter().flatten().collect();
    let consent_referenced = identity.is_some_and(|id| id.referenced.iter().any(|r| r == CONSENT_LABEL));
    let mut consent_ok = true;
    for c in &consents {
        let mut ok = |code: &str, pass: bool, explanation: String| {
            consent_ok &= pass;
            out.push(OutcomeView { code: format!("cawg.delegation.consent.{code}"), pass, explanation });
        };
        ok("referenced", consent_referenced, if consent_referenced { "the agent's identity assertion covers cawg.consent".into() } else { "cawg.consent is not covered by the agent's identity assertion".into() });
        let evidence_ok = c["evidence"].as_array().into_iter().flatten().any(|e| e["type"] == EVIDENCE_TYPE && same_delegation(&e["delegationCredential"], vc));
        ok("delegation_evidence", evidence_ok, if evidence_ok { "the consent's evidence is this delegation".into() } else { "the consent does not carry this delegation as evidence".into() });
        let subject = s(&c["credentialSubject"]["id"]);
        let subject_ok = subject.eq_ignore_ascii_case(&principal);
        ok("subject_is_principal", subject_ok, format!("consent for {subject}, delegation from {principal}"));
        let agent_proof = verify_proofs(c).unwrap_or_default().iter().any(|p| p.valid && did_of_vm(&p.verification_method) == agent);
        ok("agent_proof", agent_proof, if agent_proof { "the participant proof is the agent's".into() } else { format!("no valid participant proof by the agent {agent}") });
        let uses = consent_uses(c);
        let granted = scope.as_ref().map(|s| s.uses.clone()).unwrap_or_default();
        let uses_ok = !uses.is_empty() && uses.iter().all(|u| granted.contains(u));
        ok("uses_in_scope", uses_ok, format!("consent allows {} (granted: {})", if uses.is_empty() { "nothing stated".into() } else { uses.join(", ") }, granted.join(", ")));
        let given = s(&c["validFrom"]);
        let window_ok = given >= valid_from && given <= valid_until;
        ok("in_window", window_ok, format!("given at {given}, delegation {valid_from} to {valid_until}"));
    }

    let valid = out.iter().all(|o| o.pass);
    Some(DelegationView {
        grant_id: s(&vc["id"]),
        principal,
        principal_key: issuer,
        agent,
        verification: out,
        valid,
        consent_ok: consent_ok && !consents.is_empty(),
    })
}

/// consent-a-tron's outcomes for delegated consent: its participant checks
/// expect the participant to have signed the identity assertion, so when the
/// delegation chain holds they are marked superseded.
pub fn merge_consent_outcomes(outcomes: Vec<OutcomeView>, chain: &DelegationView) -> Vec<OutcomeView> {
    outcomes
        .into_iter()
        .map(|o| {
            let participant = o.code.ends_with(".participant_mismatch") || o.code.ends_with(".participant_proof_missing");
            if participant && !o.pass && chain.consent_ok {
                OutcomeView { pass: true, explanation: format!("superseded: the principal consented through the delegated agent (cawg.delegation.consent.*); {}", o.explanation), ..o }
            } else {
                o
            }
        })
        .collect()
}

fn parse(t: &str) -> Option<chrono::DateTime<chrono::FixedOffset>> {
    chrono::DateTime::parse_from_rfc3339(t).ok()
}

#[cfg(test)]
mod tests {
    //! The verifier on real signed assets, built by hand so the chain can be
    //! broken in each way a forger might try.

    use std::{path::PathBuf, sync::Arc};

    use cawg_consent_test::add_proof;
    use didcomm_agent::signoff::{delegation_credential, DelegationRequest, StatusEntry};
    use ed25519_dalek::{pkcs8::DecodePrivateKey, SigningKey};
    use serde_json::Map;
    use signer::{wallet::StubWallet, Engine, IdentityRequest, Pki};

    use super::*;
    use crate::consent::{self, ConsentForm};

    const SHOOT: &str = "urn:example:production:summer-shoot";

    struct Case {
        scope_uses: Vec<&'static str>,
        consent_uses: Vec<&'static str>,
        /// Which certificate signs the identity assertion.
        identity_signer: &'static str,
        /// Which certificate is carried as the principal's.
        principal_cert: &'static str,
        evidence: bool,
        /// Who makes the consent's participant proof.
        consent_cosigner: &'static str,
        /// The consent names the delegation before the agent countersigned
        /// it (flow 3, first use).
        evidence_before_countersign: bool,
    }

    impl Default for Case {
        fn default() -> Self {
            Self {
                scope_uses: vec!["editorial", "archival"],
                consent_uses: vec!["editorial"],
                identity_signer: "agent",
                principal_cert: "participant",
                evidence: true,
                consent_cosigner: "agent",
                evidence_before_countersign: false,
            }
        }
    }

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
    }

    fn fmt(t: chrono::DateTime<chrono::Utc>) -> String {
        t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
    }

    /// Signs the fixture under a delegation built per `case`; returns what
    /// the verifier says.
    fn run(case: Case) -> DelegationView {
        let pki = Pki::load(&root().join("pki")).expect("run scripts/make-pki.sh");
        let engine = Engine::new(&pki, None).unwrap();
        let key = |name: &str| SigningKey::from_pkcs8_pem(&pki.get(&format!("{name}.key")).unwrap()).unwrap();
        let chain = |name: &str| signer::x509::pem_chain_to_der(&pki.get(&format!("{name}.chain.pem")).unwrap()).unwrap();
        let did = |k: &SigningKey| keys::did_key(&k.verifying_key().to_bytes());
        let (participant, agent) = (key("participant"), key("agent"));

        let now = chrono::Utc::now();
        let request = DelegationRequest {
            agent: did(&agent),
            principal: None,
            scope: Scope { domain: "identity".into(), production: SHOOT.into(), uses: case.scope_uses.iter().map(|s| s.to_string()).collect() },
            valid_from: fmt(now - chrono::Duration::hours(1)),
            valid_until: fmt(now + chrono::Duration::days(30)),
            status: StatusEntry { list: "http://localhost/status/delegations-1".into(), index: "7".into() },
        };
        let mut vc = delegation_credential("urn:uuid:5d1b7c1e-0000-4000-8000-000000000001", &did(&participant), "mailto:participant@example.com", "req-1", "challenge", &request);
        add_proof(&mut vc, &participant, &fmt(now)).unwrap();
        let principal_only = vc.clone();
        add_proof(&mut vc, &agent, &fmt(now)).unwrap();
        let named = if case.evidence_before_countersign { &principal_only } else { &vc };

        let principal_x5c: Vec<String> = chain(case.principal_cert).iter().map(|c| STANDARD.encode(c)).collect();
        let delegation = json!({
            "delegation": vc,
            "principal_x5c": principal_x5c,
            "status_check": { "statusListCredential": request.status.list, "statusListIndex": "7", "checked_at": fmt(now), "result": "active", "checked_by": "did:web:localhost" },
            "use": { "domain": "identity", "production": SHOOT, "uses": ["editorial"] },
        });

        let original = std::fs::read(root().join("fixtures/sample.jpg")).unwrap();
        let templates = consent::load_templates(&root().join("templates")).unwrap();
        let mut public = Map::new();
        public.insert("permittedUses".into(), json!(case.consent_uses));
        public.insert("territory".into(), json!("GB"));
        let form = ConsentForm { template: "editorial-release".into(), subject_email: "participant@example.com".into(), public, private: Map::new(), valid_until: None };
        let service = SigningKey::from_bytes(&[7u8; 32]);
        let mut consent =
            consent::issue(&templates, &form, "image/jpeg", &original, &service, "did-com-o-tron (test)", case.evidence.then(|| evidence(named))).unwrap().credential;
        add_proof(&mut consent, &key(case.consent_cosigner), &cawg_consent_test::now()).unwrap();

        let referenced = vec!["c2pa.actions.v2".to_string(), DELEGATION_LABEL.to_string(), CONSENT_LABEL.to_string()];
        let wallet = StubWallet::new(&pki.get(&format!("{}.key", case.identity_signer)).unwrap(), chain(case.identity_signer), referenced.clone()).unwrap();
        let identity = IdentityRequest { wallet: Arc::new(wallet), referenced, roles: vec!["cawg.creator".into()] };
        let assertions = vec![(DELEGATION_LABEL.to_string(), delegation), (CONSENT_LABEL.to_string(), json!({ "credentials": [consent] }))];
        let signed = engine.sign_edit_with_assertions("image/jpeg", &original, Some("sample.jpg"), Some(identity), &assertions).unwrap();
        let inspection = engine.inspect("image/jpeg", &signed).unwrap();
        assert_eq!(inspection.validation_state.as_deref(), Some("Trusted"));
        let not_revoked = |_: &str, _: usize| Some(false);
        verify(&inspection, &pki.cawg_root, Some(&not_revoked)).expect("cawg.delegation present")
    }

    fn failed(view: &DelegationView) -> Vec<String> {
        view.verification.iter().filter(|o| !o.pass).map(|o| o.code.clone()).collect()
    }

    #[test]
    fn a_whole_chain_verifies() {
        let view = run(Case::default());
        assert!(view.valid, "{:?}", view.verification);
        assert!(view.consent_ok);
        assert_eq!(view.principal, "mailto:participant@example.com");
        let codes: Vec<&str> = view.verification.iter().map(|o| o.code.as_str()).collect();
        for code in [
            "profile_valid",
            "signatures_valid",
            "principal_verified",
            "agent_match",
            "use_in_scope",
            "in_window",
            "not_revoked",
            "consent.referenced",
            "consent.delegation_evidence",
            "consent.subject_is_principal",
            "consent.agent_proof",
            "consent.uses_in_scope",
            "consent.in_window",
        ] {
            assert!(codes.contains(&format!("cawg.delegation.{code}").as_str()), "missing {code}: {codes:?}");
        }
    }

    #[test]
    fn consent_beyond_the_scope_fails() {
        let view = run(Case { consent_uses: vec!["editorial", "commercial"], ..Default::default() });
        assert_eq!(failed(&view), ["cawg.delegation.consent.uses_in_scope"]);
        assert!(!view.consent_ok);
    }

    #[test]
    fn an_identity_not_signed_by_the_agent_fails() {
        let view = run(Case { identity_signer: "participant", ..Default::default() });
        assert_eq!(failed(&view), ["cawg.delegation.agent_match"]);
    }

    #[test]
    fn a_principal_certificate_for_another_key_fails() {
        let view = run(Case { principal_cert: "agent", ..Default::default() });
        assert_eq!(failed(&view), ["cawg.delegation.principal_verified"]);
    }

    #[test]
    fn consent_without_the_delegation_as_evidence_fails() {
        let view = run(Case { evidence: false, ..Default::default() });
        assert_eq!(failed(&view), ["cawg.delegation.consent.delegation_evidence"]);
    }

    #[test]
    fn consent_not_cosigned_by_the_agent_fails() {
        let view = run(Case { consent_cosigner: "participant", ..Default::default() });
        assert_eq!(failed(&view), ["cawg.delegation.consent.agent_proof"]);
    }

    #[test]
    fn evidence_named_before_the_agent_countersigned_verifies() {
        let view = run(Case { evidence_before_countersign: true, ..Default::default() });
        assert!(view.valid, "{:?}", failed(&view));
    }

    #[test]
    fn evidence_must_be_the_same_delegation() {
        let mut other = json!({ "id": "urn:uuid:x", "proof": [{ "a": 1 }] });
        let vc = json!({ "id": "urn:uuid:x", "proof": [{ "a": 1 }, { "b": 2 }] });
        assert!(same_delegation(&other, &vc));
        other["proof"] = json!([{ "c": 3 }]);
        assert!(!same_delegation(&other, &vc), "a proof the delegation doesn't carry");
        other = json!({ "id": "urn:uuid:y", "proof": [{ "a": 1 }] });
        assert!(!same_delegation(&other, &vc), "another credential");
    }

    #[test]
    fn ai_training_counts_as_a_use() {
        let mut c = json!({ "credentialSubject": { "consent": { "permittedUses": ["editorial"], "aiTraining": "allowed", "digitalReplica": "notAllowed" } } });
        assert_eq!(consent_uses(&c), ["editorial", "aiTraining"]);
        c["credentialSubject"]["consent"] = json!({});
        assert!(consent_uses(&c).is_empty());
    }
}
