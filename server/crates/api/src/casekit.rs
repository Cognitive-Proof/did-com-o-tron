//! Builds signed test assets for flows 1–3, each with one thing changed, so
//! the verifier can be checked case by case (the `make-cases` binary,
//! `scripts/run-cases.sh` and the unit tests). Everything is really signed
//! with the test PKI: only the credentials and assertions are assembled
//! here instead of over DIDComm.

use std::{path::Path, sync::Arc};

use anyhow::{Context as _, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use cawg_consent_test::add_proof;
use didcomm_agent::{
    keys,
    signoff::{delegation_credential, DelegationRequest, Scope, StatusEntry, DELEGATION_LABEL},
    status::StatusAuthority,
};
use ed25519_dalek::{pkcs8::DecodePrivateKey, SigningKey};
use serde_json::{json, Map, Value};
use signer::{wallet::StubWallet, Engine, IdentityRequest, Pki};

use crate::{
    consent::{self, ConsentForm, CONSENT_LABEL},
    delegated,
};

pub const SHOOT: &str = "urn:example:production:summer-shoot";
const STATUS_LIST: &str = "delegations-1";
const ORIGIN: &str = "http://localhost:8080";
const STATUS_INDEX: usize = 7;

/// What to build. The default is flow 2 with consent, all correct.
#[derive(Debug, Clone)]
pub struct Case {
    /// 1: the participant signs (no delegation). 2: did-com-o-tron's agent
    /// (`agent`). 3: a remote agent (`remote-agent`).
    pub flow: u8,
    pub consent: bool,
    /// Of the delegation and of the use. The consent is always `identity`.
    pub domain: String,
    pub scope_uses: Vec<String>,
    pub consent_uses: Vec<String>,
    /// The use claimed for this asset in `cawg.delegation`.
    pub use_production: String,
    pub use_uses: Vec<String>,
    /// Overrides: which PKI identity signs the identity assertion, which
    /// certificate is carried as the principal's, who cosigns the consent.
    pub identity_signer: Option<String>,
    pub principal_cert: Option<String>,
    pub consent_cosigner: Option<String>,
    /// The consent carries the delegation as evidence.
    pub evidence: bool,
    /// The consent names the delegation before the agent countersigned it.
    pub evidence_before_countersign: bool,
    /// The agent's proof on the delegation.
    pub agent_proof: bool,
    pub window_days: i64,
    pub onward_delegation: bool,
    /// Edit the delegation after both proofs (widens the scope).
    pub tamper_delegation: bool,
    /// Days after the delegation starts that the signer says it checked
    /// status (`status_check.checked_at`).
    pub checked_after_days: i64,
    /// The identity assertion references `cawg.delegation`.
    pub reference_delegation: bool,
    /// The grant's status bit is set in the case's status list.
    pub revoked: bool,
    /// The delegation names who signs its status list.
    pub status_issuer: bool,
    /// Someone else signs a status list in the authority's name.
    pub forged_list: bool,
}

impl Default for Case {
    fn default() -> Self {
        Self {
            flow: 2,
            consent: true,
            domain: "identity".into(),
            scope_uses: vec!["editorial".into(), "archival".into()],
            consent_uses: vec!["editorial".into()],
            use_production: SHOOT.into(),
            use_uses: vec!["editorial".into()],
            identity_signer: None,
            principal_cert: None,
            consent_cosigner: None,
            evidence: true,
            evidence_before_countersign: false,
            agent_proof: true,
            window_days: 30,
            onward_delegation: false,
            tamper_delegation: false,
            checked_after_days: 0,
            reference_delegation: true,
            revoked: false,
            status_issuer: true,
            forged_list: false,
        }
    }
}

/// A built case: the signed asset and the status list a reader would fetch.
pub struct Built {
    pub signed: Vec<u8>,
    pub status_list: Value,
    /// The DID document of who signs it.
    pub status_did: Value,
    pub delegation: Option<Value>,
    pub consent: Option<Value>,
}

/// The test PKI and the engine that signs with it.
pub struct Kit {
    pub pki: Pki,
    pub engine: Engine,
    templates: Vec<consent::Template>,
    original: Vec<u8>,
    service: SigningKey,
    status: StatusAuthority,
}

impl Kit {
    /// `root`: the repository (with `pki/`, `templates/`, `fixtures/`).
    pub fn new(root: &Path) -> Result<Self> {
        let pki = Pki::load(&root.join("pki")).context("run scripts/make-pki.sh")?;
        let engine = Engine::new(&pki, None)?;
        let templates = consent::load_templates(&root.join("templates"))?;
        let original = std::fs::read(root.join("fixtures/sample.jpg"))?;
        let service = match pki.get("service-ed25519.key") {
            Ok(pem) => SigningKey::from_pkcs8_pem(&pem).map_err(|e| anyhow::anyhow!("service key: {e}"))?,
            Err(_) => SigningKey::from_bytes(&[7u8; 32]),
        };
        let status = StatusAuthority::new(ORIGIN, SigningKey::from_bytes(&[8u8; 32]), &service)?;
        Ok(Self { pki, engine, templates, original, service, status })
    }

    fn key(&self, name: &str) -> Result<SigningKey> {
        SigningKey::from_pkcs8_pem(&self.pki.get(&format!("{name}.key"))?).map_err(|e| anyhow::anyhow!("{name}.key: {e}"))
    }

    fn chain(&self, name: &str) -> Result<Vec<Vec<u8>>> {
        signer::x509::pem_chain_to_der(&self.pki.get(&format!("{name}.chain.pem"))?)
    }

    pub fn build(&self, case: &Case) -> Result<Built> {
        let did = |k: &SigningKey| keys::did_key(&k.verifying_key().to_bytes());
        let fmt = |t: chrono::DateTime<chrono::Utc>| t.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let participant = self.key("participant")?;
        let agent_name = match case.flow {
            1 => "participant",
            2 => "agent",
            _ => "remote-agent",
        };
        let agent = self.key(agent_name)?;
        let now = chrono::Utc::now();
        let from = now - chrono::Duration::hours(1);
        let list_url = self.status.list_url(STATUS_LIST);

        // The delegation (flows 2 and 3).
        let mut delegation = None;
        let mut named = None;
        if case.flow != 1 {
            let request = DelegationRequest {
                agent: did(&agent),
                principal: None,
                scope: Scope { domain: case.domain.clone(), production: SHOOT.into(), uses: case.scope_uses.clone() },
                valid_from: fmt(from),
                valid_until: fmt(from + chrono::Duration::days(case.window_days)),
                status: StatusEntry { list: list_url.clone(), index: STATUS_INDEX.to_string(), issuer: self.status.did.clone() },
            };
            let mut vc = delegation_credential(
                "urn:uuid:5d1b7c1e-0000-4000-8000-000000000001",
                &did(&participant),
                "mailto:participant@example.com",
                "req-1",
                "challenge",
                &request,
            );
            if case.onward_delegation {
                vc["credentialSubject"]["onwardDelegation"] = json!(true);
            }
            if !case.status_issuer {
                vc["credentialStatus"].as_object_mut().context("credentialStatus")?.remove("statusListIssuer");
            }
            add_proof(&mut vc, &participant, &fmt(now))?;
            let principal_only = vc.clone();
            if case.agent_proof {
                add_proof(&mut vc, &agent, &fmt(now))?;
            }
            if case.tamper_delegation {
                vc["credentialSubject"]["scope"]["uses"] = json!(["editorial", "archival", "commercial"]);
            }
            named = Some(if case.evidence_before_countersign { principal_only } else { vc.clone() });
            delegation = Some(vc);
        }

        // Consent: issued by did-com-o-tron; cosigned by the participant
        // (flow 1) or by the agent with the delegation as evidence.
        let mut consent_vc = None;
        if case.consent {
            let mut public = Map::new();
            public.insert("permittedUses".into(), json!(case.consent_uses));
            public.insert("territory".into(), json!("GB"));
            let form = ConsentForm {
                template: "editorial-release".into(),
                subject: "participant@example.com".into(),
                public,
                private: Map::new(),
                valid_until: None,
            };
            let evidence = named.as_ref().filter(|_| case.evidence).map(delegated::evidence);
            let mut vc = consent::issue(&self.templates, &form, "image/jpeg", &self.original, &self.service, "did-com-o-tron (cases)", evidence)?.credential;
            let cosigner = case.consent_cosigner.clone().unwrap_or_else(|| agent_name.to_string());
            add_proof(&mut vc, &self.key(&cosigner)?, &cawg_consent_test::now())?;
            consent_vc = Some(vc);
        }

        // Assertions and the identity assertion.
        let mut assertions = Vec::new();
        let mut referenced = vec!["c2pa.actions.v2".to_string()];
        if let Some(vc) = &delegation {
            let principal = case.principal_cert.clone().unwrap_or_else(|| "participant".into());
            let x5c: Vec<String> = self.chain(&principal)?.iter().map(|c| STANDARD.encode(c)).collect();
            let checked_at = fmt(from + chrono::Duration::days(case.checked_after_days) + chrono::Duration::minutes(30));
            assertions.push((
                DELEGATION_LABEL.to_string(),
                json!({
                    "delegation": vc,
                    "principal_x5c": x5c,
                    "status_check": {
                        "statusListCredential": list_url, "statusListIndex": STATUS_INDEX.to_string(),
                        "checked_at": checked_at, "result": "active", "checked_by": "did:web:localhost%3A8080"
                    },
                    "use": { "domain": case.domain, "production": case.use_production, "uses": case.use_uses },
                }),
            ));
            if case.reference_delegation {
                referenced.push(DELEGATION_LABEL.to_string());
            }
        }
        if let Some(vc) = &consent_vc {
            assertions.push((CONSENT_LABEL.to_string(), json!({ "credentials": [vc] })));
            referenced.push(CONSENT_LABEL.to_string());
        }
        let signer_name = case.identity_signer.clone().unwrap_or_else(|| agent_name.to_string());
        let wallet = StubWallet::new(&self.pki.get(&format!("{signer_name}.key"))?, self.chain(&signer_name)?, referenced.clone())?;
        let identity = IdentityRequest { wallet: Arc::new(wallet), referenced, roles: vec!["cawg.creator".into()] };
        let signed = self.engine.sign_edit_with_assertions("image/jpeg", &self.original, Some("sample.jpg"), Some(identity), &assertions)?;

        let revoked: Vec<usize> = if case.revoked { vec![STATUS_INDEX] } else { vec![] };
        // A forger has the authority's DID and URL, but not its key
        let forger = StatusAuthority::new(ORIGIN, SigningKey::from_bytes(&[9u8; 32]), &self.service)?;
        let status_list = if case.forged_list { &forger } else { &self.status }.list(STATUS_LIST, &revoked)?;
        Ok(Built { signed, status_list, status_did: self.status.document(), delegation, consent: consent_vc })
    }
}

/// The named cases `make-cases` writes, with the code each must report and
/// whether the asset as a whole verifies.
pub fn catalogue() -> Vec<(&'static str, Case, &'static str, bool)> {
    let d = Case::default;
    let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    vec![
        ("flow1_consent", Case { flow: 1, ..d() }, "cawg.consent.credential.participant_match", true),
        ("flow2", Case { consent: false, ..d() }, "cawg.delegation.agent_match", true),
        ("flow2_consent", d(), "cawg.delegation.consent.agent_proof", true),
        ("flow3_consent", Case { flow: 3, ..d() }, "cawg.delegation.principal_verified", true),
        ("flow3_evidence_not_countersigned", Case { flow: 3, evidence_before_countersign: true, ..d() }, "FAIL cawg.delegation.consent.delegation_evidence", false),
        ("not_revoked", d(), "cawg.delegation.not_revoked", true),
        ("revoked", Case { revoked: true, ..d() }, "cawg.delegation.revoked", false),
        ("status_list_forged", Case { forged_list: true, ..d() }, "cawg.delegation.status_unchecked", true),
        ("no_status_issuer", Case { status_issuer: false, ..d() }, "FAIL cawg.delegation.profile_valid", false),
        ("consent_beyond_scope", Case { consent_uses: s(&["editorial", "commercial"]), ..d() }, "FAIL cawg.delegation.consent.uses_in_scope", false),
        ("consent_other_domain", Case { domain: "asset".into(), ..d() }, "FAIL cawg.delegation.consent.domain_in_scope", false),
        ("use_other_production", Case { use_production: "urn:example:production:other".into(), ..d() }, "FAIL cawg.delegation.use_in_scope", false),
        ("use_extra", Case { use_uses: s(&["editorial", "commercial"]), ..d() }, "FAIL cawg.delegation.use_in_scope", false),
        ("wrong_agent", Case { identity_signer: Some("remote-agent".into()), ..d() }, "FAIL cawg.delegation.agent_match", false),
        ("forged_principal", Case { principal_cert: Some("agent".into()), ..d() }, "FAIL cawg.delegation.principal_verified", false),
        ("delegation_tampered", Case { tamper_delegation: true, ..d() }, "FAIL cawg.delegation.signatures_valid", false),
        ("no_agent_proof", Case { agent_proof: false, consent: false, ..d() }, "FAIL cawg.delegation.signatures_valid", false),
        ("window_too_long", Case { window_days: 60, ..d() }, "FAIL cawg.delegation.profile_valid", false),
        ("onward_delegation", Case { onward_delegation: true, ..d() }, "FAIL cawg.delegation.profile_valid", false),
        ("checked_after_window", Case { checked_after_days: 40, ..d() }, "FAIL cawg.delegation.in_window", false),
        ("delegation_unreferenced", Case { reference_delegation: false, ..d() }, "FAIL cawg.delegation.agent_match", false),
        ("consent_no_evidence", Case { evidence: false, ..d() }, "FAIL cawg.delegation.consent.delegation_evidence", false),
        ("consent_not_by_agent", Case { consent_cosigner: Some("participant".into()), ..d() }, "FAIL cawg.delegation.consent.agent_proof", false),
        ("flow1_wrong_participant", Case { flow: 1, consent_cosigner: Some("remote-agent".into()), ..d() }, "FAIL cawg.consent.credential.participant_proof_missing", false),
    ]
}
