//! Verifies any asset: C2PA, CAWG identity, consent (consent-a-tron's
//! `verify_asset`) and delegation (the chain human → agent → consent, see
//! [`crate::delegated`]), in one report. Used by `POST /api/verify`, the
//! `verify` binary and the case logs.
//!
//! This is the `cawg.delegation` extension of `verify_asset`: consent-a-tron
//! checks consent as if the participant signed the identity assertion; when
//! the asset carries a valid delegation chain, its participant outcomes are
//! superseded by the chain's consent checks.

use std::path::Path;

use anyhow::Result;
use cawg_consent_test::{
    status_bit,
    verify::{verify_asset, Inputs},
    verify_proofs,
};
use serde::Serialize;
use serde_json::Value;
use signer::{Engine, IdentitySummary};

use crate::{
    consent::{ConsentView, OutcomeView},
    delegated::{self, DelegationView},
};

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub has_manifest: bool,
    pub active_manifest: Option<String>,
    /// `Invalid`, `Valid` or `Trusted`.
    pub c2pa_state: Option<String>,
    pub error: Option<String>,
    pub identities: Vec<IdentitySummary>,
    pub consent: Vec<ConsentReport>,
    pub delegation: Option<DelegationView>,
    /// Where the delegation's status came from: `live` (did-com-o-tron's
    /// own list), `file` (a list supplied by the reader), `unchecked`, or
    /// `none` (no delegation).
    pub status_source: String,
    pub valid: bool,
    pub manifest_store: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConsentReport {
    pub id: String,
    pub issuer: String,
    pub subject: String,
    pub public_terms: Value,
    pub outcomes: Vec<OutcomeView>,
    pub valid: bool,
}

type Lookup<'l> = Box<dyn Fn(&str, usize) -> Option<bool> + 'l>;

/// How to look up a delegation's status.
pub enum Status<'a> {
    /// Not checked (offline reader).
    Unchecked,
    /// A Bitstring Status List credential the reader fetched or was given.
    List(&'a Value),
    /// A lookup (did-com-o-tron's own lists).
    Live(delegated::StatusLookup<'a>),
}

/// Verifies `asset`. `consent_root` holds consent-a-tron's `schemas/`.
/// `agreement`: a revealed private agreement (`{ salt, agreement }`).
pub fn verify(engine: &Engine, consent_root: &Path, format: &str, asset: &[u8], status: Status, agreement: Option<Value>) -> Result<Report> {
    let inspection = engine.inspect(format, asset)?;
    let (lookup, status_source): (Option<Lookup>, &str) = match &status {
        Status::Unchecked => (None, "unchecked"),
        Status::List(list) => match list_lookup(list) {
            Some(f) => (Some(f), "file"),
            None => (None, "unchecked"),
        },
        Status::Live(f) => (Some(Box::new(move |u: &str, i: usize| f(u, i))), "live"),
    };
    let delegation = delegated::verify(&inspection, engine.cawg_root(), lookup.as_deref());

    let has_consent = inspection.manifest_store.as_ref().is_some_and(|s| s.to_string().contains(crate::consent::CONSENT_LABEL));
    let mut consent = Vec::new();
    if has_consent {
        let inputs = Inputs { agreement, ..Default::default() };
        let report = verify_asset(consent_root, format, asset, &inputs)?;
        for c in &report.credentials {
            let mut outcomes = ConsentView::verified_credential(c);
            if let Some(chain) = &delegation {
                outcomes = delegated::merge_consent_outcomes(outcomes, chain);
            }
            let valid = outcomes.iter().all(|o| o.pass);
            consent.push(ConsentReport {
                id: c.id.clone(),
                issuer: c.issuer.clone(),
                subject: c.subject.clone(),
                public_terms: c.public_terms.clone(),
                outcomes,
                valid,
            });
        }
    }

    let identities_ok = inspection.identities.iter().all(|i| i.status != "invalid" && i.chain_ok);
    let valid = inspection.has_manifest
        && inspection.validation_state.as_deref() != Some("Invalid")
        && inspection.error.is_none()
        && identities_ok
        && consent.iter().all(|c| c.valid)
        && delegation.as_ref().is_none_or(|d| d.valid);
    // A lookup may not cover the delegation's list (Live only knows ours).
    let status_source = match &delegation {
        None => "none",
        Some(d) if d.verification.iter().any(|o| o.code.ends_with(".status_unchecked")) => "unchecked",
        Some(_) => status_source,
    };
    Ok(Report {
        has_manifest: inspection.has_manifest,
        active_manifest: inspection.active_manifest,
        c2pa_state: inspection.validation_state,
        error: inspection.error,
        identities: inspection.identities,
        consent,
        delegation,
        status_source: status_source.into(),
        valid,
        manifest_store: inspection.manifest_store,
    })
}

/// A lookup over a status list credential, if its issuer's proof verifies.
fn list_lookup(list: &Value) -> Option<Lookup<'static>> {
    let proofs = verify_proofs(list).ok()?;
    let issuer = list["issuer"].as_str()?;
    if !(proofs.len() == 1 && proofs[0].valid && cawg_consent_test::did_of_vm(&proofs[0].verification_method) == issuer) {
        return None;
    }
    let id = list["id"].as_str()?.to_string();
    let encoded = list["credentialSubject"]["encodedList"].as_str()?.to_string();
    Some(Box::new(move |url: &str, index: usize| (url == id).then(|| status_bit(&encoded, index).ok()).flatten()))
}

/// The report as text, one check per line (like consent-a-tron's `verify`).
pub fn render(report: &Report) -> String {
    let mut out = String::new();
    let mut line = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };
    let row = |pass: bool, code: &str, explanation: &str| format!("  {} {:<52} {}", if pass { "ok  " } else { "FAIL" }, code, explanation);
    line(format!("C2PA manifest: {}", report.c2pa_state.as_deref().unwrap_or(if report.has_manifest { "unreadable" } else { "none" })));
    if let Some(e) = &report.error {
        line(format!("  error  {e}"));
    }
    for id in &report.identities {
        line(format!("\nIdentity {}: {} ({})", id.label, id.signer.as_deref().unwrap_or("?"), id.sig_type));
        line(format!("  emails: {}  roles: {}  covers: {}", id.emails.join(", "), id.roles.join(", "), id.referenced.join(", ")));
        line(row(id.status != "invalid", "cawg.identity.status", &id.status));
        line(row(id.chain_ok, "cawg.identity.x509_chain", id.chain_error.as_deref().unwrap_or("chains to the CAWG root")));
    }
    if let Some(d) = &report.delegation {
        line(format!("\nDelegation {}: {} → {}", d.grant_id, d.principal, d.agent));
        for o in &d.verification {
            line(row(o.pass, &o.code, &o.explanation));
        }
        line(format!("  => cawg.delegation.{}", if d.valid { "valid" } else { "invalid" }));
    }
    for (i, c) in report.consent.iter().enumerate() {
        line(format!("\nConsent credential {i}: {}", c.id));
        line(format!("  subject: {}  public terms: {}", c.subject, c.public_terms));
        for o in &c.outcomes {
            line(row(o.pass, &o.code, &o.explanation));
        }
        line(format!("  => cawg.consent.credential.{}", if c.valid { "valid" } else { "invalid" }));
    }
    line(format!("\nstatus: {}", report.status_source));
    line(format!("=> {}", if report.valid { "valid" } else { "invalid" }));
    out
}

#[cfg(test)]
mod tests {
    //! Every case in [`crate::casekit::catalogue`] reports its code and
    //! verifies (or not) as expected.

    use std::path::PathBuf;

    use super::*;
    use crate::casekit::{catalogue, Kit};

    #[test]
    fn every_case_reports_as_expected() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let kit = Kit::new(&root).unwrap();
        let mut wrong = Vec::new();
        for (name, case, code, valid) in catalogue() {
            let built = kit.build(&case).unwrap();
            let report = verify(&kit.engine, &root, "image/jpeg", &built.signed, Status::List(&built.status_list), None).unwrap();
            let text = render(&report);
            if !text.contains(code) || report.valid != valid {
                wrong.push(format!("{name}: wanted {code} and valid={valid}\n{text}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
    }

    #[test]
    fn offline_status_is_unchecked() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let kit = Kit::new(&root).unwrap();
        let built = kit.build(&crate::casekit::Case { revoked: true, ..Default::default() }).unwrap();
        let report = verify(&kit.engine, &root, "image/jpeg", &built.signed, Status::Unchecked, None).unwrap();
        assert!(report.valid);
        assert!(render(&report).contains("cawg.delegation.status_unchecked"));
    }
}
