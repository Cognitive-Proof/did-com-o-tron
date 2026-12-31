//! The principal identifier (`docs/protocols/cawg-signoff-1.0.md`): the one
//! identifier by which a consent or a grant names a person, and what their
//! certificate must say for it.
//!
//! - A certificate with an email: `mailto:` and that email, nothing else.
//! - One without: the did:key of its own key, or a did:web that it names. A
//!   did:web that it doesn't name is refused, though the protocol allows it:
//!   nobody could tell later, from the file alone, that it was theirs.
//!
//! The name in a certificate is for showing. It never identifies anyone here,
//! since two people can have the same.

use owt_agent::web::Web;
use owt_didcomm::PublicKey;
use signer::x509::LeafCert;

use crate::{keys, signoff::problem};

/// A problem code and why.
pub type Refused = (&'static str, String);

/// The identifier that goes with a certificate. With several, the first.
pub fn of(leaf: &LeafCert) -> String {
    match (leaf.emails.first(), leaf.dids.first()) {
        (Some(email), _) => format!("mailto:{email}"),
        (None, Some(did)) => did.clone(),
        (None, None) => keys::did_key(&leaf.ed25519_key),
    }
}

/// Whether two identifiers are the same: emails whatever their case, DIDs
/// only exactly.
pub fn same(a: &str, b: &str) -> bool {
    match (a.strip_prefix("mailto:"), b.strip_prefix("mailto:")) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => a == b,
    }
}

/// Checks `identifier` against the certificate alone, as anyone who reads a
/// signed file can. For a did:web that is what the CA checked at issuance:
/// before using it, see [`check`].
pub fn supported(identifier: &str, leaf: &LeafCert) -> Result<(), Refused> {
    if !leaf.emails.is_empty() {
        return match leaf.emails.iter().any(|email| same(identifier, &format!("mailto:{email}"))) {
            true => Ok(()),
            false => Err((problem::EMAIL_MISMATCH, format!("{identifier} is not the certificate's email ({})", leaf.emails.join(", ")))),
        };
    }
    if !identifier.starts_with("did:") {
        return Err((problem::EMAIL_MISMATCH, format!("the certificate has no email, so {identifier} can't be checked: use {}", of(leaf))));
    }
    let key = keys::did_key(&leaf.ed25519_key);
    if identifier == key || (!identifier.starts_with("did:key:") && leaf.dids.iter().any(|did| did == identifier)) {
        return Ok(());
    }
    Err((problem::DID_MISMATCH, format!("{identifier} is neither the certificate's key ({key}) nor a DID that it names")))
}

/// Checks `identifier` now: against the certificate and, for a did:web, that
/// its document still lists the certificate's key.
pub async fn check(identifier: &str, leaf: &LeafCert, web: &Web) -> Result<(), Refused> {
    supported(identifier, leaf)?;
    if !identifier.starts_with("did:") || identifier.starts_with("did:key:") {
        return Ok(());
    }
    if !identifier.starts_with("did:web:") {
        return Err((problem::DID_UNAVAILABLE, format!("{identifier}: only did:key and did:web are supported")));
    }
    // Fetched each time: it can change
    let document = web.did_web(identifier).await.map_err(|e| (problem::DID_UNAVAILABLE, format!("{identifier} can't be read: {e}")))?;
    let key = PublicKey::Ed25519(leaf.ed25519_key);
    let listed = document.assertion_method.iter().filter_map(|id| document.verification_method(id)).any(|vm| vm.key == key);
    match listed {
        true => Ok(()),
        false => Err((problem::DID_MISMATCH, format!("{identifier} no longer lists the certificate's key under assertionMethod"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(emails: &[&str], dids: &[&str]) -> LeafCert {
        let all = |list: &[&str]| list.iter().map(|s| s.to_string()).collect();
        LeafCert { ed25519_key: [7; 32], emails: all(emails), dids: all(dids), common_name: Some("Zoë Specimen".into()), pseudonym: None }
    }

    #[test]
    fn an_email_certificate_is_known_by_its_email_only() {
        let leaf = leaf(&["pat@example.com"], &["did:web:pat.example"]);
        assert_eq!(of(&leaf), "mailto:pat@example.com");
        assert!(supported("mailto:Pat@Example.com", &leaf).is_ok());
        let key = keys::did_key(&leaf.ed25519_key);
        for other in ["mailto:sam@example.com", "did:web:pat.example", &key, "pat@example.com", ""] {
            assert_eq!(supported(other, &leaf).unwrap_err().0, problem::EMAIL_MISMATCH, "{other}");
        }
    }

    #[test]
    fn one_without_an_email_is_known_by_its_key_or_a_did_that_it_names() {
        let named = leaf(&[], &["did:web:pat.example"]);
        let unnamed = leaf(&[], &[]);
        let key = keys::did_key(&named.ed25519_key);
        assert_eq!(of(&named), "did:web:pat.example");
        assert_eq!(of(&unnamed), key);
        assert!(supported("did:web:pat.example", &named).is_ok());
        assert!(supported(&key, &named).is_ok() && supported(&key, &unnamed).is_ok());

        let other = keys::did_key(&[8; 32]);
        for wrong in [other.as_str(), "did:web:PAT.example", "did:web:pat.example#key", "did:web:sam.example"] {
            assert_eq!(supported(wrong, &named).unwrap_err().0, problem::DID_MISMATCH, "{wrong}");
        }
        assert_eq!(supported("did:web:pat.example", &unnamed).unwrap_err().0, problem::DID_MISMATCH);
        assert_eq!(supported("mailto:pat@example.com", &unnamed).unwrap_err().0, problem::EMAIL_MISMATCH);
        // A CA that named somebody else's key
        assert!(supported(&other, &leaf(&[], &[&other])).is_err());
        // Nor is a name an identifier
        assert!(supported("Zoë Specimen", &unnamed).is_err());
    }

    #[test]
    fn only_emails_ignore_case() {
        assert!(same("mailto:Pat@example.com", "mailto:pat@Example.com"));
        assert!(!same("did:key:z6MkA", "did:key:z6Mka"));
        assert!(!same("mailto:did:key:z", "did:key:z"));
    }
}
