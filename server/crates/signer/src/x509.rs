//! Our own X.509 checks for CAWG identity signers.
//!
//! c2pa-rs's CAWG X.509 trust model is not fully enforced (see PLAN.md,
//! risk 4), so did-com-o-tron checks a wallet's certificate chain itself
//! before signing with it, and again on the signed output.

use anyhow::{anyhow, bail, Context as _, Result};
use x509_parser::{extensions::GeneralName, prelude::*};

/// OID of the Ed25519 public-key algorithm.
const ED25519_OID: &str = "1.3.101.112";
/// OID of the `pseudonym` subject attribute.
const PSEUDONYM_OID: &str = "2.5.4.65";

/// What we learn from a verified identity signer's leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafCert {
    pub ed25519_key: [u8; 32],
    /// rfc822Name subject alternative names.
    pub emails: Vec<String>,
    /// DIDs among the uniformResourceIdentifier subject alternative names.
    pub dids: Vec<String>,
    pub common_name: Option<String>,
    /// A professional name, such as a stage name, that the certificate shows
    /// instead of a legal name.
    pub pseudonym: Option<String>,
}

impl LeafCert {
    /// The name to show for its holder, which says so when it isn't a legal name.
    pub fn shown_name(&self) -> Option<String> {
        match (&self.pseudonym, &self.common_name) {
            (Some(p), Some(cn)) if p != cn => Some(format!("{cn}, {p} (professional name)")),
            (Some(p), _) => Some(format!("{p} (professional name)")),
            (None, cn) => cn.clone(),
        }
    }
}

/// Splits a PEM certificate chain into DER certificates, leaf first.
pub fn pem_chain_to_der(chain_pem: &str) -> Result<Vec<Vec<u8>>> {
    let ders: Vec<Vec<u8>> = x509_parser::pem::Pem::iter_from_buffer(chain_pem.as_bytes())
        .map(|p| p.map(|p| p.contents).map_err(|e| anyhow!("PEM: {e}")))
        .collect::<Result<_>>()?;
    if ders.is_empty() {
        bail!("no certificates in PEM chain");
    }
    Ok(ders)
}

/// The local trust profile accepts complete, direct DER CRLs only.
#[derive(Debug)]
pub struct StatusUnavailable;
impl std::fmt::Display for StatusUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("certificate status unavailable")
    }
}
impl std::error::Error for StatusUnavailable {}

fn listed(cert: &X509Certificate, issuer: &X509Certificate, der: &[u8], now: ASN1Time) -> Result<bool> {
    let (rest, crl) = CertificateRevocationList::from_der(der)?;
    if !rest.is_empty() || crl.issuer() != issuer.subject() || cert.issuer() != issuer.subject()
        || !issuer.is_ca() || !issuer.key_usage()?.is_some_and(|ku| ku.value.crl_sign())
        || crl.last_update() > now || now.timestamp() - crl.last_update().timestamp() >= 86400
        || !crl.next_update().is_some_and(|end| end > now)
        || crl.extensions().iter().any(|e| e.critical || matches!(e.oid.to_id_string().as_str(), "2.5.29.27" | "2.5.29.28"))
        || crl.iter_revoked_certificates().any(|r| r.extensions().iter().any(|e| e.critical || e.oid.to_id_string() == "2.5.29.29"))
    {
        bail!("unsupported, stale or mismatched CRL");
    }
    crl.verify_signature(issuer.public_key())?;
    let revoked = crl.iter_revoked_certificates().any(|r| r.user_certificate == cert.serial);
    Ok(revoked)
}

/// The CRLs there are: a file for each issuer, in `CAWG_CRL_PATH`. One that
/// can't be read is missed only by certificates of its issuer.
fn crls() -> Vec<Vec<u8>> {
    use std::{env, path::PathBuf};
    let paths = match env::var_os("CAWG_CRL_PATH").filter(|v| !v.is_empty()) {
        Some(paths) => env::split_paths(&paths).collect(),
        None => vec![env::var_os("PKI_DIR").map(PathBuf::from).unwrap_or_else(crate::Pki::default_dir).join("cawg-root.crl")],
    };
    paths.iter().filter_map(|path| std::fs::read(path).ok()).collect()
}

/// Whether a CRL by `issuer` lists `cert`. An error if none by it is good.
fn revoked(cert: &X509Certificate, issuer: &X509Certificate, crls: &[Vec<u8>], now: ASN1Time) -> Result<bool> {
    let results: Vec<bool> = crls.iter().filter_map(|der| listed(cert, issuer, der, now).ok()).collect();
    if results.is_empty() {
        return Err(anyhow!("no current CRL by {}", issuer.subject()).context(StatusUnavailable));
    }
    Ok(results.contains(&true))
}

/// Verifies `chain` (DER, leaf first) up to `root_pem`:
/// - each certificate is signed by the next, and the last by the root;
/// - each certificate but the root is on no CRL of its issuer, which has one;
/// - every certificate, root included, is within its validity period;
/// - the leaf is not a CA and has an Ed25519 key.
///
/// Returns the leaf's key, emails, DIDs and common name.
pub fn verify_chain(chain: &[Vec<u8>], root_pem: &str) -> Result<LeafCert> {
    if chain.is_empty() {
        bail!("empty certificate chain");
    }
    let root = pem_chain_to_der(root_pem)?.remove(0);
    let mut certs: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    if certs.last() != Some(&root.as_slice()) {
        certs.push(&root);
    }
    let parsed = certs
        .iter()
        .map(|der| X509Certificate::from_der(der).map(|(_, c)| c).map_err(|e| anyhow!("certificate: {e}")))
        .collect::<Result<Vec<_>>>()?;

    for pair in parsed.windows(2) {
        pair[0]
            .verify_signature(Some(pair[1].public_key()))
            .map_err(|_| anyhow!("certificate chain does not verify to the trusted root"))?;
    }
    let crls = crls();
    for pair in parsed.windows(2) {
        if revoked(&pair[0], &pair[1], &crls, ASN1Time::now())? {
            bail!("certificate revoked: {}", pair[0].subject());
        }
    }
    for cert in &parsed {
        if !cert.validity().is_valid() {
            bail!("certificate {} is outside its validity period", cert.subject());
        }
    }
    let leaf = &parsed[0];
    if leaf.is_ca() {
        bail!("identity signer certificate is a CA certificate");
    }
    leaf_cert(leaf)
}

/// Reads the key, emails, DIDs and names from a leaf certificate, without
/// verifying its chain.
pub fn leaf_info(der: &[u8]) -> Result<LeafCert> {
    let (_, cert) = X509Certificate::from_der(der).map_err(|e| anyhow!("certificate: {e}"))?;
    leaf_cert(&cert)
}

fn leaf_cert(cert: &X509Certificate) -> Result<LeafCert> {
    let spki = cert.public_key();
    if spki.algorithm.algorithm.to_id_string() != ED25519_OID {
        bail!("identity signer certificate is not Ed25519");
    }
    let ed25519_key: [u8; 32] = spki.subject_public_key.data.as_ref().try_into().context("Ed25519 key length")?;
    let (mut emails, mut dids) = (vec![], vec![]);
    for name in cert.subject_alternative_name().ok().flatten().iter().flat_map(|san| &san.value.general_names) {
        match name {
            GeneralName::RFC822Name(email) => emails.push(email.to_string()),
            GeneralName::URI(uri) if uri.starts_with("did:") => dids.push(uri.to_string()),
            _ => {}
        }
    }
    let common_name = cert.subject().iter_common_name().next().and_then(|cn| cn.as_str().ok()).map(str::to_string);
    let mut attributes = cert.subject().iter_attributes();
    let pseudonym = attributes.find(|a| a.attr_type().to_id_string() == PSEUDONYM_OID).and_then(|a| a.as_str().ok()).map(str::to_string);
    Ok(LeafCert { ed25519_key, emails, dids, common_name, pseudonym })
}

#[cfg(test)]
mod crl_tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};

    #[test]
    fn complete_crl_decisions() {
        let trust: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../docs/protocols/revision-3-vectors/trust.json"
        )).unwrap();
        let decode = |name: &str| STANDARD.decode(trust[name].as_str().unwrap()).unwrap();
        let root = decode("root");
        let leaf = decode("wallet_leaf");
        let issuer = X509Certificate::from_der(&root).unwrap().1;
        let cert = X509Certificate::from_der(&leaf).unwrap().1;
        let time = |offset| ASN1Time::from_timestamp(trust["now"].as_i64().unwrap() + offset).unwrap();
        let mut active = decode("active_crl");
        assert!(!listed(&cert, &issuer, &active, time(0)).unwrap());
        assert!(listed(&cert, &issuer, &decode("revoked_crl"), time(0)).unwrap());
        assert!(listed(&cert, &issuer, &[], time(0)).is_err());
        assert!(listed(&cert, &issuer, &active, time(3590)).is_err());
        assert!(listed(&cert, &issuer, &active, time(-11)).is_err());
        // Among others: any list by the issuer that says so revokes it
        let check = |crls: &[&[u8]]| revoked(&cert, &issuer, &crls.iter().map(|c| c.to_vec()).collect::<Vec<_>>(), time(0));
        assert!(!check(&[b"other", &active]).unwrap());
        assert!(check(&[&active, &decode("revoked_crl")]).unwrap());
        assert!(check(&[b"other"]).unwrap_err().is::<StatusUnavailable>());
        *active.last_mut().unwrap() ^= 1;
        assert!(listed(&cert, &issuer, &active, time(0)).is_err());
        assert!(check(&[&active]).unwrap_err().is::<StatusUnavailable>());
    }
}
