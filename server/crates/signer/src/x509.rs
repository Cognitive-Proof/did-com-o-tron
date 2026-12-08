//! Our own X.509 checks for CAWG identity signers.
//!
//! c2pa-rs's CAWG X.509 trust model is not fully enforced (see PLAN.md,
//! risk 4), so did-com-o-tron checks a wallet's certificate chain itself
//! before signing with it, and again on the signed output.

use anyhow::{anyhow, bail, Context as _, Result};
use x509_parser::{extensions::GeneralName, prelude::*};

/// OID of the Ed25519 public-key algorithm.
const ED25519_OID: &str = "1.3.101.112";

/// What we learn from a verified identity signer's leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafCert {
    pub ed25519_key: [u8; 32],
    /// rfc822Name subject alternative names.
    pub emails: Vec<String>,
    pub common_name: Option<String>,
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

/// Verifies `chain` (DER, leaf first) up to `root_pem`:
/// - each certificate is signed by the next, and the last by the root;
/// - every certificate, root included, is within its validity period;
/// - the leaf is not a CA and has an Ed25519 key.
///
/// Returns the leaf's key, emails and common name.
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

/// Reads the key, emails and common name from a leaf certificate, without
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
    let emails = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|n| match n {
                    GeneralName::RFC822Name(e) => Some(e.to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let common_name = cert.subject().iter_common_name().next().and_then(|cn| cn.as_str().ok()).map(str::to_string);
    Ok(LeafCert { ed25519_key, emails, common_name })
}
