//! Decoding and checking the bytes a wallet is asked to sign.
//!
//! For a `cawg.x509.cose` identity assertion, c2pa-rs asks the credential
//! holder to sign a COSE `Sig_structure`:
//! `["Signature1", protected, external_aad, payload]`, where `payload` is the
//! CBOR CAWG `signer_payload`. A wallet must decode it and check what it is
//! signing before it signs (protocol spec, `sign-request`).

use std::collections::BTreeSet;

use anyhow::{anyhow, bail, Context as _, Result};
use ciborium::Value as Cbor;

pub const CAWG_X509_SIG_TYPE: &str = "cawg.x509.cose";

/// COSE header label for `x5chain`.
const X5CHAIN: i64 = 33;

/// What a `Sig_structure` over a CAWG signer payload says.
#[derive(Debug, Clone)]
pub struct SignerPayloadInfo {
    pub sig_type: String,
    /// Labels of the referenced assertions, e.g. `c2pa.actions.v2`,
    /// `c2pa.hash.data`, `cawg.consent`.
    pub referenced: Vec<String>,
    /// Hashes of the referenced assertions, in the same order.
    pub hashes: Vec<Vec<u8>>,
    /// The `x5chain` from the protected header, if present (DER, leaf first).
    pub x5chain: Option<Vec<Vec<u8>>>,
}

/// Hard-binding assertions (`c2pa.hash.*`) are always referenced by c2pa-rs,
/// so a request doesn't have to announce them.
pub fn is_hard_binding(label: &str) -> bool {
    label.starts_with("c2pa.hash.")
}

/// Decodes a COSE `Sig_structure` over a CAWG signer payload.
pub fn decode(to_be_signed: &[u8]) -> Result<SignerPayloadInfo> {
    let parts = ciborium::from_reader::<Cbor, _>(to_be_signed)
        .context("Sig_structure is not CBOR")?
        .into_array()
        .map_err(|_| anyhow!("Sig_structure is not an array"))?;
    if parts.len() != 4 || parts[0].as_text() != Some("Signature1") {
        bail!("not a COSE Signature1 Sig_structure");
    }

    let protected = parts[1].as_bytes().ok_or_else(|| anyhow!("protected header is not a byte string"))?;
    let x5chain = if protected.is_empty() {
        None
    } else {
        let header: Cbor = ciborium::from_reader(protected.as_slice()).context("protected header")?;
        header
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_integer() == Some(X5CHAIN.into())))
            .map(|(_, v)| match v {
                Cbor::Bytes(b) => Ok(vec![b.clone()]),
                Cbor::Array(a) => a.iter().map(|c| c.as_bytes().cloned().ok_or_else(|| anyhow!("bad x5chain entry"))).collect(),
                _ => bail!("bad x5chain"),
            })
            .transpose()?
    };

    let payload_bytes = parts[3].as_bytes().ok_or_else(|| anyhow!("payload is not a byte string"))?;
    let payload: Cbor = ciborium::from_reader(payload_bytes.as_slice()).context("signer_payload is not CBOR")?;
    let map = payload.as_map().ok_or_else(|| anyhow!("signer_payload is not a map"))?;
    let field = |name: &str| map.iter().find(|(k, _)| k.as_text() == Some(name)).map(|(_, v)| v);

    let sig_type = field("sig_type").and_then(Cbor::as_text).ok_or_else(|| anyhow!("signer_payload has no sig_type"))?.to_string();
    let refs = field("referenced_assertions").and_then(Cbor::as_array).ok_or_else(|| anyhow!("signer_payload has no referenced_assertions"))?;

    let mut referenced = Vec::new();
    let mut hashes = Vec::new();
    for r in refs {
        let m = r.as_map().ok_or_else(|| anyhow!("referenced assertion is not a map"))?;
        let get = |name: &str| m.iter().find(|(k, _)| k.as_text() == Some(name)).map(|(_, v)| v);
        let url = get("url").and_then(Cbor::as_text).ok_or_else(|| anyhow!("referenced assertion has no url"))?;
        let label = url.rsplit_once("c2pa.assertions/").map(|(_, l)| l).ok_or_else(|| anyhow!("unexpected assertion url {url}"))?;
        referenced.push(label.to_string());
        hashes.push(get("hash").and_then(Cbor::as_bytes).cloned().unwrap_or_default());
    }
    Ok(SignerPayloadInfo { sig_type, referenced, hashes, x5chain })
}

/// Pulls the `x5chain` (DER, leaf first) from a COSE_Sign1's protected or
/// unprotected header, e.g. an identity assertion's `signature`.
pub fn cose_x5chain(cose: &[u8]) -> Result<Vec<Vec<u8>>> {
    let value: Cbor = ciborium::from_reader(cose).context("COSE_Sign1 is not CBOR")?;
    let parts = match value {
        Cbor::Tag(18, inner) => *inner,
        v => v,
    }
    .into_array()
    .map_err(|_| anyhow!("COSE_Sign1 is not an array"))?;
    if parts.len() != 4 {
        bail!("not a COSE_Sign1");
    }
    let protected: Option<Cbor> = match parts[0].as_bytes() {
        Some(b) if !b.is_empty() => Some(ciborium::from_reader(b.as_slice()).context("protected header")?),
        _ => None,
    };
    let x5chain = [protected.as_ref(), Some(&parts[1])]
        .into_iter()
        .flatten()
        .filter_map(Cbor::as_map)
        .flatten()
        .find(|(k, _)| k.as_integer() == Some(X5CHAIN.into()))
        .map(|(_, v)| v)
        .ok_or_else(|| anyhow!("no x5chain header"))?;
    match x5chain {
        Cbor::Bytes(b) => Ok(vec![b.clone()]),
        Cbor::Array(a) => a.iter().map(|c| c.as_bytes().cloned().ok_or_else(|| anyhow!("bad x5chain entry"))).collect(),
        _ => bail!("bad x5chain"),
    }
}

/// The checks a wallet runs before signing (protocol spec, `sign-request`):
/// - `sig_type` is `cawg.x509.cose`;
/// - the referenced assertions are exactly the announced labels, plus the
///   hard-binding assertion(s);
/// - the protected `x5chain`, if present, is the chain the wallet sent.
pub fn check(info: &SignerPayloadInfo, announced: &[String], own_chain: &[Vec<u8>]) -> Result<()> {
    if info.sig_type != CAWG_X509_SIG_TYPE {
        bail!("unexpected sig_type {}", info.sig_type);
    }
    let referenced: BTreeSet<&str> = info.referenced.iter().map(String::as_str).filter(|l| !is_hard_binding(l)).collect();
    let announced: BTreeSet<&str> = announced.iter().map(String::as_str).filter(|l| !is_hard_binding(l)).collect();
    if referenced != announced {
        bail!("referenced assertions {referenced:?} do not match the announced {announced:?}");
    }
    if !info.referenced.iter().any(|l| is_hard_binding(l)) {
        bail!("no hard-binding assertion is referenced");
    }
    if let Some(chain) = &info.x5chain {
        if chain.first() != own_chain.first() {
            bail!("x5chain in the protected header is not this wallet's certificate");
        }
    }
    Ok(())
}
