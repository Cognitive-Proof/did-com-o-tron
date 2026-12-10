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

/// COSE header label for `alg`.
const ALG: i64 = 1;
/// COSE header label for `x5chain`.
const X5CHAIN: i64 = 33;
/// COSE `alg` value for EdDSA.
pub const ALG_EDDSA: i64 = -8;
/// The `signer_payload` fields this profile writes. `expected_*` and any
/// other field are refused: the wallet could not show what they bind.
const SIGNER_PAYLOAD_FIELDS: &[&str] = &["referenced_assertions", "sig_type", "role"];
/// Unprotected COSE headers a requester may add after signing (RFC 3161
/// time-stamps, as C2PA names them). They are not covered by the signature.
const UNPROTECTED_ALLOWED: &[&str] = &["sigTst", "sigTst2"];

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
    /// The protected header's `alg`, if present.
    pub alg: Option<i64>,
    /// `signer_payload.role` (empty when absent).
    pub roles: Vec<String>,
    /// `signer_payload` fields beyond the ones this profile writes.
    pub extra_fields: Vec<String>,
    /// The protected header, as signed.
    pub protected: Vec<u8>,
    /// The decoded `signer_payload`, to compare with the finished assertion.
    pub signer_payload: Cbor,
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
    let header: Option<Cbor> = if protected.is_empty() { None } else { Some(ciborium::from_reader(protected.as_slice()).context("protected header")?) };
    let alg = header
        .as_ref()
        .and_then(Cbor::as_map)
        .and_then(|m| m.iter().find(|(k, _)| k.as_integer() == Some(ALG.into())))
        .and_then(|(_, v)| v.as_integer())
        .and_then(|i| i64::try_from(i).ok());
    let x5chain = match &header {
        None => None,
        Some(header) => header
            .as_map()
            .and_then(|m| m.iter().find(|(k, _)| k.as_integer() == Some(X5CHAIN.into())))
            .map(|(_, v)| match v {
                Cbor::Bytes(b) => Ok(vec![b.clone()]),
                Cbor::Array(a) => a.iter().map(|c| c.as_bytes().cloned().ok_or_else(|| anyhow!("bad x5chain entry"))).collect(),
                _ => bail!("bad x5chain"),
            })
            .transpose()?,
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
    let roles = match field("role") {
        None => vec![],
        Some(r) => r
            .as_array()
            .ok_or_else(|| anyhow!("signer_payload role is not an array"))?
            .iter()
            .map(|v| v.as_text().map(str::to_string).ok_or_else(|| anyhow!("signer_payload role entry is not text")))
            .collect::<Result<_>>()?,
    };
    let extra_fields = map
        .iter()
        .map(|(k, _)| k.as_text().map(str::to_string).unwrap_or_else(|| format!("{k:?}")))
        .filter(|k| !SIGNER_PAYLOAD_FIELDS.contains(&k.as_str()))
        .collect();
    Ok(SignerPayloadInfo { sig_type, referenced, hashes, x5chain, alg, roles, extra_fields, protected: protected.clone(), signer_payload: payload })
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

/// The checks a wallet runs before signing (Sign-off spec, `sign-request`;
/// identity assertion profile):
/// - `sig_type` is `cawg.x509.cose`, and the protected `alg` is EdDSA;
/// - the referenced assertions are exactly the announced labels, plus the
///   hard-binding assertion(s), each once;
/// - `role` is exactly the roles the person was shown (when `roles` is given);
/// - `signer_payload` has no other fields (no `expected_*`);
/// - the protected `x5chain`, if present, is the chain the wallet sent.
pub fn check(info: &SignerPayloadInfo, announced: &[String], roles: Option<&[String]>, own_chain: &[Vec<u8>]) -> Result<()> {
    if info.sig_type != CAWG_X509_SIG_TYPE {
        bail!("unexpected sig_type {}", info.sig_type);
    }
    if info.alg != Some(ALG_EDDSA) {
        bail!("the protected header's alg is {:?}, not EdDSA (-8)", info.alg);
    }
    if !info.extra_fields.is_empty() {
        bail!("signer_payload has fields this wallet can't show: {}", info.extra_fields.join(", "));
    }
    let mut seen = BTreeSet::new();
    if let Some(dup) = info.referenced.iter().find(|l| !seen.insert(l.as_str())) {
        bail!("{dup} is referenced more than once");
    }
    if let Some(roles) = roles {
        let (mut want, mut got) = (roles.to_vec(), info.roles.clone());
        want.sort();
        got.sort();
        if want != got {
            bail!("signer_payload role {:?} is not the requested {:?}", info.roles, roles);
        }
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

/// Checks the finished identity assertion the requester returns in `ack`
/// (Sign-off spec, `ack`; identity assertion profile) against what this
/// wallet signed:
/// - `signer_payload` is the one in the `Sig_structure` it signed;
/// - `signature` is a COSE_Sign1 with that protected header, a nil
///   (detached) payload, at most time-stamp headers unprotected, and the
///   wallet's own signature;
/// - `pad1` and `pad2` are zeros.
pub fn confirm(assertion: &[u8], signed: &SignerPayloadInfo, signature: &[u8]) -> Result<()> {
    let value: Cbor = ciborium::from_reader(assertion).context("the identity assertion is not CBOR")?;
    let map = value.as_map().ok_or_else(|| anyhow!("the identity assertion is not a map"))?;
    let field = |name: &str| map.iter().find(|(k, _)| k.as_text() == Some(name)).map(|(_, v)| v);
    for (k, _) in map {
        if !matches!(k.as_text(), Some("signer_payload" | "signature" | "pad1" | "pad2")) {
            bail!("unexpected identity assertion field {k:?}");
        }
    }
    if field("signer_payload").map(sorted) != Some(sorted(&signed.signer_payload)) {
        bail!("the signer_payload in the manifest is not the one this wallet signed");
    }

    let cose = field("signature").and_then(Cbor::as_bytes).ok_or_else(|| anyhow!("the identity assertion has no signature"))?;
    let parts = match ciborium::from_reader::<Cbor, _>(cose.as_slice()).context("signature is not CBOR")? {
        Cbor::Tag(18, inner) => *inner,
        _ => bail!("signature is not a tagged COSE_Sign1"),
    }
    .into_array()
    .map_err(|_| anyhow!("COSE_Sign1 is not an array"))?;
    let [protected, unprotected, payload, sig] = <[Cbor; 4]>::try_from(parts).map_err(|_| anyhow!("COSE_Sign1 does not have 4 parts"))?;
    if protected.as_bytes() != Some(&signed.protected) {
        bail!("the COSE protected header is not the one this wallet signed");
    }
    let unprotected = unprotected.as_map().ok_or_else(|| anyhow!("the COSE unprotected header is not a map"))?;
    if let Some((k, _)) = unprotected.iter().find(|(k, _)| !k.as_text().is_some_and(|k| UNPROTECTED_ALLOWED.contains(&k))) {
        bail!("unexpected unprotected COSE header {k:?}");
    }
    if !payload.is_null() {
        bail!("the COSE payload is not detached");
    }
    if sig.as_bytes().map(Vec::as_slice) != Some(signature) {
        bail!("the COSE signature is not the one this wallet returned");
    }

    for pad in ["pad1", "pad2"] {
        match field(pad) {
            None if pad == "pad2" => {}
            Some(Cbor::Bytes(b)) if b.iter().all(|&x| x == 0) => {}
            _ => bail!("{pad} is missing or not all zeros"),
        }
    }
    Ok(())
}

/// A CBOR value with every map's entries in key order, so two encodings of
/// the same map compare equal.
fn sorted(v: &Cbor) -> Cbor {
    match v {
        Cbor::Map(m) => {
            let mut m: Vec<(Cbor, Cbor)> = m.iter().map(|(k, v)| (sorted(k), sorted(v))).collect();
            m.sort_by(|(a, _), (b, _)| format!("{a:?}").cmp(&format!("{b:?}")));
            Cbor::Map(m)
        }
        Cbor::Array(a) => Cbor::Array(a.iter().map(sorted).collect()),
        Cbor::Tag(t, inner) => Cbor::Tag(*t, Box::new(sorted(inner))),
        other => other.clone(),
    }
}
