//! Milestone 2: flow 1 offline. A stub wallet signs a `cawg.x509.cose`
//! identity assertion; did-com-o-tron checks the chain and signature.
//! Requires the test PKI: `./scripts/make-pki.sh`.

use std::sync::Arc;

use anyhow::Result;
use signer::{
    wallet::{StubWallet, Wallet},
    x509, Engine, IdentityRequest, Pki,
};

fn pki() -> Pki {
    Pki::load(&Pki::default_dir()).expect("run scripts/make-pki.sh first")
}

fn sample() -> Vec<u8> {
    std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../fixtures/sample.jpg")).unwrap()
}

fn actions() -> Vec<String> {
    vec!["c2pa.actions.v2".to_string()]
}

fn participant_chain(pki: &Pki) -> Vec<Vec<u8>> {
    x509::pem_chain_to_der(pki.participant_chain.as_deref().unwrap()).unwrap()
}

fn request(wallet: impl Wallet + 'static) -> IdentityRequest {
    IdentityRequest { wallet: Arc::new(wallet), referenced: actions(), roles: vec!["cawg.creator".into()] }
}

fn err_text(r: Result<Vec<u8>>) -> String {
    format!("{:#}", r.expect_err("signing should fail"))
}

#[test]
fn wallet_signed_identity_is_trusted() {
    let pki = pki();
    let engine = Engine::new(&pki, None).unwrap();
    let wallet = StubWallet::new(pki.participant_key.as_deref().unwrap(), participant_chain(&pki), actions()).unwrap();

    let signed = engine.sign_edit_with_identity("image/jpeg", &sample(), Some("sample.jpg"), Some(request(wallet))).unwrap();
    let report = engine.inspect("image/jpeg", &signed).unwrap();

    assert_eq!(report.validation_state.as_deref(), Some("Trusted"), "{report:?}");
    assert_eq!(report.identities.len(), 1);
    let id = &report.identities[0];
    assert_eq!(id.sig_type, "cawg.x509.cose");
    assert_eq!(id.status, "trusted", "{id:?}");
    assert!(id.codes.iter().any(|c| c == "cawg.identity.well-formed"), "{id:?}");
    assert!(id.chain_ok, "{id:?}");
    assert_eq!(id.signer.as_deref(), Some("Pat Participant"));
    assert_eq!(id.emails, vec!["participant@example.com"]);
    assert_eq!(id.roles, vec!["cawg.creator"]);
    assert!(id.referenced.contains(&"c2pa.actions.v2".to_string()));
    assert!(id.referenced.contains(&"c2pa.hash.data".to_string()));
}

#[test]
fn identity_on_an_already_signed_asset_keeps_the_chain() {
    let pki = pki();
    let engine = Engine::new(&pki, None).unwrap();
    let first = engine.sign_edit("image/jpeg", &sample(), None).unwrap();
    let wallet = StubWallet::new(pki.participant_key.as_deref().unwrap(), participant_chain(&pki), actions()).unwrap();

    let signed = engine.sign_edit_with_identity("image/jpeg", &first, None, Some(request(wallet))).unwrap();
    let report = engine.inspect("image/jpeg", &signed).unwrap();
    assert_eq!(report.validation_state.as_deref(), Some("Trusted"), "{report:?}");
    assert_eq!(report.identities[0].status, "trusted");
    assert_eq!(report.manifest_store.unwrap()["manifests"].as_object().unwrap().len(), 2);
}

#[test]
fn plain_signing_has_no_identities() {
    let engine = Engine::new(&pki(), None).unwrap();
    let signed = engine.sign_edit("image/jpeg", &sample(), None).unwrap();
    assert!(engine.inspect("image/jpeg", &signed).unwrap().identities.is_empty());
}

/// The wallet was told it would sign over `cawg.consent`, but the payload
/// references `c2pa.actions.v2`: it must refuse.
#[test]
fn wallet_refuses_unannounced_assertions() {
    let pki = pki();
    let engine = Engine::new(&pki, None).unwrap();
    let wallet = StubWallet::new(pki.participant_key.as_deref().unwrap(), participant_chain(&pki), vec!["cawg.consent".into()]).unwrap();
    let err = err_text(engine.sign_edit_with_identity("image/jpeg", &sample(), None, Some(request(wallet))));
    assert!(err.contains("do not match the announced"), "{err}");
}

/// A wallet that presents one certificate but signs with another key.
#[test]
fn signature_must_match_the_certificate() {
    let pki = pki();
    let engine = Engine::new(&pki, None).unwrap();
    let other_key = pki.get("remote-agent.key").unwrap();
    let wallet = StubWallet::new(&other_key, participant_chain(&pki), actions()).unwrap();
    let err = err_text(engine.sign_edit_with_identity("image/jpeg", &sample(), None, Some(request(wallet))));
    assert!(err.contains("does not match its certificate"), "{err}");
}

/// A chain that doesn't lead to the CAWG root is refused before signing.
#[test]
fn untrusted_chain_is_refused() {
    let pki = pki();
    let engine = Engine::new(&pki, None).unwrap();
    // The claim signer chains to the C2PA root, not the CAWG root.
    let wrong_chain = x509::pem_chain_to_der(&pki.claim_signer_chain).unwrap();
    let wallet = StubWallet::new(pki.participant_key.as_deref().unwrap(), wrong_chain, actions()).unwrap();
    let err = err_text(engine.sign_edit_with_identity("image/jpeg", &sample(), None, Some(request(wallet))));
    assert!(err.contains("identity signer certificate"), "{err}");
}

struct BadWallet(Vec<Vec<u8>>);

impl Wallet for BadWallet {
    fn cert_chain(&self) -> &[Vec<u8>] {
        &self.0
    }
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>> {
        Ok(vec![0; 10])
    }
}

#[test]
fn malformed_signature_is_refused() {
    let pki = pki();
    let engine = Engine::new(&pki, None).unwrap();
    let err = err_text(engine.sign_edit_with_identity("image/jpeg", &sample(), None, Some(request(BadWallet(participant_chain(&pki))))));
    assert!(err.contains("malformed signature"), "{err}");
}

#[test]
fn chain_check_reads_leaf() {
    let pki = pki();
    let leaf = x509::verify_chain(&participant_chain(&pki), &pki.cawg_root).unwrap();
    assert_eq!(leaf.common_name.as_deref(), Some("Pat Participant"));
    assert_eq!(leaf.emails, vec!["participant@example.com"]);
    // The participant chain does not lead to the C2PA root.
    assert!(x509::verify_chain(&participant_chain(&pki), &pki.c2pa_root).is_err());
}

#[test]
fn sig_structure_rejects_garbage() {
    assert!(signer::sig_structure::decode(b"not cbor").is_err());
}

/// Signs like [`StubWallet`] and keeps what it signed, to confirm the
/// finished assertion the way a DIDComm wallet does on `ack`.
struct RecordingWallet(StubWallet, std::sync::Mutex<Option<(Vec<u8>, Vec<u8>)>>);

impl Wallet for RecordingWallet {
    fn cert_chain(&self) -> &[Vec<u8>] {
        self.0.cert_chain()
    }
    fn sign(&self, tbs: &[u8]) -> Result<Vec<u8>> {
        let sig = self.0.sign(tbs)?;
        *self.1.lock().unwrap() = Some((tbs.to_vec(), sig.clone()));
        Ok(sig)
    }
}

/// Signs the sample and returns (identity assertion CBOR, Sig_structure, signature).
fn signed_identity() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let pki = pki();
    let engine = Engine::new(&pki, None).unwrap();
    let stub = StubWallet::new(pki.participant_key.as_deref().unwrap(), participant_chain(&pki), actions()).unwrap().with_roles(vec!["cawg.creator".into()]);
    let wallet = Arc::new(RecordingWallet(stub, Default::default()));
    let req = IdentityRequest { wallet: wallet.clone(), referenced: actions(), roles: vec!["cawg.creator".into()] };
    let signed = engine.sign_edit_with_identity("image/jpeg", &sample(), Some("sample.jpg"), Some(req)).unwrap();
    let mut ids = engine.identity_assertions_cbor("image/jpeg", &signed).unwrap();
    assert_eq!(ids.len(), 1);
    let (label, cbor) = ids.remove(0);
    assert_eq!(label, "cawg.identity");
    let (tbs, sig) = wallet.1.lock().unwrap().clone().unwrap();
    (cbor, tbs, sig)
}

#[test]
fn finished_assertion_is_confirmed() {
    use signer::sig_structure::{confirm, decode};
    let (cbor, tbs, sig) = signed_identity();
    let info = decode(&tbs).unwrap();
    assert_eq!(info.alg, Some(signer::sig_structure::ALG_EDDSA));
    assert_eq!(info.roles, vec!["cawg.creator"]);
    confirm(&cbor, &info, &sig).unwrap();

    // Another signature, a non-zero pad, or a different signer_payload is refused.
    let mut other = sig.clone();
    other[0] ^= 1;
    assert!(format!("{:#}", confirm(&cbor, &info, &other).unwrap_err()).contains("not the one this wallet returned"));
    let mut value: ciborium::Value = ciborium::from_reader(cbor.as_slice()).unwrap();
    for (k, v) in value.as_map_mut().unwrap() {
        if k.as_text() == Some("pad1") {
            *v = ciborium::Value::Bytes(vec![1; 4]);
        }
    }
    let mut padded = Vec::new();
    ciborium::into_writer(&value, &mut padded).unwrap();
    assert!(format!("{:#}", confirm(&padded, &info, &sig).unwrap_err()).contains("pad1"));
    let mut other_info = info.clone();
    other_info.signer_payload = ciborium::Value::Null;
    assert!(confirm(&cbor, &other_info, &sig).is_err());
}

#[test]
fn wallet_refuses_other_roles() {
    let pki = pki();
    let engine = Engine::new(&pki, None).unwrap();
    let wallet = StubWallet::new(pki.participant_key.as_deref().unwrap(), participant_chain(&pki), actions()).unwrap().with_roles(vec!["cawg.editor".into()]);
    let err = err_text(engine.sign_edit_with_identity("image/jpeg", &sample(), None, Some(request(wallet))));
    assert!(err.contains("role"), "{err}");
}
