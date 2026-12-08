//! Milestone 1: inspect → sign as edit → re-read; and re-sign an already
//! signed asset to check the prior manifest is kept as the parent ingredient.
//! Requires the test PKI: `./scripts/make-pki.sh`.

use serde_json::Value;
use signer::{Engine, Pki};

fn engine() -> Engine {
    Engine::new(&Pki::load(&Pki::default_dir()).expect("run scripts/make-pki.sh first"), None).unwrap()
}

fn sample() -> Vec<u8> {
    std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../../fixtures/sample.jpg")).unwrap()
}

fn active(store: &Value) -> &Value {
    let label = store["active_manifest"].as_str().unwrap();
    &store["manifests"][label]
}

fn parent(manifest: &Value) -> &Value {
    manifest["ingredients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["relationship"] == "parentOf")
        .expect("parent ingredient")
}

fn has_opened_action(manifest: &Value) -> bool {
    manifest["assertions"].as_array().unwrap().iter().any(|a| {
        a["label"].as_str().is_some_and(|l| l.starts_with("c2pa.actions"))
            && a["data"]["actions"].as_array().unwrap().iter().any(|x| x["action"] == "c2pa.opened")
    })
}

#[test]
fn plain_image_has_no_manifest() {
    let report = engine().inspect("image/jpeg", &sample()).unwrap();
    assert!(!report.has_manifest);
    assert!(report.error.is_none());
}

#[test]
fn sign_as_edit_is_trusted_with_parent_ingredient() {
    let engine = engine();
    let signed = engine.sign_edit("image/jpeg", &sample(), Some("sample.jpg")).unwrap();
    let report = engine.inspect("image/jpeg", &signed).unwrap();

    assert!(report.has_manifest, "{report:?}");
    assert_eq!(report.validation_state.as_deref(), Some("Trusted"), "{report:?}");
    let store = report.manifest_store.unwrap();
    let manifest = active(&store);
    assert_eq!(manifest["claim_generator_info"][0]["name"], "did-com-o-tron");
    assert!(has_opened_action(manifest));
    assert_eq!(parent(manifest)["title"], "sample.jpg");
    // A plain parent has no manifest of its own.
    assert!(parent(manifest).get("active_manifest").is_none());
    assert_eq!(manifest["ingredients"].as_array().unwrap().len(), 1, "exactly one (parent) ingredient");
}

#[test]
fn resigning_keeps_prior_manifest_as_parent() {
    let engine = engine();
    let first = engine.sign_edit("image/jpeg", &sample(), None).unwrap();
    let first_label = engine.inspect("image/jpeg", &first).unwrap().active_manifest.unwrap();

    let second = engine.sign_edit("image/jpeg", &first, None).unwrap();
    let report = engine.inspect("image/jpeg", &second).unwrap();
    assert_eq!(report.validation_state.as_deref(), Some("Trusted"), "{report:?}");

    let store = report.manifest_store.unwrap();
    assert_ne!(store["active_manifest"].as_str().unwrap(), first_label);
    assert!(store["manifests"].get(&first_label).is_some(), "prior manifest kept in store");
    assert_eq!(parent(active(&store))["active_manifest"].as_str(), Some(first_label.as_str()));
}

#[test]
fn format_allowlist() {
    assert_eq!(signer::supported_format("image/jpg"), Some("image/jpeg"));
    assert_eq!(signer::supported_format("IMAGE/PNG"), Some("image/png"));
    assert_eq!(signer::supported_format("image/gif"), None);
}
