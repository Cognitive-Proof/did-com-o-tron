//! did-com-o-tron's own did:web identity.

use didcomm::did::{
    DIDCommMessagingService, DIDDoc, Service, ServiceKind, VerificationMaterial, VerificationMethod, VerificationMethodType,
};
use serde_json::{json, Value};

use crate::keys::KeyPair;

/// `https://host:port/path` → `did:web:host%3Aport:path`.
pub fn did_from_origin(origin: &str) -> String {
    let rest = origin.trim_end_matches('/').split_once("://").map_or(origin, |(_, r)| r);
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let mut did = format!("did:web:{}", host.replace(':', "%3A"));
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        did.push(':');
        did.push_str(segment);
    }
    did
}

/// did-com-o-tron's did:web: its keys, published at
/// `<origin>/.well-known/did.json`, with DIDComm endpoints on the origin.
pub struct WebDid {
    pub did: String,
    pub keys: KeyPair,
    pub endpoints: Vec<String>,
}

impl WebDid {
    pub fn new(origin: &str, keys: KeyPair, endpoints: Vec<String>) -> Self {
        Self { did: did_from_origin(origin), keys, endpoints }
    }

    pub fn x25519_kid(&self) -> String {
        format!("{}#key-x25519", self.did)
    }

    pub fn ed25519_kid(&self) -> String {
        format!("{}#key-ed25519", self.did)
    }

    /// The document in the didcomm crate's form, for local resolution.
    pub fn doc(&self) -> DIDDoc {
        DIDDoc {
            id: self.did.clone(),
            key_agreement: vec![self.x25519_kid()],
            authentication: vec![self.ed25519_kid()],
            verification_method: vec![
                VerificationMethod {
                    id: self.x25519_kid(),
                    type_: VerificationMethodType::X25519KeyAgreementKey2020,
                    controller: self.did.clone(),
                    verification_material: VerificationMaterial::Multibase { public_key_multibase: self.keys.x25519_multibase() },
                },
                VerificationMethod {
                    id: self.ed25519_kid(),
                    type_: VerificationMethodType::Ed25519VerificationKey2020,
                    controller: self.did.clone(),
                    verification_material: VerificationMaterial::Multibase { public_key_multibase: self.keys.ed25519_multibase() },
                },
            ],
            service: self
                .endpoints
                .iter()
                .enumerate()
                .map(|(n, uri)| Service {
                    id: format!("{}#didcomm-{n}", self.did),
                    service_endpoint: ServiceKind::DIDCommMessaging {
                        value: DIDCommMessagingService { uri: uri.clone(), accept: Some(vec!["didcomm/v2".into()]), routing_keys: vec![] },
                    },
                })
                .collect(),
        }
    }

    /// The published `did.json` (W3C DID Core), including `assertionMethod`,
    /// which the didcomm crate's document type doesn't carry.
    pub fn did_json(&self) -> Value {
        json!({
            "@context": [
                "https://www.w3.org/ns/did/v1",
                "https://w3id.org/security/suites/ed25519-2020/v1",
                "https://w3id.org/security/suites/x25519-2020/v1"
            ],
            "id": self.did,
            // The same Ed25519 key as a did:key: did-com-o-tron issues
            // consent credentials under it, since verifiers resolve proofs
            // by did:key.
            "alsoKnownAs": [crate::keys::did_key(&self.keys.ed25519_public())],
            "verificationMethod": [
                { "id": self.x25519_kid(), "type": "X25519KeyAgreementKey2020", "controller": self.did, "publicKeyMultibase": self.keys.x25519_multibase() },
                { "id": self.ed25519_kid(), "type": "Ed25519VerificationKey2020", "controller": self.did, "publicKeyMultibase": self.keys.ed25519_multibase() }
            ],
            "authentication": [self.ed25519_kid()],
            "assertionMethod": [self.ed25519_kid()],
            "keyAgreement": [self.x25519_kid()],
            "service": self.endpoints.iter().enumerate().map(|(n, uri)| json!({
                "id": format!("{}#didcomm-{n}", self.did),
                "type": "DIDCommMessaging",
                "serviceEndpoint": { "uri": uri, "accept": ["didcomm/v2"] }
            })).collect::<Vec<_>>()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_web_encoding() {
        assert_eq!(did_from_origin("https://did-tron.cognitive-proof.com/"), "did:web:did-tron.cognitive-proof.com");
        assert_eq!(did_from_origin("http://localhost:8080"), "did:web:localhost%3A8080");
        assert_eq!(did_from_origin("https://example.com/a/b"), "did:web:example.com:a:b");
    }
}
