//! In-process tests: a WalletClient talks to an Agent without HTTP.

use didcomm_agent::{
    agent::{PROBLEM_REPORT, TRUST_PING, TRUST_PING_RESPONSE},
    client::WalletClient,
    oob::Invitation,
    peer, Agent, ConnectionState, EventKind, KeyPair, Transport,
};
use serde_json::json;
use tokio::sync::mpsc;

const ORIGIN: &str = "https://did-tron.example";

fn agent() -> Agent {
    Agent::new(ORIGIN, KeyPair::generate())
}

/// Packs `msg` as the wallet would send it over HTTP with a return route.
async fn http_packed(wallet: &WalletClient, inviter: &didcomm_agent::client::Inviter, mut msg: didcomm::Message) -> String {
    msg.extra_headers.insert("return_route".into(), json!("all"));
    wallet.pack(&msg, &inviter.did).await.unwrap()
}

#[tokio::test]
async fn invitation_url_round_trips() {
    let agent = agent();
    let (invitation, url) = agent.create_invitation("s1");
    assert!(url.starts_with("https://did-tron.example/oob?_oob="));
    let parsed = Invitation::from_url(&url).unwrap();
    assert_eq!(parsed.id, invitation.id);
    assert_eq!(parsed.body["goal_code"], "cawg.signoff");
    let doc = peer::resolve(&parsed.from).unwrap();
    assert_eq!(peer::endpoints(&doc), vec!["https://did-tron.example/didcomm", "wss://did-tron.example/didcomm/ws"]);
    assert_eq!(agent.connection("s1").unwrap().state, ConnectionState::Invited);
}

#[tokio::test]
async fn trust_ping_over_http_return_route_connects() {
    let agent = agent();
    let mut events = agent.subscribe();
    let (_, url) = agent.create_invitation("s1");
    let wallet = WalletClient::new();
    let inviter = wallet.accept(&url).unwrap();

    let ping = wallet.message(&inviter, TRUST_PING, json!({ "response_requested": true }));
    let ping_id = ping.id.clone();
    let reply = agent.receive(&http_packed(&wallet, &inviter, ping).await, Transport::Http).await.unwrap().expect("return-routed reply");
    let response = wallet.unpack(&reply).await.unwrap();
    assert_eq!(response.type_, TRUST_PING_RESPONSE);
    assert_eq!(response.thid.as_deref(), Some(ping_id.as_str()));

    let info = agent.connection("s1").unwrap();
    assert_eq!(info.state, ConnectionState::Connected);
    assert_eq!(info.their_did.as_deref(), Some(wallet.did()));

    let first = events.recv().await.unwrap();
    assert!(matches!(first.kind, EventKind::Connected { ref their_did } if their_did == wallet.did()));
    assert!(matches!(events.recv().await.unwrap().kind, EventKind::TrustPing { .. }));
}

#[tokio::test]
async fn websocket_replies_and_server_push() {
    let agent = agent();
    let (_, url) = agent.create_invitation("s1");
    let wallet = WalletClient::new();
    let inviter = wallet.accept(&url).unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();

    let ping = wallet.message(&inviter, TRUST_PING, json!({}));
    let packed = wallet.pack(&ping, &inviter.did).await.unwrap();
    assert!(agent.receive(&packed, Transport::WebSocket(tx)).await.unwrap().is_none());
    let response = wallet.unpack(&rx.recv().await.unwrap()).await.unwrap();
    assert_eq!(response.type_, TRUST_PING_RESPONSE);
    assert!(agent.connection("s1").unwrap().websocket);

    // did-com-o-tron can now push on its own (sign-request, milestone 4).
    agent.send("s1", "https://example.org/test/1.0/hello", json!({ "n": 1 }), None).await.unwrap();
    let pushed = wallet.unpack(&rx.recv().await.unwrap()).await.unwrap();
    assert_eq!(pushed.type_, "https://example.org/test/1.0/hello");
    assert_eq!(pushed.body["n"], 1);
}

#[tokio::test]
async fn second_wallet_cannot_take_over_a_connection() {
    let agent = agent();
    let (_, url) = agent.create_invitation("s1");
    let alice = WalletClient::new();
    let mallory = WalletClient::new();
    let inviter = alice.accept(&url).unwrap();

    let ping = alice.message(&inviter, TRUST_PING, json!({}));
    agent.receive(&http_packed(&alice, &inviter, ping).await, Transport::Http).await.unwrap();

    let ping = mallory.message(&inviter, TRUST_PING, json!({}));
    let err = agent.receive(&http_packed(&mallory, &inviter, ping).await, Transport::Http).await.unwrap_err();
    assert!(err.to_string().contains("belongs to"), "{err}");
    assert_eq!(agent.connection("s1").unwrap().their_did.as_deref(), Some(alice.did()));
}

#[tokio::test]
async fn plaintext_is_refused() {
    let agent = agent();
    let (invitation, _) = agent.create_invitation("s1");
    let plaintext = json!({ "id": "1", "type": TRUST_PING, "from": "did:example:x", "to": [invitation.from], "body": {} }).to_string();
    assert!(agent.receive(&plaintext, Transport::Http).await.is_err());
}

#[tokio::test]
async fn unsupported_type_gets_a_problem_report() {
    let agent = agent();
    let (_, url) = agent.create_invitation("s1");
    let wallet = WalletClient::new();
    let inviter = wallet.accept(&url).unwrap();
    let msg = wallet.message(&inviter, "https://example.org/unknown/1.0/thing", json!({}));
    let reply = agent.receive(&http_packed(&wallet, &inviter, msg).await, Transport::Http).await.unwrap().unwrap();
    let report = wallet.unpack(&reply).await.unwrap();
    assert_eq!(report.type_, PROBLEM_REPORT);
    assert_eq!(report.body["code"], "e.p.msg.unsupported");
}

#[tokio::test]
async fn new_invitation_replaces_the_old_one() {
    let agent = agent();
    let (_, old_url) = agent.create_invitation("s1");
    let (new_invitation, _) = agent.create_invitation("s1");
    assert_eq!(agent.connection("s1").unwrap().invitation_id, new_invitation.id);

    let wallet = WalletClient::new();
    let inviter = wallet.accept(&old_url).unwrap();
    let ping = wallet.message(&inviter, TRUST_PING, json!({}));
    assert!(agent.receive(&http_packed(&wallet, &inviter, ping).await, Transport::Http).await.is_err());
}

#[test]
fn service_keys_load_from_pki_pems() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../pki");
    let ed = std::fs::read_to_string(dir.join("service-ed25519.key")).expect("run scripts/make-pki.sh");
    let x = std::fs::read_to_string(dir.join("service-x25519.key")).unwrap();
    let keys = KeyPair::from_pems(&ed, &x).unwrap();
    let agent = Agent::new("http://localhost:8080", keys);
    let doc = agent.web_did().did_json();
    assert_eq!(doc["id"], "did:web:localhost%3A8080");
    assert_eq!(doc["keyAgreement"][0], "did:web:localhost%3A8080#key-x25519");
    assert_eq!(doc["service"][0]["serviceEndpoint"]["uri"], "http://localhost:8080/didcomm");
    assert_eq!(doc["service"][1]["serviceEndpoint"]["uri"], "ws://localhost:8080/didcomm/ws");
}

#[tokio::test]
async fn did_key_resolves_for_signed_messages() {
    use didcomm::did::DIDResolver as _;
    use didcomm_agent::{keys, resolver::Resolver};
    let key = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
    let did = keys::did_key(&key.verifying_key().to_bytes());
    assert!(did.starts_with("did:key:z6Mk"));
    assert_eq!(keys::did_key_ed25519(&keys::did_key_kid(&did).unwrap()).unwrap(), key.verifying_key().to_bytes());
    let doc = Resolver::default().resolve(&did).await.unwrap().unwrap();
    assert_eq!(doc.authentication, vec![keys::did_key_kid(&did).unwrap()]);
    assert!(doc.key_agreement.is_empty());
    assert!(keys::did_key_ed25519("did:key:z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc").is_err(), "X25519 did:key is not a signing key");
}
