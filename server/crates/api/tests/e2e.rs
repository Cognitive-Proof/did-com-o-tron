//! Milestone 3 end to end: the real server on a random port, a test wallet
//! connecting from the invitation URL over HTTP and WebSocket, and the
//! session's SSE stream reporting the connection.
//! Requires the test PKI: `./scripts/make-pki.sh`.

use std::{path::PathBuf, time::Duration};

use didcomm_agent::{agent::TRUST_PING_RESPONSE, client::WalletClient};
use futures_util::StreamExt;
use serde_json::Value;

struct Server {
    origin: String,
    http: reqwest::Client,
}

async fn start() -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let config = api::Config {
        port,
        public_origin: format!("http://127.0.0.1:{port}"),
        pki_dir: root.join("pki"),
        web_dist: root.join("web/dist"),
        tsa_url: None,
        session_ttl: Duration::from_secs(600),
        stub_wallet: true,
        consent_root: root.clone(),
        data_dir: std::env::temp_dir().join(format!("did-com-o-tron-test-{port}-{}", uuid_like())),
    };
    let app = api::app(&config).expect("run scripts/make-pki.sh first");
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server { origin: config.public_origin, http: reqwest::Client::new() }
}

fn uuid_like() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
}

impl Server {
    async fn upload(&self) -> String {
        let bytes = std::fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../fixtures/sample.jpg")).unwrap();
        let part = reqwest::multipart::Part::bytes(bytes).file_name("sample.jpg").mime_str("image/jpeg").unwrap();
        let res: Value = self
            .http
            .post(format!("{}/api/sessions", self.origin))
            .multipart(reqwest::multipart::Form::new().part("file", part))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        res["session_id"].as_str().unwrap().to_string()
    }

    async fn post_json(&self, path: &str) -> Value {
        self.http.post(format!("{}{path}", self.origin)).send().await.unwrap().error_for_status().unwrap().json().await.unwrap()
    }

    async fn post_with(&self, path: &str, body: Value) -> reqwest::Response {
        self.http.post(format!("{}{path}", self.origin)).json(&body).send().await.unwrap()
    }

    async fn get_json(&self, path: &str) -> Value {
        self.http.get(format!("{}{path}", self.origin)).send().await.unwrap().error_for_status().unwrap().json().await.unwrap()
    }
}

#[tokio::test]
async fn wallet_connects_from_the_invitation_url() {
    let server = start().await;
    let session = server.upload().await;

    // did:web document for this origin.
    let did_doc = server.get_json("/.well-known/did.json").await;
    let port = server.origin.rsplit(':').next().unwrap();
    assert_eq!(did_doc["id"], format!("did:web:127.0.0.1%3A{port}"));

    let invitation = server.post_json(&format!("/api/sessions/{session}/invitation")).await;
    let url = invitation["invitation_url"].as_str().unwrap();
    assert!(url.starts_with(&format!("{}/oob?_oob=", server.origin)));
    assert!(invitation["qr_svg"].as_str().unwrap().contains("<svg"));
    assert_eq!(invitation["connection"]["state"], "invited");

    // Watch the session's SSE stream until it reports "connected".
    let sse = server.http.get(format!("{}/api/sessions/{session}/events", server.origin)).send().await.unwrap();
    assert_eq!(sse.headers()["content-type"], "text/event-stream");
    let watcher = tokio::spawn(async move {
        let mut body = sse.bytes_stream();
        let mut seen = String::new();
        while let Some(chunk) = body.next().await {
            seen.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
            if seen.contains("\"state\":\"connected\"") {
                return seen;
            }
        }
        seen
    });

    // The wallet accepts the invitation and pings over HTTP.
    let wallet = WalletClient::new();
    let inviter = wallet.accept(url).unwrap();
    assert_eq!(inviter.http_endpoint.as_deref(), Some(format!("{}/didcomm", server.origin).as_str()));
    let response = wallet.ping_http(&inviter).await.unwrap();
    assert_eq!(response.type_, TRUST_PING_RESPONSE);

    let seen = tokio::time::timeout(Duration::from_secs(5), watcher).await.expect("SSE reported connected").unwrap();
    assert!(seen.contains("event: connection"), "{seen}");
    assert!(seen.contains(wallet.did()), "{seen}");

    let view = server.get_json(&format!("/api/sessions/{session}")).await;
    assert_eq!(view["connection"]["state"], "connected");
    assert_eq!(view["connection"]["their_did"], wallet.did());

    // Same wallet, now over a WebSocket.
    let mut ws = wallet.connect_ws(&inviter).await.unwrap();
    assert_eq!(ws.ping().await.unwrap().type_, TRUST_PING_RESPONSE);
    let view = server.get_json(&format!("/api/sessions/{session}")).await;
    assert_eq!(view["connection"]["websocket"], true);
}

#[tokio::test]
async fn didcomm_endpoint_refuses_garbage() {
    let server = start().await;
    let res = server.http.post(format!("{}/didcomm", server.origin)).body("{\"not\":\"didcomm\"}").send().await.unwrap();
    assert_eq!(res.status(), 400);
}

#[tokio::test]
async fn invitation_needs_a_session() {
    let server = start().await;
    let res = server
        .http
        .post(format!("{}/api/sessions/00000000-0000-0000-0000-000000000000/invitation", server.origin))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 404);
}

// ---- Milestone 4: flow 1 over DIDComm (CAWG Sign-off `direct`) ----

use didcomm_agent::signoff_wallet::{Outcome, SignoffWallet};
use ed25519_dalek::{pkcs8::DecodePrivateKey, SigningKey};
use sha2::{Digest, Sha256};

fn pki(name: &str) -> String {
    std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../pki").join(name)).unwrap()
}

/// The test PKI's participant: a CAWG cert (Ed25519, participant@example.com).
fn participant_wallet() -> SignoffWallet {
    let key = SigningKey::from_pkcs8_pem(&pki("participant.key")).unwrap();
    let chain = signer::x509::pem_chain_to_der(&pki("participant.chain.pem")).unwrap();
    let root = signer::x509::pem_chain_to_der(&pki("cawg-root.pem")).unwrap().into_iter().next();
    SignoffWallet::new(key, chain, root)
}

/// Collects the `signoff` statuses the session's SSE stream reports.
fn watch_statuses(server: &Server, session: &str) -> tokio::task::JoinHandle<Vec<String>> {
    let req = server.http.get(format!("{}/api/sessions/{session}/events", server.origin));
    tokio::spawn(async move {
        let mut stream = req.send().await.unwrap().bytes_stream();
        let (mut buf, mut out) = (String::new(), Vec::<String>::new());
        while let Some(Ok(chunk)) = stream.next().await {
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(end) = buf.find("\n\n") {
                let frame: String = buf.drain(..end + 2).collect();
                if let Some(data) = frame.lines().find_map(|l| l.strip_prefix("data:")) {
                    let v: Value = serde_json::from_str(data.trim()).unwrap();
                    if let Some(s) = v["signoff"]["status"].as_str() {
                        if out.last().map(String::as_str) != Some(s) {
                            out.push(s.to_string());
                        }
                        if ["signed", "declined", "failed"].contains(&s) {
                            return out;
                        }
                    }
                }
            }
        }
        out
    })
}

/// Requests a sign-off and runs `wallet` against the invitation.
async fn run_signoff(server: &Server, session: &str, wallet: &SignoffWallet, approve: bool) -> anyhow::Result<Outcome> {
    run_signoff_with(server, session, wallet, approve, serde_json::json!({})).await
}

async fn run_signoff_with(server: &Server, session: &str, wallet: &SignoffWallet, approve: bool, options: Value) -> anyhow::Result<Outcome> {
    let view: Value = server.post_with(&format!("/api/sessions/{session}/signoff"), options).await.error_for_status().unwrap().json().await.unwrap();
    let client = WalletClient::new();
    let inviter = client.accept(view["invitation_url"].as_str().unwrap()).unwrap();
    let mut ws = client.connect_ws(&inviter).await.unwrap();
    ws.ping().await.unwrap();
    tokio::time::timeout(Duration::from_secs(60), wallet.run(&mut ws, |_| approve, |_: &str| {})).await.expect("exchange timed out")
}

#[tokio::test]
async fn wallet_signs_off_over_didcomm() {
    let server = start().await;
    let session = server.upload().await;
    let statuses = watch_statuses(&server, &session);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let wallet = participant_wallet();
    let seen_request = std::sync::Arc::new(std::sync::Mutex::new(None));
    let view = server.post_json(&format!("/api/sessions/{session}/signoff")).await;
    let client = WalletClient::new();
    let inviter = client.accept(view["invitation_url"].as_str().unwrap()).unwrap();
    let mut ws = client.connect_ws(&inviter).await.unwrap();
    ws.ping().await.unwrap();
    let seen = seen_request.clone();
    let outcome = wallet
        .run(
            &mut ws,
            move |req| {
                *seen.lock().unwrap() = Some(req.clone());
                true
            },
            |_: &str| {},
        )
        .await
        .unwrap();
    let Outcome::Signed(ack) = outcome else { panic!("expected a signature") };

    // What the wallet was shown.
    let req = seen_request.lock().unwrap().clone().unwrap();
    let original = std::fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../fixtures/sample.jpg")).unwrap();
    assert_eq!(req.body.mode, "direct");
    assert_eq!(req.body.asset.as_ref().unwrap().sha256, didcomm_agent::signoff::b64url(&Sha256::digest(&original)));
    assert!(req.thumbnail.as_ref().is_some_and(|(t, b)| t == "image/jpeg" && b.len() <= 256 * 1024));
    assert_eq!(req.body.announced_labels(), vec!["c2pa.actions.v2".to_string()]);
    assert!(req.body.requester_did.starts_with("did:web:127.0.0.1"));
    // It proves who asks, with the key in the did.json it publishes.
    let document = didcomm_agent::DidDoc::from_json(&req.body.requester_did, &server.get_json("/.well-known/did.json").await).unwrap();
    let from = req.message.from.clone().unwrap();
    let kid = didcomm_agent::proof::verify_requester(&req.message, &from, &document).unwrap().expect("a requester-proof");
    assert_eq!(kid, format!("{}#key-ed25519", req.body.requester_did));

    // The signed asset: trusted, with the participant's identity assertion.
    let signed = server.http.get(format!("{}/api/sessions/{session}/asset", server.origin)).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(ack.asset_sha256.unwrap(), didcomm_agent::signoff::b64url(&Sha256::digest(&signed)));
    let view = server.get_json(&format!("/api/sessions/{session}")).await;
    assert_eq!(view["signed"], true);
    assert_eq!(view["signoff"]["status"], "signed");
    assert_eq!(view["signoff"]["signer"]["emails"][0], "participant@example.com");
    assert_eq!(view["inspection"]["validation_state"], "Trusted");
    assert_eq!(ack.manifest_label.as_deref(), view["inspection"]["active_manifest"].as_str());
    let identity = &view["inspection"]["identities"][0];
    assert_eq!(identity["status"], "trusted", "{identity}");
    assert_eq!(identity["sig_type"], "cawg.x509.cose");
    assert_eq!(identity["emails"][0], "participant@example.com");
    assert_eq!(identity["roles"][0], "cawg.creator");
    assert_eq!(identity["chain_ok"], true);

    let statuses = tokio::time::timeout(Duration::from_secs(10), statuses).await.unwrap().unwrap();
    assert_eq!(statuses, ["waiting", "requested", "consented", "signing", "signed"]);
}

#[tokio::test]
async fn wallet_can_decline() {
    let server = start().await;
    let session = server.upload().await;
    let outcome = run_signoff(&server, &session, &participant_wallet(), false).await.unwrap();
    assert!(matches!(outcome, Outcome::Declined));
    let view = wait_for_status(&server, &session, "declined").await;
    assert_eq!(view["signed"], false);
}

#[tokio::test]
async fn consent_from_a_key_that_is_not_the_certificate_is_refused() {
    let server = start().await;
    let session = server.upload().await;
    // The participant's certificate, but a different key signs.
    let chain = signer::x509::pem_chain_to_der(&pki("participant.chain.pem")).unwrap();
    let wallet = SignoffWallet::new(SigningKey::generate(&mut rand_core::OsRng), chain, None);
    let err = run_signoff(&server, &session, &wallet, true).await.unwrap_err();
    assert!(format!("{err:#}").contains("cawg-signoff.key-binding"), "{err:#}");
    let view = wait_for_status(&server, &session, "failed").await;
    assert_eq!(view["signed"], false);
}

#[tokio::test]
async fn certificate_outside_the_cawg_root_is_refused() {
    let server = start().await;
    let session = server.upload().await;
    // A chain from the C2PA root, not the CAWG root.
    let chain = signer::x509::pem_chain_to_der(&pki("claim-signer.chain.pem")).unwrap();
    let wallet = SignoffWallet::new(SigningKey::generate(&mut rand_core::OsRng), chain, None);
    let err = run_signoff(&server, &session, &wallet, true).await.unwrap_err();
    assert!(format!("{err:#}").contains("cawg-signoff.untrusted-cert"), "{err:#}");
    wait_for_status(&server, &session, "failed").await;
}

async fn wait_for_status(server: &Server, session: &str, status: &str) -> Value {
    for _ in 0..50 {
        let view = server.get_json(&format!("/api/sessions/{session}")).await;
        if view["signoff"]["status"] == status {
            return view;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("session never reached `{status}`");
}

// ---- Milestone 5: consent in flow 1 ----

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn editorial_consent(email: &str) -> Value {
    serde_json::json!({ "consent": {
        "template": "editorial-release",
        "subject_email": email,
        "public": { "territory": "GB", "permittedUses": ["editorial", "archival"] },
        "private": { "fee": "750.00", "engagement": "Portrait session" }
    }})
}

#[tokio::test]
async fn consent_is_cosigned_and_verifies_with_consent_a_tron() {
    let server = start().await;
    let session = server.upload().await;
    let mut wallet = participant_wallet();
    wallet.check_consent_subject = true;
    let outcome = run_signoff_with(&server, &session, &wallet, true, editorial_consent("Participant@Example.com")).await.unwrap();
    assert!(matches!(outcome, Outcome::Signed(_)));

    let signed = server.http.get(format!("{}/api/sessions/{session}/asset", server.origin)).send().await.unwrap().bytes().await.unwrap();
    let report = cawg_consent_test::verify::verify_asset(&repo_root(), "image/jpeg", &signed, &Default::default()).unwrap();
    let outcomes: Vec<(String, bool)> = report.credentials.iter().flat_map(|c| &c.outcomes).map(|o| (o.code.clone(), o.pass)).collect();
    assert!(report.valid, "{outcomes:?}");
    for code in ["schema_valid", "signature_valid", "binding_match", "participant_proof_present", "participant_match"] {
        assert!(outcomes.contains(&(format!("cawg.consent.credential.{code}"), true)), "missing {code}: {outcomes:?}");
    }
    let credential = &report.credentials[0];
    assert_eq!(credential.subject, "mailto:participant@example.com");
    assert_eq!(credential.public_terms["territory"], "GB");
    assert!(credential.issuer.starts_with("did:key:z6Mk"));

    // The issuer did:key is the did:web's Ed25519 key.
    let did = server.get_json("/.well-known/did.json").await;
    assert_eq!(did["alsoKnownAs"][0], credential.issuer.as_str());

    let view = server.get_json(&format!("/api/sessions/{session}")).await;
    assert_eq!(view["inspection"]["validation_state"], "Trusted");
    let identity = &view["inspection"]["identities"][0];
    assert_eq!(identity["status"], "trusted", "{identity}");
    assert!(identity["referenced"].as_array().unwrap().iter().any(|r| r == "cawg.consent"), "{identity}");
    assert_eq!(view["consent"]["valid"], true);
    assert_eq!(view["consent"]["template"], "Editorial photo release");
    assert!(view["consent"]["agreement_text"].as_str().unwrap().contains("750.00 USD"));
}

#[tokio::test]
async fn consent_with_tampered_terms_is_refused() {
    let server = start().await;
    let session = server.upload().await;
    let mut wallet = participant_wallet();
    wallet.tamper_consent = Some(|c| c["credentialSubject"]["consent"]["aiTraining"] = "allowed".into());
    let err = run_signoff_with(&server, &session, &wallet, true, editorial_consent("participant@example.com")).await.unwrap_err();
    assert!(format!("{err:#}").contains("cawg-signoff.consent-tampered"), "{err:#}");
    let view = wait_for_status(&server, &session, "failed").await;
    assert_eq!(view["signed"], false);
}

#[tokio::test]
async fn consent_for_another_email_is_refused() {
    // The wallet refuses consent that doesn't name its certificate's email…
    let server = start().await;
    let session = server.upload().await;
    let err = run_signoff_with(&server, &session, &participant_wallet(), true, editorial_consent("someone@example.com")).await.unwrap_err();
    assert!(format!("{err:#}").contains("someone@example.com"), "{err:#}");
    let view = wait_for_status(&server, &session, "failed").await;
    assert!(view["signoff"]["detail"].as_str().unwrap().contains("email-mismatch"), "{view}");

    // …and so does did-com-o-tron when a wallet cosigns it anyway.
    let session = server.upload().await;
    let mut careless = participant_wallet();
    careless.check_consent_subject = false;
    let err = run_signoff_with(&server, &session, &careless, true, editorial_consent("someone@example.com")).await.unwrap_err();
    assert!(format!("{err:#}").contains("cawg-signoff.email-mismatch"), "{err:#}");
    wait_for_status(&server, &session, "failed").await;
}

#[tokio::test]
async fn bad_consent_forms_are_rejected_up_front() {
    let server = start().await;
    let session = server.upload().await;
    let path = format!("/api/sessions/{session}/signoff");
    for consent in [
        serde_json::json!({ "template": "no-such-template", "subject_email": "a@example.com" }),
        serde_json::json!({ "template": "minimal", "subject_email": "not an email" }),
        serde_json::json!({ "template": "editorial-release", "subject_email": "a@example.com", "public": { "aiTraining": "maybe" } }),
        serde_json::json!({ "template": "editorial-release", "subject_email": "a@example.com", "valid_until": "2030-01-01" }),
    ] {
        let res = server.post_with(&path, serde_json::json!({ "consent": consent })).await;
        assert_eq!(res.status(), 400, "{consent}");
    }
    let templates = server.get_json("/api/consent/templates").await;
    let ids: Vec<&str> = templates["templates"].as_array().unwrap().iter().filter_map(|t| t["id"].as_str()).collect();
    assert!(ids.contains(&"minimal") && ids.contains(&"editorial-release") && !ids.contains(&"creative-commons"), "{ids:?}");
}

// ---- Milestone 6: flow 2, delegation to did-com-o-tron ----

use didcomm_agent::{
    client::WsSession,
    signoff::problem,
    signoff_wallet::GrantEvent,
};

const SHOOT: &str = "urn:example:production:summer-shoot";

/// A wallet's connection from an invitation.
async fn connect(invitation: &Value) -> WsSession {
    let client = WalletClient::new();
    let inviter = client.accept(invitation["invitation_url"].as_str().unwrap()).unwrap();
    let mut ws = client.connect_ws(&inviter).await.unwrap();
    ws.ping().await.unwrap();
    ws
}

/// Runs a grant exchange; returns the grant id, the countersigned
/// credential and the wallet's open WebSocket (for notices and revoke).
async fn grant(server: &Server, wallet: &SignoffWallet, form: Value) -> (String, Value, WsSession) {
    let res = server.post_with("/api/grants", form).await.error_for_status().unwrap();
    let view: Value = res.json().await.unwrap();
    let mut ws = connect(&view["invitation"]).await;
    let outcome = tokio::time::timeout(Duration::from_secs(60), wallet.run(&mut ws, |_| true, |_: &str| {})).await.expect("grant timed out").unwrap();
    let Outcome::Granted { grant_id, credential } = outcome else { panic!("expected a grant, got {outcome:?}") };
    (grant_id, credential, ws)
}

fn shoot_form() -> Value {
    serde_json::json!({ "production": SHOOT, "uses": ["editorial", "social"], "days": 30 })
}

async fn sign_under(server: &Server, session: &str, grant_id: &str, production: &str, uses: &[&str]) -> reqwest::Response {
    let body = serde_json::json!({ "grant_id": grant_id, "production": production, "uses": uses, "roles": ["cawg.creator"] });
    server.post_with(&format!("/api/sessions/{session}/sign-under-grant"), body).await
}

async fn next_event(wallet: &SignoffWallet, ws: &mut WsSession) -> GrantEvent {
    tokio::time::timeout(Duration::from_secs(10), wallet.next_event(ws)).await.expect("no event from did-com-o-tron").unwrap()
}

#[tokio::test]
async fn many_assets_are_signed_under_one_grant() {
    let server = start().await;
    let wallet = participant_wallet();
    let (grant_id, credential, mut ws) = grant(&server, &wallet, shoot_form()).await;

    // The delegation: issued by the participant's did:key to the agent's,
    // with a status entry, proofs by both.
    assert_eq!(credential["type"][1], "CawgDelegationCredential");
    assert_eq!(credential["issuer"], wallet.did_key());
    assert_eq!(credential["credentialSubject"]["principal"], "mailto:participant@example.com");
    assert_eq!(credential["credentialSubject"]["scope"]["production"], SHOOT);
    assert_eq!(credential["credentialSubject"]["onwardDelegation"], false);
    assert!(credential["credentialStatus"]["statusListCredential"].as_str().unwrap().ends_with("/status/delegations-1"));
    let proofs = cawg_consent_test::verify_proofs(&credential).unwrap();
    let signers: Vec<String> = proofs.iter().map(|p| cawg_consent_test::did_of_vm(&p.verification_method).to_string()).collect();
    assert!(proofs.iter().all(|p| p.valid));
    assert_eq!(signers[0], wallet.did_key());
    assert_eq!(signers[1], credential["credentialSubject"]["id"].as_str().unwrap());

    let mut labels = vec![];
    for uses in [&["editorial"][..], &["social"], &["editorial", "social"]] {
        let session = server.upload().await;
        let res = sign_under(&server, &session, &grant_id, SHOOT, uses).await;
        assert_eq!(res.status(), 200, "{}", res.text().await.unwrap());
        let view: Value = res.json().await.unwrap();
        assert_eq!(view["delegation"]["grant_id"], grant_id.as_str());
        assert_eq!(view["delegation"]["valid"], true, "{}", view["delegation"]);
        assert_eq!(view["inspection"]["validation_state"], "Trusted");
        let identity = &view["inspection"]["identities"][0];
        assert_eq!(identity["status"], "trusted", "{identity}");
        assert_eq!(identity["chain_ok"], true);
        let referenced = identity["referenced"].as_array().unwrap();
        assert!(referenced.iter().any(|r| r == "cawg.delegation"), "{identity}");
        let store = view["inspection"]["manifest_store"].to_string();
        assert!(store.contains("cawg.delegation") && store.contains(&grant_id), "no cawg.delegation in the manifest");
        let label = view["inspection"]["active_manifest"].as_str().unwrap().to_string();

        // The person is told, live.
        let GrantEvent::Notice(notice) = next_event(&wallet, &mut ws).await else { panic!("expected a notice") };
        assert_eq!(notice.grant_id, grant_id);
        assert_eq!(notice.manifest_label, label);
        let signed = server.http.get(format!("{}/api/sessions/{session}/asset", server.origin)).send().await.unwrap().bytes().await.unwrap();
        assert_eq!(notice.asset_sha256, didcomm_agent::signoff::b64url(&Sha256::digest(&signed)));
        labels.push(label);
    }

    let detail = server.get_json(&format!("/api/grants/{grant_id}")).await;
    assert_eq!(detail["grant"]["status"], "active");
    let log: Vec<&str> = detail["log"].as_array().unwrap().iter().map(|l| l["manifest_label"].as_str().unwrap()).collect();
    assert_eq!(log, labels);
    assert!(detail["log"].as_array().unwrap().iter().all(|l| l["notice_delivered"] == true));
    let list = server.get_json("/api/grants").await;
    assert_eq!(list["grants"][0]["signed"], 3);
}

#[tokio::test]
async fn out_of_scope_requests_are_refused() {
    let server = start().await;
    let (grant_id, _, _ws) = grant(&server, &participant_wallet(), shoot_form()).await;
    let session = server.upload().await;
    for (production, uses) in [("urn:example:production:other-shoot", &["editorial"][..]), (SHOOT, &["editorial", "advertising"])] {
        let res = sign_under(&server, &session, &grant_id, production, uses).await;
        assert_eq!(res.status(), 403);
        assert!(res.text().await.unwrap().contains(problem::OUT_OF_SCOPE));
    }
    let res = sign_under(&server, &session, "urn:uuid:00000000-0000-0000-0000-000000000000", SHOOT, &["editorial"]).await;
    assert_eq!(res.status(), 403);
    let view = server.get_json(&format!("/api/sessions/{session}")).await;
    assert_eq!(view["signed"], false);
}

async fn status_bit(server: &Server, credential: &Value) -> bool {
    // Signed by who the credential names, with a key of its own.
    let list = server.get_json("/status/delegations-1").await;
    let document = server.get_json("/status/did.json").await;
    didcomm_agent::status::is_set(&credential["credentialStatus"], &list, &document).unwrap()
}

#[tokio::test]
async fn the_status_list_has_an_authority_of_its_own() {
    let server = start().await;
    let (_, credential, _ws) = grant(&server, &participant_wallet(), shoot_form()).await;
    let (service, status) = (server.get_json("/.well-known/did.json").await, server.get_json("/status/did.json").await);
    let entry = &credential["credentialStatus"];
    assert_eq!(status["id"], format!("{}:status", service["id"].as_str().unwrap()));
    assert_eq!(entry["statusListIssuer"], status["id"]);
    // A did:web's host is an https one, also on this machine
    assert_eq!(entry["statusListCredential"], format!("{}/status/delegations-1", server.origin.replace("http://", "https://")));
    let keys = |d: &Value| d["verificationMethod"].as_array().unwrap().iter().map(|m| m["publicKeyMultibase"].clone()).collect::<Vec<_>>();
    assert!(!keys(&status).iter().any(|k| keys(&service).contains(k)));
}

#[tokio::test]
async fn a_repeated_message_gets_the_same_answer() {
    use didcomm_agent::{agent::PROBLEM_REPORT, signoff, Message};
    let server = start().await;
    let (grant_id, _, mut ws) = grant(&server, &participant_wallet(), shoot_form()).await;
    let key = SigningKey::from_pkcs8_pem(&pki("participant.key")).unwrap();
    let now = didcomm_agent::agent::now();
    let revoke = |reason: &str| Message::new(signoff::REVOKE, serde_json::json!({ "grant_id": grant_id, "reason": reason })).expires_time(now + 60);

    // It expired: refused, and the grant stands.
    ws.send_with_proof(&revoke("late").expires_time(now), &key).await.unwrap();
    let refused = ws.recv().await.unwrap();
    assert_eq!((refused.type_.as_str(), refused.body["code"].as_str().unwrap()), (PROBLEM_REPORT, problem::EXPIRED));
    assert_eq!(server.get_json(&format!("/api/grants/{grant_id}")).await["grant"]["status"], "active");

    let message = revoke("changed my mind");
    ws.send_with_proof(&message, &key).await.unwrap();
    let ack = ws.recv().await.unwrap();
    assert_eq!(ack.body, serde_json::json!({ "status": "revoked", "grant_id": grant_id }));
    ws.send_with_proof(&message, &key).await.unwrap();
    assert_eq!(ws.recv().await.unwrap(), ack);

    // Something else under the same id.
    let mut changed = revoke("another reason");
    changed.id = message.id.clone();
    ws.send_with_proof(&changed, &key).await.unwrap();
    assert_eq!(ws.recv().await.unwrap().body["code"], problem::PAYLOAD_MISMATCH);
    assert_eq!(server.get_json(&format!("/api/grants/{grant_id}")).await["grant"]["revoke_reason"], "changed my mind");
}

/// The `proof` of a message is by did-com-o-tron's did:web.
async fn check_signed_by_service(server: &Server, message: &didcomm_agent::Message) {
    let json = server.get_json("/.well-known/did.json").await;
    let did = json["id"].as_str().unwrap();
    let document = didcomm_agent::DidDoc::from_json(did, &json).unwrap();
    let kid = didcomm_agent::proof::verify_web(message, message.from.as_deref().unwrap(), "proof", did, &document).unwrap();
    assert_eq!(kid, Some(format!("{did}#key-ed25519")));
}

#[tokio::test]
async fn the_wallet_hears_of_a_revocation_when_it_reconnects() {
    let server = start().await;
    let wallet = participant_wallet();
    let (grant_id, _, ws) = grant(&server, &wallet, shoot_form()).await;
    let (client, inviter) = (ws.client().clone(), ws.inviter().clone());
    drop(ws);
    tokio::time::sleep(Duration::from_millis(200)).await;
    server.post_json(&format!("/api/grants/{grant_id}/revoke")).await;
    assert_eq!(server.get_json(&format!("/api/grants/{grant_id}")).await["grant"]["pending_revoke"], true);

    let mut ws = client.connect_ws(&inviter).await.unwrap();
    ws.ping().await.unwrap();
    let GrantEvent::Revoked(r, message) = next_event(&wallet, &mut ws).await else { panic!("expected the queued revoke") };
    assert_eq!(r.grant_id, grant_id);
    check_signed_by_service(&server, &message).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(server.get_json(&format!("/api/grants/{grant_id}")).await["grant"]["pending_revoke"], false);
}

#[tokio::test]
async fn revoked_from_the_ui_is_refused_and_the_wallet_is_told() {
    let server = start().await;
    let wallet = participant_wallet();
    let (grant_id, credential, mut ws) = grant(&server, &wallet, shoot_form()).await;
    let session = server.upload().await;
    assert_eq!(sign_under(&server, &session, &grant_id, SHOOT, &["editorial"]).await.status(), 200);
    assert!(matches!(next_event(&wallet, &mut ws).await, GrantEvent::Notice(_)));
    assert!(!status_bit(&server, &credential).await);

    let res = server.post_with(&format!("/api/grants/{grant_id}/revoke"), serde_json::json!({ "reason": "shoot cancelled" })).await;
    assert_eq!(res.status(), 200);
    let GrantEvent::Revoked(r, message) = next_event(&wallet, &mut ws).await else { panic!("expected a revoke") };
    assert_eq!(r.grant_id, grant_id);
    assert_eq!(r.reason.as_deref(), Some("shoot cancelled"));
    assert_eq!(r.request_id.as_deref(), credential["evidence"][0]["request"].as_str());
    check_signed_by_service(&server, &message).await;
    assert!(status_bit(&server, &credential).await);

    let res = sign_under(&server, &server.upload().await, &grant_id, SHOOT, &["editorial"]).await;
    assert_eq!(res.status(), 403);
    assert!(res.text().await.unwrap().contains(problem::DELEGATION_REVOKED));
    let detail = server.get_json(&format!("/api/grants/{grant_id}")).await;
    assert_eq!(detail["grant"]["revoked_by"], "did-com-o-tron");
}

#[tokio::test]
async fn revoked_from_the_wallet_is_refused() {
    let server = start().await;
    let wallet = participant_wallet();
    let (grant_id, credential, mut ws) = grant(&server, &wallet, shoot_form()).await;
    wallet.revoke(&mut ws, &grant_id, Some("changed my mind")).await.unwrap();
    assert!(status_bit(&server, &credential).await);
    let res = sign_under(&server, &server.upload().await, &grant_id, SHOOT, &["editorial"]).await;
    assert_eq!(res.status(), 403);
    assert!(res.text().await.unwrap().contains(problem::DELEGATION_REVOKED));
    let detail = server.get_json(&format!("/api/grants/{grant_id}")).await;
    assert_eq!(detail["grant"]["revoked_by"], "principal");
    assert_eq!(detail["grant"]["revoke_reason"], "changed my mind");
}

#[tokio::test]
async fn notices_wait_until_the_wallet_reconnects() {
    let server = start().await;
    let wallet = participant_wallet();
    let form = shoot_form();
    let res = server.post_with("/api/grants", form).await.error_for_status().unwrap();
    let view: Value = res.json().await.unwrap();
    let client = WalletClient::new();
    let inviter = client.accept(view["invitation"]["invitation_url"].as_str().unwrap()).unwrap();
    let mut ws = client.connect_ws(&inviter).await.unwrap();
    ws.ping().await.unwrap();
    let Outcome::Granted { grant_id, .. } = wallet.run(&mut ws, |_| true, |_: &str| {}).await.unwrap() else { panic!("no grant") };
    drop(ws);
    tokio::time::sleep(Duration::from_millis(200)).await;

    let session = server.upload().await;
    assert_eq!(sign_under(&server, &session, &grant_id, SHOOT, &["social"]).await.status(), 200);
    let detail = server.get_json(&format!("/api/grants/{grant_id}")).await;
    assert_eq!(detail["log"][0]["notice_delivered"], false);

    let mut ws = client.connect_ws(&inviter).await.unwrap();
    ws.ping().await.unwrap();
    let GrantEvent::Notice(notice) = next_event(&wallet, &mut ws).await else { panic!("expected the queued notice") };
    assert_eq!(notice.grant_id, grant_id);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let detail = server.get_json(&format!("/api/grants/{grant_id}")).await;
    assert_eq!(detail["log"][0]["notice_delivered"], true);
    assert!(detail["grant"]["pending_notices"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn bad_grant_forms_are_rejected_up_front() {
    let server = start().await;
    for form in [
        serde_json::json!({ "production": SHOOT, "uses": ["editorial"], "days": 40 }),
        serde_json::json!({ "production": "not a uri", "uses": ["editorial"] }),
        serde_json::json!({ "production": SHOOT, "uses": [] }),
        serde_json::json!({ "production": SHOOT, "uses": ["editorial"], "domain": "everything" }),
    ] {
        assert_eq!(server.post_with("/api/grants", form.clone()).await.status(), 400, "{form}");
    }
}

// ---- Milestone 7: consent under a delegation ----

async fn sign_with_consent(server: &Server, session: &str, grant_id: &str, public: Value, email: &str, template: &str) -> reqwest::Response {
    let body = serde_json::json!({
        "grant_id": grant_id, "production": SHOOT, "uses": ["editorial"], "roles": ["cawg.creator"],
        "consent": { "template": template, "subject_email": email, "public": public, "private": { "fee": "500.00" } },
    });
    server.post_with(&format!("/api/sessions/{session}/sign-under-grant"), body).await
}

fn editorial_grant() -> Value {
    serde_json::json!({ "production": SHOOT, "uses": ["editorial", "archival"], "days": 30 })
}

#[tokio::test]
async fn consent_under_a_grant_carries_the_whole_chain() {
    let server = start().await;
    let wallet = participant_wallet();
    let (grant_id, credential, _ws) = grant(&server, &wallet, editorial_grant()).await;
    let session = server.upload().await;
    let public = serde_json::json!({ "permittedUses": ["editorial", "archival"], "territory": "GB" });
    let res = sign_with_consent(&server, &session, &grant_id, public, "participant@example.com", "editorial-release").await;
    assert_eq!(res.status(), 200, "{}", res.text().await.unwrap());
    let view: Value = res.json().await.unwrap();

    assert_eq!(view["inspection"]["validation_state"], "Trusted");
    let identity = &view["inspection"]["identities"][0];
    let referenced: Vec<&str> = identity["referenced"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(referenced.contains(&"cawg.delegation") && referenced.contains(&"cawg.consent"), "{referenced:?}");

    // Human → agent → consent.
    let chain = &view["delegation"];
    assert_eq!(chain["valid"], true, "{chain}");
    assert_eq!(chain["principal"], "mailto:participant@example.com");
    assert_eq!(chain["principal_key"], wallet.did_key());
    assert_eq!(chain["agent"], credential["credentialSubject"]["id"]);
    let passed: Vec<&str> = chain["verification"].as_array().unwrap().iter().filter(|o| o["pass"] == true).filter_map(|o| o["code"].as_str()).collect();
    for code in ["principal_verified", "signatures_valid", "agent_match", "consent.agent_proof", "consent.uses_in_scope", "consent.delegation_evidence"] {
        assert!(passed.contains(&format!("cawg.delegation.{code}").as_str()), "{code}: {passed:?}");
    }

    // consent-a-tron's own checks hold; its participant check is superseded.
    let consent = &view["consent"];
    assert_eq!(consent["valid"], true, "{consent}");
    let outcomes = consent["verification"].as_array().unwrap();
    for code in ["schema_valid", "signature_valid", "binding_match"] {
        assert!(outcomes.iter().any(|o| o["code"] == format!("cawg.consent.credential.{code}") && o["pass"] == true), "{code}");
    }
    assert!(outcomes.iter().any(|o| o["explanation"].as_str().unwrap_or_default().starts_with("superseded")), "{outcomes:?}");

    // The credential in the asset: issuer proof by did-com-o-tron, participant proof by the agent.
    let signed = server.http.get(format!("{}/api/sessions/{session}/asset", server.origin)).send().await.unwrap().bytes().await.unwrap();
    let report = cawg_consent_test::verify::verify_asset(&repo_root(), "image/jpeg", &signed, &Default::default()).unwrap();
    let vc = &report.credentials[0];
    assert_eq!(vc.subject, "mailto:participant@example.com");
    let store = view["inspection"]["manifest_store"].to_string();
    assert!(store.contains("DelegationEvidence"));
}

#[tokio::test]
async fn consent_outside_the_grant_is_refused() {
    let server = start().await;
    let (grant_id, _, _ws) = grant(&server, &participant_wallet(), editorial_grant()).await;
    let session = server.upload().await;
    let cases = [
        // A use the grant doesn't name.
        (serde_json::json!({ "permittedUses": ["editorial", "commercial"] }), "participant@example.com", "editorial-release", problem::OUT_OF_SCOPE),
        // AI training needs its own use.
        (serde_json::json!({ "permittedUses": ["editorial"], "aiTraining": "allowed" }), "participant@example.com", "editorial-release", problem::OUT_OF_SCOPE),
        // Consent for someone other than the principal.
        (serde_json::json!({ "permittedUses": ["editorial"] }), "someone@example.com", "editorial-release", problem::EMAIL_MISMATCH),
        // No uses stated at all.
        (serde_json::json!({}), "participant@example.com", "minimal", problem::OUT_OF_SCOPE),
    ];
    for (public, email, template, code) in cases {
        let res = sign_with_consent(&server, &session, &grant_id, public.clone(), email, template).await;
        assert_eq!(res.status(), 403, "{public}");
        assert!(res.text().await.unwrap().contains(code), "{public}");
    }
    let view = server.get_json(&format!("/api/sessions/{session}")).await;
    assert_eq!(view["signed"], false);
    let detail = server.get_json(&format!("/api/grants/{grant_id}")).await;
    assert!(detail["log"].as_array().unwrap().is_empty());
}

// ---- Milestone 8: flow 3, a remote agent signs under the person's grant ----

#[tokio::test]
async fn identity_consent_under_an_asset_grant_is_refused() {
    let server = start().await;
    let form = serde_json::json!({ "production": SHOOT, "uses": ["editorial"], "domain": "asset" });
    let (grant_id, _, _ws) = grant(&server, &participant_wallet(), form).await;
    let session = server.upload().await;
    let public = serde_json::json!({ "permittedUses": ["editorial"] });
    let res = sign_with_consent(&server, &session, &grant_id, public, "participant@example.com", "editorial-release").await;
    assert_ne!(res.status(), 200);
    assert!(res.text().await.unwrap().contains(problem::OUT_OF_SCOPE));
}

/// The test PKI's remote agent: a CAWG cert (Riley Remote Agent, agent@example.com).
fn remote_agent_wallet() -> SignoffWallet {
    let key = SigningKey::from_pkcs8_pem(&pki("remote-agent.key")).unwrap();
    let chain = signer::x509::pem_chain_to_der(&pki("remote-agent.chain.pem")).unwrap();
    let root = signer::x509::pem_chain_to_der(&pki("cawg-root.pem")).unwrap().into_iter().next();
    SignoffWallet::new(key, chain, root)
}

/// A grant to a remote agent that the participant has approved.
struct Pending {
    request: String,
    /// The agent's invitation.
    invitation: Value,
    grant_id: String,
    /// The participant's wallet, waiting for the ack.
    principal: tokio::task::JoinHandle<(anyhow::Result<Outcome>, WsSession)>,
}

/// Asks the participant for a delegation to the remote agent `agent`, up to
/// where the agent has to accept it.
async fn grant_pending(server: &Server, agent: &SignoffWallet) -> Pending {
    let form = serde_json::json!({ "agent": agent.did_key(), "production": SHOOT, "uses": ["editorial", "archival"], "days": 30 });
    let view: Value = server.post_with("/api/grants", form).await.error_for_status().unwrap().json().await.unwrap();
    let mut ws = connect(&view["invitation"]).await;
    let principal = tokio::spawn(async move { (participant_wallet().run(&mut ws, |_| true, |_: &str| {}).await, ws) });
    let request = view["request_id"].as_str().unwrap().to_string();
    let status = wait_for_request(server, &request, "accepting").await;
    let grant_id = status["grant_id"].as_str().unwrap().to_string();
    Pending { request, invitation: status["agent_invitation"].clone(), grant_id, principal }
}

async fn wait_for_request(server: &Server, request: &str, status: &str) -> Value {
    for _ in 0..50 {
        let view = server.get_json(&format!("/api/grant-requests/{request}")).await;
        if view["status"] == status {
            return view;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the grant request never reached `{status}`: {}", server.get_json(&format!("/api/grant-requests/{request}")).await);
}

/// The participant grants the remote agent a delegation, and it accepts.
async fn grant_to_remote(server: &Server, agent: &SignoffWallet) -> (String, Value, WsSession) {
    let pending = grant_pending(server, agent).await;
    let mut ws = connect(&pending.invitation).await;
    let accepted = tokio::time::timeout(Duration::from_secs(60), agent.run(&mut ws, |_| true, |_: &str| {})).await.expect("accept timed out").unwrap();
    let Outcome::Accepted { grant_id, credential: theirs } = accepted else { panic!("expected an acceptance, got {accepted:?}") };
    let (outcome, ws) = pending.principal.await.unwrap();
    let Outcome::Granted { grant_id: id, credential } = outcome.unwrap() else { panic!("expected a grant") };
    assert_eq!((&grant_id, &theirs), (&id, &credential), "both get the same delegation");
    (grant_id, credential, ws)
}

/// Requests a flow 3 signature and runs `agent` against the invitation.
async fn run_delegated(server: &Server, session: &str, agent: &SignoffWallet, options: Value) -> anyhow::Result<Outcome> {
    let res = server.post_with(&format!("/api/sessions/{session}/signoff"), options).await;
    assert_eq!(res.status(), 200, "{}", res.text().await.unwrap());
    let view: Value = res.json().await.unwrap();
    let client = WalletClient::new();
    let inviter = client.accept(view["invitation_url"].as_str().unwrap()).unwrap();
    let mut ws = client.connect_ws(&inviter).await.unwrap();
    ws.ping().await.unwrap();
    tokio::time::timeout(Duration::from_secs(60), agent.run(&mut ws, |_| true, |_: &str| {})).await.expect("exchange timed out")
}

fn delegated_options(grant_id: &str, production: &str, uses: &[&str]) -> Value {
    serde_json::json!({ "delegated": { "grant_id": grant_id, "production": production, "uses": uses } })
}

#[tokio::test]
async fn a_remote_agent_signs_under_the_grant() {
    let server = start().await;
    let (principal, agent) = (participant_wallet(), remote_agent_wallet());
    let (grant_id, credential, mut principal_ws) = grant_to_remote(&server, &agent).await;
    // Both have signed before it can be used.
    assert_eq!(credential["proof"].as_array().unwrap().len(), 2);
    assert_eq!(credential["credentialSubject"]["id"], agent.did_key());

    for round in 0..2 {
        let session = server.upload().await;
        let outcome = run_delegated(&server, &session, &agent, delegated_options(&grant_id, SHOOT, &["editorial"])).await.unwrap();
        let Outcome::Signed(ack) = outcome else { panic!("expected a signature, got {outcome:?}") };
        assert_eq!(ack.grant_id.as_deref(), Some(grant_id.as_str()));

        let view = wait_for_status(&server, &session, "signed").await;
        assert_eq!(view["inspection"]["validation_state"], "Trusted");
        let identity = &view["inspection"]["identities"][0];
        assert_eq!(identity["status"], "trusted", "{identity}");
        assert_eq!(identity["emails"][0], "agent@example.com");
        assert!(identity["referenced"].as_array().unwrap().iter().any(|r| r == "cawg.delegation"));
        let chain = &view["delegation"];
        assert_eq!(chain["valid"], true, "{chain}");
        assert_eq!(chain["agent"], agent.did_key());
        assert_eq!(chain["principal_key"], principal.did_key());
        assert_eq!(view["signoff"]["signer"]["emails"][0], "agent@example.com");

        // The principal hears about it.
        let GrantEvent::Notice(notice) = next_event(&principal, &mut principal_ws).await else { panic!("expected a notice") };
        assert_eq!(notice.grant_id, grant_id);
        assert_eq!(notice.agent, agent.did_key());

        // Using it doesn't change it.
        let detail = server.get_json(&format!("/api/grants/{grant_id}")).await;
        assert_eq!(detail["grant"]["credential"], credential, "round {round}");
        assert_eq!(detail["log"].as_array().unwrap().len(), round + 1);
    }
}

/// A grant that never became active: its bit is set, and it can't be used.
async fn check_unusable(server: &Server, grant_id: &str, status: &str) {
    let detail = server.get_json(&format!("/api/grants/{grant_id}")).await;
    assert_eq!(detail["grant"]["status"], status);
    assert_eq!(detail["grant"]["credential"]["proof"].as_array().unwrap().len(), 1);
    assert!(status_bit(server, &detail["grant"]["credential"]).await);
    let path = format!("/api/sessions/{}/signoff", server.upload().await);
    let res = server.post_with(&path, delegated_options(grant_id, SHOOT, &["editorial"])).await;
    assert_eq!(res.status(), 403);
}

#[tokio::test]
async fn a_grant_waits_until_the_remote_agent_accepts_it() {
    let server = start().await;
    let agent = remote_agent_wallet();
    let pending = grant_pending(&server, &agent).await;
    let path = format!("/api/sessions/{}/signoff", server.upload().await);
    let res = server.post_with(&path, delegated_options(&pending.grant_id, SHOOT, &["editorial"])).await;
    assert_eq!(res.status(), 403);
    assert!(res.text().await.unwrap().contains("has not accepted"));

    // The agent declines: that ends it for both.
    let outcome = agent.run(&mut connect(&pending.invitation).await, |_| false, |_: &str| {}).await.unwrap();
    assert!(matches!(outcome, Outcome::Declined));
    let (outcome, _) = pending.principal.await.unwrap();
    assert!(format!("{:#}", outcome.unwrap_err()).contains("the agent declined"));
    wait_for_request(&server, &pending.request, "failed").await;
    check_unusable(&server, &pending.grant_id, "failed").await;
}

#[tokio::test]
async fn only_the_named_agent_can_accept_a_grant() {
    let server = start().await;
    let pending = grant_pending(&server, &remote_agent_wallet()).await;
    let err = participant_wallet().run(&mut connect(&pending.invitation).await, |_| true, |_: &str| {}).await.unwrap_err();
    assert!(format!("{err:#}").contains("not to this agent"), "{err:#}");
    assert!(pending.principal.await.unwrap().0.is_err());
    wait_for_request(&server, &pending.request, "failed").await;
    check_unusable(&server, &pending.grant_id, "failed").await;
}

#[tokio::test]
async fn a_grant_revoked_before_it_was_accepted_stays_revoked() {
    let server = start().await;
    let agent = remote_agent_wallet();
    let pending = grant_pending(&server, &agent).await;
    server.post_json(&format!("/api/grants/{}/revoke", pending.grant_id)).await;
    let err = agent.run(&mut connect(&pending.invitation).await, |_| true, |_: &str| {}).await.unwrap_err();
    assert!(format!("{err:#}").contains(problem::DELEGATION_REVOKED), "{err:#}");
    check_unusable(&server, &pending.grant_id, "revoked").await;
}

#[tokio::test]
async fn a_remote_agent_gives_consent_within_the_grant() {
    let server = start().await;
    let agent = remote_agent_wallet();
    let (grant_id, _, _ws) = grant_to_remote(&server, &agent).await;
    let session = server.upload().await;
    let mut options = delegated_options(&grant_id, SHOOT, &["editorial"]);
    options["consent"] = serde_json::json!({
        "template": "editorial-release", "subject_email": "participant@example.com",
        "public": { "permittedUses": ["editorial"], "territory": "GB" }, "private": { "fee": "300.00" }
    });
    let outcome = run_delegated(&server, &session, &agent, options).await.unwrap();
    assert!(matches!(outcome, Outcome::Signed(_)), "{outcome:?}");
    let view = wait_for_status(&server, &session, "signed").await;
    assert_eq!(view["delegation"]["valid"], true, "{}", view["delegation"]);
    assert_eq!(view["consent"]["valid"], true, "{}", view["consent"]);
    let passed: Vec<&str> =
        view["delegation"]["verification"].as_array().unwrap().iter().filter(|o| o["pass"] == true).filter_map(|o| o["code"].as_str()).collect();
    for code in ["consent.agent_proof", "consent.delegation_evidence", "consent.uses_in_scope", "agent_match", "principal_verified"] {
        assert!(passed.contains(&format!("cawg.delegation.{code}").as_str()), "{code}: {passed:?}");
    }

    // Consent beyond the grant is refused before any invitation.
    let mut options = delegated_options(&grant_id, SHOOT, &["editorial"]);
    options["consent"] = serde_json::json!({
        "template": "editorial-release", "subject_email": "participant@example.com", "public": { "permittedUses": ["commercial"] }
    });
    let res = server.post_with(&format!("/api/sessions/{}/signoff", server.upload().await), options).await;
    assert_eq!(res.status(), 403);
    assert!(res.text().await.unwrap().contains(problem::OUT_OF_SCOPE));
}

#[tokio::test]
async fn flow_3_refuses_what_the_grant_does_not_allow() {
    let server = start().await;
    let (principal, agent) = (participant_wallet(), remote_agent_wallet());
    let (grant_id, _, mut principal_ws) = grant_to_remote(&server, &agent).await;
    let session = server.upload().await;

    // Out of scope.
    for (production, uses) in [("urn:example:production:other", &["editorial"][..]), (SHOOT, &["commercial"])] {
        let res = server.post_with(&format!("/api/sessions/{session}/signoff"), delegated_options(&grant_id, production, uses)).await;
        assert_eq!(res.status(), 403);
        assert!(res.text().await.unwrap().contains(problem::OUT_OF_SCOPE));
    }
    // A remote agent's grant can't be used by did-com-o-tron's own agent (flow 2) …
    let res = sign_under(&server, &session, &grant_id, SHOOT, &["editorial"]).await;
    assert_eq!(res.status(), 403);
    assert!(res.text().await.unwrap().contains("remote agent"));
    // … and another wallet can't answer for the agent: it isn't the delegation's subject.
    let wrong = participant_wallet();
    let err = run_delegated(&server, &session, &wrong, delegated_options(&grant_id, SHOOT, &["editorial"])).await.unwrap_err();
    assert!(format!("{err:#}").contains("not to this agent"), "{err:#}");
    wait_for_status(&server, &session, "failed").await;

    // Revoked by the principal: refused up front.
    principal.revoke(&mut principal_ws, &grant_id, None).await.unwrap();
    let res = server.post_with(&format!("/api/sessions/{session}/signoff"), delegated_options(&grant_id, SHOOT, &["editorial"])).await;
    assert_eq!(res.status(), 403);
    assert!(res.text().await.unwrap().contains(problem::DELEGATION_REVOKED));
    let view = server.get_json(&format!("/api/sessions/{session}")).await;
    assert_eq!(view["signed"], false);
}

#[tokio::test]
async fn own_agent_grants_are_not_for_flow_3() {
    let server = start().await;
    let (grant_id, _, _ws) = grant(&server, &participant_wallet(), shoot_form()).await;
    let session = server.upload().await;
    let res = server.post_with(&format!("/api/sessions/{session}/signoff"), delegated_options(&grant_id, SHOOT, &["editorial"])).await;
    assert_eq!(res.status(), 400);
}

async fn verify_upload(server: &Server, bytes: Vec<u8>) -> Value {
    let part = reqwest::multipart::Part::bytes(bytes).file_name("signed.jpg").mime_str("image/jpeg").unwrap();
    let res = server.http.post(format!("{}/api/verify", server.origin)).multipart(reqwest::multipart::Form::new().part("file", part)).send().await.unwrap();
    assert_eq!(res.status(), 200);
    res.json().await.unwrap()
}

fn codes(report: &Value, pass: bool) -> Vec<String> {
    report["delegation"]["verification"].as_array().into_iter().flatten().filter(|o| o["pass"] == pass).filter_map(|o| o["code"].as_str().map(str::to_string)).collect()
}

#[tokio::test]
async fn verify_page_reports_the_chain_and_live_revocation() {
    let server = start().await;
    let wallet = participant_wallet();
    let (grant_id, _credential, _ws) = grant(&server, &wallet, editorial_grant()).await;
    let session = server.upload().await;
    let public = serde_json::json!({ "permittedUses": ["editorial"], "territory": "GB" });
    let res = sign_with_consent(&server, &session, &grant_id, public, "participant@example.com", "editorial-release").await;
    assert_eq!(res.status(), 200, "{}", res.text().await.unwrap());
    let signed = server.http.get(format!("{}/api/sessions/{session}/asset", server.origin)).send().await.unwrap().bytes().await.unwrap().to_vec();

    let report = verify_upload(&server, signed.clone()).await;
    assert_eq!(report["valid"], true, "{report}");
    assert_eq!(report["c2pa_state"], "Trusted");
    assert_eq!(report["status_source"], "live");
    assert_eq!(report["consent"][0]["valid"], true);
    assert!(codes(&report, true).contains(&"cawg.delegation.not_revoked".to_string()), "{report}");

    // Revoked afterwards: the same asset no longer verifies.
    server.post_json(&format!("/api/grants/{grant_id}/revoke")).await;
    let report = verify_upload(&server, signed).await;
    assert_eq!(report["valid"], false);
    assert!(codes(&report, false).contains(&"cawg.delegation.revoked".to_string()), "{report}");

    // An asset without Content Credentials.
    let plain = std::fs::read(repo_root().join("fixtures/sample.jpg")).unwrap();
    let report = verify_upload(&server, plain).await;
    assert_eq!(report["has_manifest"], false);
    assert_eq!(report["valid"], false);
}
