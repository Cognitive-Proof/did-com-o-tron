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
    };
    let app = api::app(&config).expect("run scripts/make-pki.sh first");
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server { origin: config.public_origin, http: reqwest::Client::new() }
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
