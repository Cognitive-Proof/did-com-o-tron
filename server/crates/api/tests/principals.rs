//! Sign-off by people whose certificate has no email: they are known by a DID.
//! Their certificates come from an issuing CA under the test root, so each
//! chain needs two CRLs. A test binary of its own, as it sets the environment.
//! Requires the test PKI: `./scripts/make-pki.sh`.

use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        OnceLock,
    },
    time::Duration,
};

use didcomm_agent::{
    client::{WalletClient, WsSession},
    signoff_wallet::{Outcome, SignoffWallet},
};
use ed25519_dalek::{pkcs8::EncodePrivateKey, SigningKey};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod,
    KeyPair, KeyUsagePurpose, RevokedCertParams, SanType, SerialNumber,
};
use serde_json::{json, Value};

const SHOOT: &str = "urn:example:production:summer-shoot";
const REVOKED: u64 = 666;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn pki(name: &str) -> String {
    std::fs::read_to_string(repo_root().join("pki").join(name)).unwrap()
}

// ---- Certificates, CRLs and DIDs ----

/// An issuing CA, and its certificate.
struct Ca {
    issuer: Issuer<'static, KeyPair>,
    der: Vec<u8>,
}

struct World {
    /// Its CRL and the root's are there.
    issuing: Ca,
    /// Revoked by the root.
    withdrawn: Ca,
    /// Without a CRL.
    silent: Ca,
}

/// Whether `did:web:pat.example:moving` lists its key.
static MOVING: AtomicBool = AtomicBool::new(true);

fn dated(mut params: CertificateParams) -> CertificateParams {
    let now = std::time::SystemTime::now();
    params.not_before = (now - Duration::from_secs(3600)).into();
    params.not_after = (now + Duration::from_secs(86400)).into();
    params
}

fn name(attributes: &[(DnType, &str)]) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    attributes.iter().for_each(|(kind, value)| name.push(kind.clone(), *value));
    name
}

fn crl(ca: &Issuer<'static, KeyPair>, revoked: u64) -> Vec<u8> {
    let now = std::time::SystemTime::now();
    let entry = RevokedCertParams { serial_number: revoked.into(), revocation_time: now.into(), reason_code: None, invalidity_date: None };
    CertificateRevocationListParams {
        this_update: (now - Duration::from_secs(60)).into(),
        next_update: (now + Duration::from_secs(3600)).into(),
        crl_number: SerialNumber::from(1),
        issuing_distribution_point: None,
        revoked_certs: vec![entry],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(ca)
    .unwrap()
    .der()
    .to_vec()
}

/// Makes the CAs, serves the DID documents, and tells the server of both.
fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| {
        let root = Issuer::from_ca_cert_pem(&pki("cawg-root.pem"), KeyPair::from_pem(&pki("cawg-root.key")).unwrap()).unwrap();
        let ca = |common_name: &str, serial: u64| {
            let mut params = dated(CertificateParams::default());
            params.distinguished_name = name(&[(DnType::CommonName, common_name)]);
            params.serial_number = Some(serial.into());
            params.use_authority_key_identifier_extension = true;
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let key = KeyPair::generate().unwrap();
            let der = params.signed_by(&key, &root).unwrap().der().to_vec();
            Ca { issuer: Issuer::new(params, key), der }
        };
        let world = World { issuing: ca("Test Issuing CA", 1), withdrawn: ca("Withdrawn CA", REVOKED), silent: ca("Silent CA", 3) };

        let dir = std::env::temp_dir().join(format!("did-com-o-tron-crls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let lists = [("root", crl(&root, REVOKED)), ("issuing", crl(&world.issuing.issuer, REVOKED)), ("withdrawn", crl(&world.withdrawn.issuer, 1))];
        let paths = lists.map(|(name, der)| {
            let path = dir.join(format!("{name}.crl"));
            std::fs::write(&path, der).unwrap();
            path
        });
        std::env::set_var("CAWG_CRL_PATH", std::env::join_paths(paths).unwrap());
        let port = serve_dids();
        std::env::set_var("OWT_HOSTS", format!("pat.example=http://127.0.0.1:{port}"));
        world
    })
}

/// Serves the DID documents of `pat.example`, for as long as the tests run.
fn serve_dids() -> u16 {
    let (port, bound) = std::sync::mpsc::channel();
    let documents = |uri: axum::http::Uri| async move {
        let (did, key) = match uri.path() {
            "/.well-known/did.json" => ("did:web:pat.example", key(1)),
            "/other/did.json" => ("did:web:pat.example:other", key(9)),
            "/moving/did.json" => ("did:web:pat.example:moving", key(if MOVING.load(Ordering::SeqCst) { 3 } else { 9 })),
            _ => return Err(axum::http::StatusCode::NOT_FOUND),
        };
        let multibase = did_key(&key)["did:key:".len()..].to_string();
        let method = json!({ "id": "#key", "type": "Ed25519VerificationKey2020", "controller": did, "publicKeyMultibase": multibase });
        Ok(axum::Json(json!({ "id": did, "verificationMethod": [method], "assertionMethod": ["#key"] })))
    };
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            port.send(listener.local_addr().unwrap().port()).unwrap();
            axum::serve(listener, axum::Router::new().fallback(documents)).await.unwrap();
        })
    });
    bound.recv().unwrap()
}

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn did_key(key: &SigningKey) -> String {
    didcomm_agent::keys::did_key(&key.verifying_key().to_bytes())
}

/// A wallet with a certificate by `ca` for a person: with a verified name, and
/// the DIDs it names.
fn wallet_of(ca: &Ca, n: u8, serial: u64, dids: &[&str]) -> SignoffWallet {
    let legal = [
        (DnType::CommonName, "Zoë Specimen"),
        (DnType::CustomDnType(vec![2, 5, 4, 42]), "Zoë"),
        (DnType::CustomDnType(vec![2, 5, 4, 4]), "Specimen"),
    ];
    wallet_named(ca, n, serial, dids, &legal)
}

fn wallet_named(ca: &Ca, n: u8, serial: u64, dids: &[&str], subject: &[(DnType, &str)]) -> SignoffWallet {
    let mut params = dated(CertificateParams::default());
    params.distinguished_name = name(subject);
    params.serial_number = Some(serial.into());
    params.subject_alt_names = dids.iter().map(|did| SanType::URI((*did).try_into().unwrap())).collect();
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(vec![1, 3, 6, 1, 5, 5, 7, 3, 36])];
    params.use_authority_key_identifier_extension = true;
    let pair = KeyPair::from_pem(&key(n).to_pkcs8_pem(Default::default()).unwrap()).unwrap();
    let leaf = params.signed_by(&pair, &ca.issuer).unwrap().der().to_vec();
    let root = signer::x509::pem_chain_to_der(&pki("cawg-root.pem")).unwrap().remove(0);
    SignoffWallet::new(key(n), vec![leaf, ca.der.clone(), root.clone()], Some(root))
}

fn wallet(n: u8, dids: &[&str]) -> SignoffWallet {
    wallet_of(&world().issuing, n, 100 + u64::from(n), dids)
}

// ---- The server ----

struct Server {
    origin: String,
    http: reqwest::Client,
}

async fn start() -> Server {
    world();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = api::Config {
        port,
        public_origin: format!("http://127.0.0.1:{port}"),
        pki_dir: repo_root().join("pki"),
        web_dist: repo_root().join("web/dist"),
        tsa_url: None,
        session_ttl: Duration::from_secs(600),
        stub_wallet: false,
        consent_root: repo_root(),
        data_dir: std::env::temp_dir().join(format!("did-com-o-tron-test-{}", uuid::Uuid::new_v4())),
    };
    let app = api::app(&config).expect("run scripts/make-pki.sh first");
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Server { origin: config.public_origin, http: reqwest::Client::new() }
}

impl Server {
    async fn send_file(&self, path: &str, bytes: Vec<u8>) -> Value {
        let part = reqwest::multipart::Part::bytes(bytes).file_name("sample.jpg").mime_str("image/jpeg").unwrap();
        let form = reqwest::multipart::Form::new().part("file", part);
        self.http.post(format!("{}{path}", self.origin)).multipart(form).send().await.unwrap().json().await.unwrap()
    }

    async fn upload(&self) -> String {
        let view = self.send_file("/api/sessions", std::fs::read(repo_root().join("fixtures/sample.jpg")).unwrap()).await;
        view["session_id"].as_str().unwrap().to_string()
    }

    /// The status, and the JSON or text that came with it.
    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        let response = self.http.post(format!("{}{path}", self.origin)).json(&body).send().await.unwrap();
        let (status, text) = (response.status().as_u16(), response.text().await.unwrap());
        (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    async fn session(&self, id: &str) -> Value {
        self.http.get(format!("{}/api/sessions/{id}", self.origin)).send().await.unwrap().json().await.unwrap()
    }

    async fn signed(&self, id: &str) -> Vec<u8> {
        self.http.get(format!("{}/api/sessions/{id}/asset", self.origin)).send().await.unwrap().bytes().await.unwrap().to_vec()
    }

    /// A `direct` sign-off by `wallet`, with consent by `subject` if given.
    async fn sign_off(&self, session: &str, wallet: &SignoffWallet, subject: Option<&str>) -> anyhow::Result<Outcome> {
        let options = subject.map_or(json!({}), |s| json!({ "consent": consent(s) }));
        let (status, view) = self.post(&format!("/api/sessions/{session}/signoff"), options).await;
        assert_eq!(status, 200, "{view}");
        run(wallet, &mut connect(&view).await).await
    }

    /// A grant by `wallet` to the server's own agent.
    async fn grant(&self, wallet: &SignoffWallet) -> anyhow::Result<(String, Value, WsSession)> {
        let (_, view) = self.post("/api/grants", json!({ "production": SHOOT, "uses": ["editorial"], "days": 30 })).await;
        let mut ws = connect(&view["invitation"]).await;
        match run(wallet, &mut ws).await? {
            Outcome::Granted { grant_id, credential } => Ok((grant_id, credential, ws)),
            other => panic!("expected a grant, got {other:?}"),
        }
    }

    async fn sign_under(&self, session: &str, grant_id: &str, consent: Option<Value>) -> (u16, Value) {
        let body = json!({ "grant_id": grant_id, "production": SHOOT, "uses": ["editorial"], "roles": ["cawg.creator"], "consent": consent });
        self.post(&format!("/api/sessions/{session}/sign-under-grant"), body).await
    }
}

fn consent(subject: &str) -> Value {
    json!({ "template": "editorial-release", "subject": subject, "public": { "territory": "GB", "permittedUses": ["editorial"] }, "private": { "fee": "750.00" } })
}

async fn connect(invitation: &Value) -> WsSession {
    let client = WalletClient::new();
    let inviter = client.accept(invitation["invitation_url"].as_str().unwrap()).unwrap();
    let mut ws = client.connect_ws(&inviter).await.unwrap();
    ws.ping().await.unwrap();
    ws
}

async fn run(wallet: &SignoffWallet, ws: &mut WsSession) -> anyhow::Result<Outcome> {
    tokio::time::timeout(Duration::from_secs(60), wallet.run(ws, |_| true, |_: &str| {})).await.expect("exchange timed out")
}

/// The problem code in an error, without its prefix.
fn assert_refused<T>(result: anyhow::Result<T>, code: &str) {
    let error = format!("{:#}", result.err().expect("refused"));
    assert!(error.contains(&format!("cawg-signoff.{code}")), "{code}: {error}");
}

// ---- Tests ----

#[tokio::test]
async fn people_without_an_email_sign_off_and_consent() {
    let server = start().await;
    let own = did_key(&key(2));
    // By a did:web that the certificate names; by the key, with only a verified name
    for (wallet, subject) in [(wallet(1, &["did:web:pat.example"]), "did:web:pat.example"), (wallet(2, &[]), own.as_str())] {
        let session = server.upload().await;
        let outcome = server.sign_off(&session, &wallet, Some(subject)).await.unwrap();
        assert!(matches!(outcome, Outcome::Signed(_)));
        let view = server.session(&session).await;
        assert_eq!(view["inspection"]["validation_state"], "Trusted");
        assert_eq!(view["inspection"]["identities"][0]["status"], "trusted", "{view}");
        let signer = &view["signoff"]["signer"];
        assert_eq!((&signer["common_name"], &signer["emails"]), (&json!("Zoë Specimen"), &json!([])));
        assert_eq!((&signer["pseudonym"], &view["inspection"]["identities"][0]["pseudonym"]), (&json!(null), &json!(null)));
        assert_eq!(view["consent"]["subject"], subject);
        assert_eq!(view["consent"]["valid"], true, "{}", view["consent"]);
        assert!(view["consent"]["agreement_text"].as_str().unwrap().contains(subject));

        // Read back from the file alone
        let report = server.send_file("/api/verify", server.signed(&session).await).await;
        assert_eq!(report["valid"], true, "{report}");
        assert_eq!(report["consent"][0]["subject"], subject);
    }
}

#[tokio::test]
async fn consent_for_a_did_that_is_not_theirs_is_refused() {
    let server = start().await;
    let theirs = did_key(&key(9));
    let cases = [
        (theirs.as_str(), "did-mismatch"),
        ("did:web:sam.example", "did-mismatch"),
        // Never by an email that the certificate doesn't have
        ("zoe@example.com", "email-mismatch"),
    ];
    for (subject, code) in cases {
        for careful in [true, false] {
            // The wallet refuses, and when it doesn't the server does
            let mut wallet = wallet(1, &["did:web:pat.example"]);
            wallet.check_consent_subject = careful;
            let session = server.upload().await;
            let result = server.sign_off(&session, &wallet, Some(subject)).await;
            match careful {
                true => assert!(result.is_err(), "{subject}"),
                false => assert_refused(result, code),
            }
            assert_eq!(server.session(&session).await["signed"], false);
        }
    }
    // The certificate names these, but their documents don't list the key, or aren't there
    for (did, code) in [("did:web:pat.example:other", "did-mismatch"), ("did:web:pat.example:gone", "did-unavailable"), ("did:example:pat", "did-unavailable")] {
        let session = server.upload().await;
        if did.starts_with("did:web:") {
            assert_refused(server.sign_off(&session, &wallet(1, &[did]), Some(did)).await, code);
        }
        assert_refused(server.grant(&wallet(1, &[did])).await, code);
    }
}

#[tokio::test]
async fn a_did_is_checked_before_each_use_of_a_grant() {
    let server = start().await;
    let did = "did:web:pat.example:moving";
    let wallet = wallet(3, &[did]);
    let (grant_id, credential, _ws) = server.grant(&wallet).await.unwrap();
    assert_eq!(credential["credentialSubject"]["principal"], did);

    let session = server.upload().await;
    let (status, view) = server.sign_under(&session, &grant_id, Some(consent(did))).await;
    assert_eq!(status, 200, "{view}");
    assert_eq!((&view["delegation"]["valid"], &view["delegation"]["principal"]), (&json!(true), &json!(did)), "{view}");
    assert_eq!(view["consent"]["valid"], true, "{}", view["consent"]);
    let (status, refused) = server.sign_under(&server.upload().await, &grant_id, Some(consent("did:web:pat.example"))).await;
    assert!(status == 403 && refused.to_string().contains("did-mismatch"), "{refused}");

    // The document drops the key: no new use, and what was signed stays
    MOVING.store(false, Ordering::SeqCst);
    let (status, refused) = server.sign_under(&server.upload().await, &grant_id, None).await;
    assert!(status == 403 && refused.to_string().contains("did-mismatch"), "{refused}");
    let report = server.send_file("/api/verify", server.signed(&session).await).await;
    assert_eq!(report["valid"], true, "{report}");
}

#[tokio::test]
async fn a_professional_name_is_labelled_wherever_it_is_shown() {
    let server = start().await;
    let stage = [(DnType::CommonName, "Stella Sample"), (DnType::CustomDnType(vec![2, 5, 4, 65]), "Stella Sample")];
    let wallet = wallet_named(&world().issuing, 7, 107, &[], &stage);
    let session = server.upload().await;
    assert!(matches!(server.sign_off(&session, &wallet, None).await.unwrap(), Outcome::Signed(_)));
    let view = server.session(&session).await;
    for shown in [&view["signoff"]["signer"], &view["inspection"]["identities"][0]] {
        assert_eq!(shown["pseudonym"], "Stella Sample", "{view}");
    }
    let report = server.send_file("/api/verify", server.signed(&session).await).await;
    assert_eq!(report["identities"][0]["pseudonym"], "Stella Sample", "{report}");

    // And as the principal of a grant
    let (grant_id, _, _ws) = server.grant(&wallet).await.unwrap();
    let grants: Value = server.http.get(format!("{}/api/grants", server.origin)).send().await.unwrap().json().await.unwrap();
    assert!(grants["grants"].to_string().contains(r#""principal_pseudonym":"Stella Sample""#), "{grants}");
    let session = server.upload().await;
    let (status, signed) = server.sign_under(&session, &grant_id, None).await;
    assert_eq!(status, 200, "{signed}");
    let report = server.send_file("/api/verify", server.signed(&session).await).await;
    assert!(report["delegation"].to_string().contains("Stella Sample (professional name)"), "{report}");
}

#[tokio::test]
async fn a_remote_agent_accepts_a_grant_by_a_did() {
    let server = start().await;
    let (principal, agent) = (wallet(2, &[]), wallet(5, &[]));
    let form = json!({ "agent": agent.did_key(), "production": SHOOT, "uses": ["editorial"], "days": 30 });
    let (_, view) = server.post("/api/grants", form).await;
    let mut ws = connect(&view["invitation"]).await;
    let granted = tokio::spawn(async move { run(&principal, &mut ws).await });
    let request = format!("{}/api/grant-requests/{}", server.origin, view["request_id"].as_str().unwrap());
    let mut invitation = Value::Null;
    for _ in 0..50 {
        let status: Value = server.http.get(&request).send().await.unwrap().json().await.unwrap();
        invitation = status["agent_invitation"].clone();
        if !invitation.is_null() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let accepted = run(&agent, &mut connect(&invitation).await).await.unwrap();
    let Outcome::Accepted { grant_id, credential } = accepted else { panic!("expected an acceptance") };
    assert_eq!(credential["credentialSubject"]["principal"], did_key(&key(2)));
    assert!(matches!(granted.await.unwrap().unwrap(), Outcome::Granted { .. }));

    let session = server.upload().await;
    let options = json!({ "delegated": { "grant_id": grant_id, "production": SHOOT, "uses": ["editorial"] }, "consent": consent(&did_key(&key(2))) });
    let (_, view) = server.post(&format!("/api/sessions/{session}/signoff"), options).await;
    assert!(matches!(run(&agent, &mut connect(&view).await).await.unwrap(), Outcome::Signed(_)));
    let view = server.session(&session).await;
    assert_eq!((&view["delegation"]["valid"], &view["consent"]["valid"]), (&json!(true), &json!(true)), "{view}");
}

#[tokio::test]
async fn every_issuer_in_the_chain_needs_a_crl() {
    let server = start().await;
    let world = world();
    let cases = [
        // Revoked by the issuing CA; an issuing CA that the root revoked; and one without a CRL
        (wallet_of(&world.issuing, 6, REVOKED, &[]), "untrusted-cert"),
        (wallet_of(&world.withdrawn, 6, 7, &[]), "untrusted-cert"),
        (wallet_of(&world.silent, 6, 7, &[]), "status-unavailable"),
    ];
    for (wallet, code) in cases {
        let session = server.upload().await;
        assert_refused(server.sign_off(&session, &wallet, None).await, code);
        assert_refused(server.grant(&wallet).await, code);
    }
}
