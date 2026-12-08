//! Flow 1 over DIDComm: CAWG Sign-off 1.0 `direct` mode, requester side.
//!
//! One task per invitation:
//! 1. wait for the wallet to connect over a WebSocket (needed to push
//!    `sign-request` while c2pa-rs is signing);
//! 2. send `request` (asset hash, thumbnail, announced assertions, roles,
//!    accepted CAWG roots, a fresh challenge);
//! 3. check `consent`: challenge, signature by the `signer_key` did:key,
//!    which must be the leaf certificate's key, and the chain to the CAWG
//!    root (our own check);
//! 4. sign with [`DidcommWallet`]: c2pa-rs asks it for the identity
//!    signature, it sends `sign-request` and waits for `signature`
//!    ([`signer::wallet::WalletRawSigner`] verifies it against the leaf key);
//! 5. verify the result, keep it in the session, send `ack`.
//!
//! Progress goes to the session (`signoff`) and to SSE listeners.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context as _, Result};
use didcomm::Message;
use didcomm_agent::{
    agent::{new_id, now, PROBLEM_REPORT},
    keys,
    signoff::{self, problem, AckBody, AssertionSummary, AssetInfo, ConsentBody, RequestBody, SignRequestBody, SignatureBody, X509Params},
    Agent, AgentEvent, Inbound,
};
use rand_core::RngCore as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use signer::{wallet::Wallet, IdentityRequest};
use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

use crate::{
    consent::{self, ConsentForm, ConsentView, Issued},
    AppState,
};

/// How long a wallet has to connect after the invitation is created.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// How long the person has to approve the request.
const REQUEST_TTL: Duration = Duration::from_secs(10 * 60);
/// How long the wallet has to answer a `sign-request`.
const SIGN_TTL: Duration = Duration::from_secs(300);
const MAX_THUMBNAIL_BYTES: usize = 256 * 1024;

/// Why a message was refused: (problem code, explanation).
type Refusal = (&'static str, String);

/// What a verified `consent` gives the requester.
struct Consented {
    chain: Vec<Vec<u8>>,
    signer: SignerView,
    /// The consent credential with both proofs, when consent was requested.
    cosigned: Option<serde_json::Value>,
}

/// Options for a sign-off request (`POST /api/sessions/{id}/signoff`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SignoffOptions {
    pub purpose: Option<String>,
    pub roles: Option<Vec<String>>,
    /// Consent for the person to cosign; it goes into `cawg.consent`.
    pub consent: Option<ConsentForm>,
}

/// A session's sign-off progress, as the UI sees it.
#[derive(Debug, Clone, Serialize)]
pub struct SignoffStatus {
    /// `waiting`, `requested`, `consented`, `signing`, `signed`, `declined`
    /// or `failed`.
    pub status: String,
    pub detail: Option<String>,
    /// The wallet's certificate, once consent is verified.
    pub signer: Option<SignerView>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignerView {
    pub common_name: Option<String>,
    pub emails: Vec<String>,
    pub did_key: String,
}

impl SignoffOptions {
    pub fn validate(&self) -> Result<(), String> {
        if self.purpose.as_ref().is_some_and(|p| p.chars().count() > 500) {
            return Err("purpose is limited to 500 characters".into());
        }
        if let Some(roles) = &self.roles {
            if roles.len() > 5 || roles.iter().any(|r| r.is_empty() || r.len() > 64) {
                return Err("up to 5 roles of 1–64 characters".into());
            }
        }
        Ok(())
    }
}

/// Starts the requester side for a new invitation. Subscribes to agent
/// events before returning, so a wallet that connects at once isn't missed.
pub(crate) fn spawn(state: AppState, session: Uuid, our_did: String, options: SignoffOptions, issued: Option<Issued>) {
    let events = state.agent.subscribe();
    set_status(&state, session, "waiting", Some("waiting for the wallet to connect".into()), None);
    tokio::spawn(async move {
        let exchange = Exchange { state: state.clone(), session, our_did, options, issued };
        if let Err(e) = exchange.run(events).await {
            tracing::warn!(%session, "sign-off failed: {e:#}");
            set_status(&state, session, "failed", Some(format!("{e:#}")), None);
        }
    });
}

struct Exchange {
    state: AppState,
    session: Uuid,
    our_did: String,
    options: SignoffOptions,
    /// The consent credential with did-com-o-tron's issuer proof, if any.
    issued: Option<Issued>,
}

impl Exchange {
    /// `Ok(None)`: superseded by a newer invitation or the session expired.
    async fn run(&self, events: broadcast::Receiver<AgentEvent>) -> Result<Option<()>> {
        let agent = self.state.agent.clone();
        let Some(mut inbox) = agent.take_inbox(&self.our_did) else { return Ok(None) };
        if !self.wait_for_websocket(events).await? {
            return Ok(None);
        }

        // The asset and what the wallet is told about it.
        let (filename, format, original, active_manifest) = {
            let sessions = self.state.sessions.lock().unwrap();
            let Some(s) = sessions.get(&self.session) else { return Ok(None) };
            (s.filename.clone(), s.format, s.original.clone(), s.active_manifest.clone())
        };
        let data = original.clone();
        let thumbnail = tokio::task::spawn_blocking(move || thumbnail(&data)).await?;
        let mut announced = vec![AssertionSummary {
            label: "c2pa.actions.v2".into(),
            summary: "Opened and signed off by did-com-o-tron (edit of the uploaded image)".into(),
        }];
        if let Some(issued) = &self.issued {
            announced.push(AssertionSummary { label: consent::CONSENT_LABEL.into(), summary: consent::summary(issued) });
        }
        let roles = self.options.roles.clone().unwrap_or_else(|| vec!["cawg.creator".into()]);
        let mut challenge = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut challenge);
        let challenge = signoff::b64url(&challenge);
        let root = signer::x509::pem_chain_to_der(self.state.engine.cawg_root())?.into_iter().next().context("CAWG root")?;
        let body = RequestBody {
            mode: signoff::MODE_DIRECT.into(),
            purpose: self.options.purpose.clone().unwrap_or_else(|| format!("Confirm that you created {filename}")),
            requester_did: agent.web_did().did.clone(),
            challenge: challenge.clone(),
            asset: Some(AssetInfo {
                format: format.into(),
                sha256: signoff::b64url(&Sha256::digest(original.as_slice())),
                thumbnail: thumbnail.as_ref().map(|_| format!("#{}", signoff::ATTACH_THUMB)),
                active_manifest,
                title: Some(filename.clone()),
            }),
            assertions: announced.clone(),
            role: roles.clone(),
            x509: X509Params { accepted_roots: vec![signoff::b64url(&Sha256::digest(&root))], alg: vec![signoff::ALG_ED25519.into()] },
            consent: self.issued.as_ref().map(|_| format!("#{}", signoff::ATTACH_CONSENT)),
            delegation: None,
        };
        let connection = agent.connection_by_did(&self.our_did).context("connection gone")?;
        let mut request = Message::build(new_id(), signoff::REQUEST.into(), serde_json::to_value(&body)?)
            .pthid(connection.invitation_id.clone())
            .expires_time(now() + REQUEST_TTL.as_secs())
            .finalize();
        let mut attachments = Vec::new();
        if let Some(thumb) = &thumbnail {
            attachments.push(signoff::base64_attachment(signoff::ATTACH_THUMB, "image/jpeg", thumb));
        }
        if let Some(issued) = &self.issued {
            attachments.push(signoff::json_attachment(signoff::ATTACH_CONSENT, signoff::MEDIA_TYPE_VC, issued.credential.clone()));
            attachments.push(signoff::json_attachment(signoff::ATTACH_AGREEMENT, "application/json", issued.private_agreement.clone()));
        }
        if !attachments.is_empty() {
            request.attachments = Some(attachments);
        }
        let request_id = agent.send_on(&self.our_did, request).await?;
        self.status("requested", Some("waiting for the person to approve in their wallet".into()), None);

        // consent (or decline / problem report)
        let deadline = Instant::now() + REQUEST_TTL;
        let Consented { chain, signer, cosigned } = loop {
            let Some(inbound) = recv_until(&mut inbox, deadline).await? else { return Ok(None) };
            let msg = &inbound.message;
            match msg.type_.as_str() {
                signoff::DECLINE if signoff::thread_of(msg) == request_id => {
                    let reason = msg.body.get("reason").and_then(|r| r.as_str()).map(str::to_string);
                    self.status("declined", reason, None);
                    return Ok(Some(()));
                }
                PROBLEM_REPORT if msg.pthid.as_deref() == Some(&request_id) => {
                    let (code, comment) = signoff::problem_of(msg);
                    bail!("the wallet reported a problem: {code}: {comment}");
                }
                signoff::CONSENT if signoff::thread_of(msg) == request_id => match self.check_consent(&inbound, &challenge) {
                    Ok(ok) => break ok,
                    Err((code, e)) => {
                        self.problem(&request_id, code, &e).await;
                        bail!("consent refused: {e}");
                    }
                },
                other => tracing::debug!(session = %self.session, "ignored {other} while waiting for consent"),
            }
        };
        self.status("consented", Some("the wallet's certificate checks passed".into()), Some(signer.clone()));

        // Signing: c2pa-rs calls the DIDComm wallet from a blocking thread.
        let wallet = Arc::new(DidcommWallet {
            agent: agent.clone(),
            handle: tokio::runtime::Handle::current(),
            our_did: self.our_did.clone(),
            thid: request_id.clone(),
            chain,
            inbox: Mutex::new(inbox),
            on_sent: {
                let (state, session, signer) = (self.state.clone(), self.session, signer.clone());
                Box::new(move || set_status(&state, session, "signing", Some("waiting for the wallet's signature".into()), Some(signer.clone())))
            },
        });
        let identity = IdentityRequest { wallet: wallet.clone(), referenced: announced.iter().map(|a| a.label.clone()).collect(), roles };
        let assertions: Vec<(String, serde_json::Value)> =
            cosigned.iter().map(|c| (consent::CONSENT_LABEL.to_string(), json!({ "credentials": [c] }))).collect();
        let engine = self.state.engine.clone();
        let consent_root = self.state.consent_root.clone();
        let with_consent = cosigned.is_some();
        let result = tokio::task::spawn_blocking(move || -> Result<_> {
            let signed = engine.sign_edit_with_assertions(format, &original, Some(&filename), Some(identity), &assertions)?;
            let inspection = engine.inspect(format, &signed)?;
            // consent-a-tron's verifier, offline: schema, proof set, binding
            // to the hard-binding hash, participant = identity signer.
            let report = if with_consent {
                Some(cawg_consent_test::verify::verify_asset(&consent_root, format, &signed, &Default::default()).context("consent verification")?)
            } else {
                None
            };
            Ok((signed, inspection, report))
        })
        .await?;
        let (signed, inspection, report) = match result {
            Ok(ok) => ok,
            Err(e) => {
                self.problem(&request_id, problem::SIGNING_FAILED, &format!("{e:#}")).await;
                return Err(e.context("signing"));
            }
        };

        // Verify on the way out.
        let identity_ok = !inspection.identities.is_empty() && inspection.identities.iter().all(|i| i.chain_ok && i.status != "invalid");
        if inspection.validation_state.as_deref() == Some("Invalid") || !identity_ok {
            let e = "the signed asset did not validate";
            self.problem(&request_id, problem::SIGNING_FAILED, e).await;
            bail!(e);
        }
        if let Some(report) = &report {
            let view = ConsentView::verified(report);
            let valid = report.valid;
            if let Some(s) = self.state.sessions.lock().unwrap().get_mut(&self.session) {
                if let Some(c) = &mut s.consent {
                    c.verification = view;
                    c.valid = Some(valid);
                }
            }
            if !valid {
                let e = "the consent credential did not verify in the signed asset";
                self.problem(&request_id, problem::SIGNING_FAILED, e).await;
                bail!(e);
            }
        }
        let asset_sha256 = signoff::b64url(&Sha256::digest(&signed));
        let manifest_label = inspection.active_manifest.clone();
        {
            let mut sessions = self.state.sessions.lock().unwrap();
            let Some(s) = sessions.get_mut(&self.session) else { return Ok(None) };
            s.signed = Some(Arc::new(signed));
        }
        let ack = AckBody { status: "signed".into(), grant_id: None, manifest_label, asset_sha256: Some(asset_sha256) };
        let ack = Message::build(new_id(), signoff::ACK.into(), serde_json::to_value(ack)?).thid(request_id.clone()).finalize();
        if let Err(e) = agent.send_on(&self.our_did, ack).await {
            tracing::warn!(session = %self.session, "ack not delivered: {e:#}");
        }
        self.status("signed", None, Some(signer));
        Ok(Some(()))
    }

    /// Waits until the connection has a WebSocket. `false` if the
    /// invitation was replaced or the session ended.
    async fn wait_for_websocket(&self, events: broadcast::Receiver<AgentEvent>) -> Result<bool> {
        wait_for_websocket(&self.state.agent, &self.our_did, events).await
    }

    /// Checks a `consent`: challenge, key binding, certificate chain.
    fn check_consent(&self, inbound: &Inbound, challenge: &str) -> std::result::Result<Consented, Refusal> {
        let msg = &inbound.message;
        let body: ConsentBody = signoff::body(msg).map_err(|e| (problem::KEY_BINDING, format!("{e:#}")))?;
        let (chain, leaf) = verify_signer(&self.state, inbound, &body.challenge, challenge, &body.signer_key)?;
        let cosigned = match &self.issued {
            None => None,
            Some(issued) => {
                let returned = signoff::json_data(msg, signoff::ATTACH_CONSENT)
                    .ok_or((problem::CONSENT_TAMPERED, "the consent credential was not returned".to_string()))?;
                Some(consent::check_cosigned(&issued.credential, &returned, &body.signer_key, &leaf.emails)?)
            }
        };
        Ok(Consented { chain, signer: SignerView { common_name: leaf.common_name, emails: leaf.emails, did_key: body.signer_key }, cosigned })
    }
}

/// Key binding for a signed `consent` or `grant`: the echoed challenge,
/// the message signed by `signer_key` (a did:key), that key being the leaf
/// certificate's, and the chain to the CAWG root (our own check).
pub(crate) fn verify_signer(
    state: &AppState,
    inbound: &Inbound,
    echoed: &str,
    challenge: &str,
    signer_key: &str,
) -> std::result::Result<(Vec<Vec<u8>>, signer::x509::LeafCert), Refusal> {
    if echoed != challenge {
        return Err((problem::INVALID_CHALLENGE, "the challenge does not match the request".into()));
    }
    let signed_by = inbound.signed_by.as_deref().ok_or((problem::KEY_BINDING, "the message must be signed by `signer_key`".to_string()))?;
    if signed_by.split_once('#').map_or(signed_by, |(d, _)| d) != signer_key {
        return Err((problem::KEY_BINDING, format!("signed by {signed_by}, not the signer_key {signer_key}")));
    }
    let key = keys::did_key_ed25519(signer_key).map_err(|e| (problem::KEY_BINDING, format!("{e:#}")))?;
    let chain = signoff::x5c(&inbound.message).map_err(|e| (problem::UNTRUSTED_CERT, format!("{e:#}")))?;
    let leaf = signer::x509::verify_chain(&chain, state.engine.cawg_root()).map_err(|e| (problem::UNTRUSTED_CERT, format!("{e:#}")))?;
    if leaf.ed25519_key != key {
        return Err((problem::KEY_BINDING, "signer_key is not the certificate's key".into()));
    }
    Ok((chain, leaf))
}

/// Waits until the connection `our_did` has a WebSocket. `false` if the
/// connection was dropped (a new invitation, or the session ended).
pub(crate) async fn wait_for_websocket(agent: &Agent, our_did: &str, mut events: broadcast::Receiver<AgentEvent>) -> Result<bool> {
    let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
    loop {
        match agent.connection_by_did(our_did) {
            None => return Ok(false),
            Some(c) if c.websocket => return Ok(true),
            Some(_) => {}
        }
        match tokio::time::timeout_at(deadline, events.recv()).await {
            Err(_) => bail!("no wallet connected within {} minutes", CONNECT_TIMEOUT.as_secs() / 60),
            Ok(Err(broadcast::error::RecvError::Closed)) => return Ok(false),
            // Any event (or a lag) is a cue to check the connection again.
            Ok(Err(broadcast::error::RecvError::Lagged(_)) | Ok(_)) => {}
        }
    }
}

impl Exchange {

    async fn problem(&self, request_id: &str, code: &str, comment: &str) {
        let msg = Message::build(new_id(), PROBLEM_REPORT.into(), json!({ "code": code, "comment": comment })).pthid(request_id.into()).finalize();
        if let Err(e) = self.state.agent.send_on(&self.our_did, msg).await {
            tracing::debug!("problem report not delivered: {e:#}");
        }
    }

    fn status(&self, status: &str, detail: Option<String>, signer: Option<SignerView>) {
        set_status(&self.state, self.session, status, detail, signer);
    }
}

/// Records the session's sign-off status and tells SSE listeners.
fn set_status(state: &AppState, session: Uuid, status: &str, detail: Option<String>, signer: Option<SignerView>) {
    if let Some(s) = state.sessions.lock().unwrap().get_mut(&session) {
        let signer = signer.or_else(|| s.signoff.as_ref().and_then(|o| o.signer.clone()));
        s.signoff = Some(SignoffStatus { status: status.into(), detail: detail.clone(), signer });
    }
    state.agent.notify(&session.to_string(), status, detail);
}

/// The next inbound message, `Ok(None)` if the connection is gone.
pub(crate) async fn recv_until(inbox: &mut mpsc::UnboundedReceiver<Inbound>, deadline: Instant) -> Result<Option<Inbound>> {
    match tokio::time::timeout_at(deadline.into(), inbox.recv()).await {
        Ok(m) => Ok(m),
        Err(_) => bail!("the wallet did not answer in time"),
    }
}

/// A [`Wallet`] on the other end of a DIDComm connection: each signature
/// is a `sign-request` → `signature` round trip. Called by c2pa-rs from a
/// blocking thread.
struct DidcommWallet {
    agent: Arc<Agent>,
    handle: tokio::runtime::Handle,
    our_did: String,
    thid: String,
    chain: Vec<Vec<u8>>,
    inbox: Mutex<mpsc::UnboundedReceiver<Inbound>>,
    on_sent: Box<dyn Fn() + Send + Sync>,
}

impl Wallet for DidcommWallet {
    fn cert_chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    fn sign(&self, to_be_signed: &[u8]) -> Result<Vec<u8>> {
        let mut inbox = self.inbox.lock().map_err(|_| anyhow!("wallet inbox poisoned"))?;
        self.handle.block_on(async {
            let body = SignRequestBody { alg: signoff::ALG_ED25519.into(), to_be_signed: signoff::b64url(to_be_signed) };
            let msg = Message::build(new_id(), signoff::SIGN_REQUEST.into(), serde_json::to_value(body)?)
                .thid(self.thid.clone())
                .expires_time(now() + SIGN_TTL.as_secs())
                .finalize();
            let sent_id = self.agent.send_on(&self.our_did, msg).await?;
            (self.on_sent)();
            let deadline = Instant::now() + SIGN_TTL;
            loop {
                let Some(inbound) = recv_until(&mut inbox, deadline).await? else { bail!("the connection closed") };
                let msg = inbound.message;
                match msg.type_.as_str() {
                    signoff::SIGNATURE if signoff::thread_of(&msg) == self.thid => {
                        let body: SignatureBody = signoff::body(&msg)?;
                        return signoff::from_b64url(&body.signature);
                    }
                    signoff::DECLINE if signoff::thread_of(&msg) == self.thid => bail!("the wallet declined to sign"),
                    PROBLEM_REPORT if matches!(msg.pthid.as_deref(), Some(p) if p == self.thid || p == sent_id) => {
                        let (code, comment) = signoff::problem_of(&msg);
                        bail!("the wallet refused to sign: {code}: {comment}");
                    }
                    other => tracing::debug!("ignored {other} while waiting for a signature"),
                }
            }
        })
    }
}

/// A JPEG thumbnail (≤ 320 px, ≤ 256 KB) for the wallet to show.
fn thumbnail(asset: &[u8]) -> Option<Vec<u8>> {
    let image = image::load_from_memory(asset).ok()?.thumbnail(320, 320).to_rgb8();
    let mut out = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 80).encode_image(&image).ok()?;
    (out.len() <= MAX_THUMBNAIL_BYTES).then_some(out)
}
