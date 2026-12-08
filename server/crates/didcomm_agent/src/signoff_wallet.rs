//! The wallet side of CAWG Sign-off 1.0 `direct` mode, for tests and the
//! `test-agent` binary. A real wallet (milestone 7) runs the same checks
//! with a person approving each request.
//!
//! It holds a CAWG X.509 certificate with an Ed25519 key (the test PKI's
//! participant cert, issued like consent-a-tron's). It answers `request`
//! with a signed `consent` carrying its chain, checks every `sign-request`
//! against what the request announced, and signs.

use anyhow::{anyhow, bail, Result};
use didcomm::Message;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::json;
use sha2::{Digest, Sha256};
use signer::sig_structure;

use crate::{
    agent::{new_id, now, PROBLEM_REPORT, TRUST_PING_RESPONSE},
    client::WsSession,
    keys,
    signoff::{self, problem, AckBody, ConsentBody, RequestBody, SignRequestBody, SignatureBody},
};

/// What the wallet shows its user before approving.
#[derive(Debug, Clone)]
pub struct RequestView {
    pub id: String,
    pub body: RequestBody,
    /// (media type, bytes) of the thumbnail, if one was attached.
    pub thumbnail: Option<(String, Vec<u8>)>,
}

/// How an exchange ended.
#[derive(Debug, Clone)]
pub enum Outcome {
    Signed(AckBody),
    Declined,
}

/// Progress callbacks, e.g. for printing.
pub trait Observer {
    fn on(&mut self, _event: &str) {}
}

impl<F: FnMut(&str)> Observer for F {
    fn on(&mut self, event: &str) {
        self(event)
    }
}

pub struct SignoffWallet {
    key: SigningKey,
    chain: Vec<Vec<u8>>,
    /// The CAWG root the wallet's cert chains to (DER), if known. When set,
    /// requests must list it in `x509.accepted_roots`.
    root: Option<Vec<u8>>,
    did_key: String,
}

impl SignoffWallet {
    /// `chain`: DER, leaf first; its leaf must certify `key`.
    pub fn new(key: SigningKey, chain: Vec<Vec<u8>>, root: Option<Vec<u8>>) -> Self {
        let did_key = keys::did_key(&key.verifying_key().to_bytes());
        Self { key, chain, root, did_key }
    }

    pub fn did_key(&self) -> &str {
        &self.did_key
    }

    /// Runs one `direct` exchange on `session`: waits for a `request`, asks
    /// `approve`, then consents and signs until `ack`. Sends a `decline` if
    /// `approve` says no.
    pub async fn run(&self, session: &mut WsSession, mut approve: impl FnMut(&RequestView) -> bool, mut observer: impl Observer) -> Result<Outcome> {
        session.client().add_signing_key(&self.key);
        let mut request: Option<RequestView> = None;
        let mut consented = false;

        loop {
            let msg = session.recv().await?;
            match msg.type_.as_str() {
                TRUST_PING_RESPONSE => {}
                PROBLEM_REPORT => {
                    let (code, comment) = signoff::problem_of(&msg);
                    bail!("did-com-o-tron reported a problem: {code}: {comment}");
                }
                signoff::REQUEST => {
                    let view = RequestView {
                        id: msg.id.clone(),
                        body: signoff::body(&msg)?,
                        thumbnail: signoff::base64_data(&msg, signoff::ATTACH_THUMB),
                    };
                    if let Err((code, e)) = self.check_request(&msg, &view, session) {
                        self.problem(session, &msg, code, &e).await?;
                        bail!("refused the request: {e}");
                    }
                    if !approve(&view) {
                        let decline = reply(&msg, signoff::DECLINE, json!({ "reason": "declined by the wallet user" }));
                        session.send(&decline).await?;
                        observer.on("declined");
                        return Ok(Outcome::Declined);
                    }
                    let consent = ConsentBody { challenge: view.body.challenge.clone(), signer_key: self.did_key.clone() };
                    let mut msg_out = reply(&msg, signoff::CONSENT, serde_json::to_value(consent)?);
                    msg_out.attachments = Some(vec![signoff::x5c_attachment(&self.chain)]);
                    session.send_signed(&msg_out, &keys::did_key_kid(&self.did_key)?).await?;
                    observer.on(&format!("consent sent, signed by {}", self.did_key));
                    request = Some(view);
                    consented = true;
                }
                signoff::SIGN_REQUEST => {
                    let Some(req) = request.as_ref().filter(|r| consented && signoff::thread_of(&msg) == r.id) else {
                        self.problem(session, &msg, problem::PAYLOAD_MISMATCH, "no consent was given in this thread").await?;
                        bail!("sign-request without consent");
                    };
                    if msg.expires_time.is_some_and(|t| t < now()) {
                        self.problem(session, &msg, problem::EXPIRED, "the sign-request has expired").await?;
                        bail!("sign-request expired");
                    }
                    let body: SignRequestBody = signoff::body(&msg)?;
                    let tbs = signoff::from_b64url(&body.to_be_signed)?;
                    let checked = (body.alg == signoff::ALG_ED25519)
                        .then_some(())
                        .ok_or_else(|| anyhow!("unsupported alg {}", body.alg))
                        .and_then(|_| sig_structure::decode(&tbs))
                        .and_then(|info| sig_structure::check(&info, &req.body.announced_labels(), &self.chain).map(|_| info));
                    let info = match checked {
                        Ok(info) => info,
                        Err(e) => {
                            self.problem(session, &msg, problem::PAYLOAD_MISMATCH, &format!("{e:#}")).await?;
                            bail!("refused to sign: {e:#}");
                        }
                    };
                    observer.on(&format!("sign-request checked: {} over {}", info.sig_type, info.referenced.join(", ")));
                    let signature = self.key.sign(&tbs).to_bytes();
                    let out = reply(&msg, signoff::SIGNATURE, serde_json::to_value(SignatureBody { signature: signoff::b64url(&signature) })?);
                    session.send(&out).await?;
                    observer.on("signature sent");
                }
                signoff::ACK => {
                    let ack: AckBody = signoff::body(&msg)?;
                    observer.on(&format!("ack: {}", ack.status));
                    return Ok(Outcome::Signed(ack));
                }
                other => observer.on(&format!("ignored {other}")),
            }
        }
    }

    fn check_request(&self, msg: &Message, view: &RequestView, session: &WsSession) -> std::result::Result<(), (&'static str, String)> {
        let body = &view.body;
        if body.mode != signoff::MODE_DIRECT {
            return Err((problem::UNSUPPORTED_MODE, format!("mode `{}` is not supported", body.mode)));
        }
        if msg.expires_time.is_some_and(|t| t < now()) {
            return Err((problem::EXPIRED, "the request has expired".into()));
        }
        if msg.pthid.as_deref() != Some(session.inviter().invitation.id.as_str()) {
            return Err((problem::PAYLOAD_MISMATCH, "the request is not tied to the invitation this wallet accepted".into()));
        }
        if !body.x509.alg.iter().any(|a| a == signoff::ALG_ED25519) {
            return Err((problem::UNTRUSTED_CERT, "the requester does not accept Ed25519".into()));
        }
        if let Some(root) = &self.root {
            let hash = signoff::b64url(&Sha256::digest(root));
            if !body.x509.accepted_roots.contains(&hash) {
                return Err((problem::UNTRUSTED_CERT, "the requester does not accept this wallet's CAWG root".into()));
            }
        }
        if body.challenge.is_empty() {
            return Err((problem::INVALID_CHALLENGE, "no challenge".into()));
        }
        Ok(())
    }

    async fn problem(&self, session: &mut WsSession, to: &Message, code: &str, comment: &str) -> Result<()> {
        let mut msg = reply(to, PROBLEM_REPORT, json!({ "code": code, "comment": comment }));
        msg.thid = None;
        msg.pthid = Some(signoff::thread_of(to).to_string());
        session.send(&msg).await
    }
}

/// A reply in `to`'s thread. `from`/`to` are filled in by [`WsSession::send`].
fn reply(to: &Message, type_: &str, body: serde_json::Value) -> Message {
    Message::build(new_id(), type_.into(), body).thid(signoff::thread_of(to).to_string()).created_time(now()).finalize()
}
