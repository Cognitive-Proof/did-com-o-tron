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
use serde_json::{json, Value};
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
    /// The consent credential to cosign (issuer proof applied), if any.
    pub consent: Option<Value>,
    /// The private agreement (`{ salt, agreement }`), if sent.
    pub agreement: Option<Value>,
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
    /// rfc822Name SANs of the leaf certificate.
    emails: Vec<String>,
    /// Refuse consent whose subject isn't this wallet's certificate email
    /// (a real wallet always does; tests turn it off to probe the requester).
    pub check_consent_subject: bool,
    /// Test hook: changes the consent credential before cosigning, as a
    /// broken or malicious wallet might.
    pub tamper_consent: Option<fn(&mut Value)>,
    /// The CAWG root the wallet's cert chains to (DER), if known. When set,
    /// requests must list it in `x509.accepted_roots`.
    root: Option<Vec<u8>>,
    did_key: String,
}

impl SignoffWallet {
    /// `chain`: DER, leaf first; its leaf must certify `key`.
    pub fn new(key: SigningKey, chain: Vec<Vec<u8>>, root: Option<Vec<u8>>) -> Self {
        let did_key = keys::did_key(&key.verifying_key().to_bytes());
        let emails = chain.first().and_then(|leaf| signer::x509::leaf_info(leaf).ok()).map(|l| l.emails).unwrap_or_default();
        Self { key, chain, emails, check_consent_subject: true, tamper_consent: None, root, did_key }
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
                        consent: signoff::json_data(&msg, signoff::ATTACH_CONSENT),
                        agreement: signoff::json_data(&msg, signoff::ATTACH_AGREEMENT),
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
                    let mut attachments = vec![signoff::x5c_attachment(&self.chain)];
                    if let Some(mut credential) = view.consent.clone() {
                        if let Some(tamper) = self.tamper_consent {
                            tamper(&mut credential);
                        }
                        cawg_consent_test::add_proof(&mut credential, &self.key, &cawg_consent_test::now())?;
                        attachments.push(signoff::json_attachment(signoff::ATTACH_CONSENT, signoff::MEDIA_TYPE_VC, credential));
                        observer.on("consent credential cosigned");
                    }
                    msg_out.attachments = Some(attachments);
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
        match (&body.consent, &view.consent) {
            (None, None) => {}
            (Some(_), Some(credential)) => self.check_consent(body, credential, view.agreement.as_ref())?,
            _ => return Err((problem::CONSENT_TAMPERED, "`consent` and the consent attachment must come together".into())),
        }
        Ok(())
    }

    /// What a wallet checks before cosigning a consent credential.
    fn check_consent(&self, body: &RequestBody, credential: &Value, agreement: Option<&Value>) -> std::result::Result<(), (&'static str, String)> {
        let tampered = |e: String| (problem::CONSENT_TAMPERED, e);
        let proofs = cawg_consent_test::verify_proofs(credential).map_err(|e| tampered(format!("{e:#}")))?;
        let issuer = credential["issuer"].as_str().unwrap_or_default();
        if proofs.is_empty() || !proofs.iter().all(|p| p.valid) || !proofs.iter().any(|p| cawg_consent_test::did_of_vm(&p.verification_method) == issuer) {
            return Err(tampered("the consent credential has no valid issuer proof".into()));
        }
        let subject = credential["credentialSubject"]["id"].as_str().unwrap_or_default();
        let mine = subject.strip_prefix("mailto:").is_some_and(|e| self.emails.iter().any(|m| m.eq_ignore_ascii_case(e)));
        if self.check_consent_subject && !mine {
            return Err((problem::EMAIL_MISMATCH, format!("the consent names {subject}, not this wallet's certificate ({})", self.emails.join(", "))));
        }
        if !body.assertions.iter().any(|a| a.label == cawg_consent_test::CONSENT_LABEL) {
            return Err(tampered("consent is attached but `cawg.consent` is not announced".into()));
        }
        if let Some(revealed) = agreement {
            let salt = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, revealed["salt"].as_str().unwrap_or_default())
                .map_err(|e| tampered(format!("agreement salt: {e}")))?;
            let digest = cawg_consent_test::private_terms_digest(&salt, &revealed["agreement"]).map_err(|e| tampered(format!("{e:#}")))?;
            if credential["credentialSubject"]["privateTermsDigest"]["digest"] != digest.as_str() {
                return Err(tampered("the private agreement does not match the credential's privateTermsDigest".into()));
            }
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
