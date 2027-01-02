//! The wallet side of CAWG Sign-off 1.0 (draft revision 3), for tests and the `test-agent` binary. A real wallet (milestone 11) runs the same checks
//! with a person approving each request.
//!
//! It holds a CAWG X.509 certificate with an Ed25519 key (the test PKI's
//! participant cert, issued like consent-a-tron's). It answers `request`
//! with a signed `consent` carrying its chain, checks every `sign-request`
//! against what the request announced, and signs. In `delegate` mode it
//! checks the scope and window and answers with a signed `grant` carrying a
//! delegation credential it issues; afterwards it can receive `notice`s and
//! revoke.
//!
//! Holding an agent certificate instead, it plays a remote agent (flow 3).
//! In `accept` mode it checks a person's delegation to it and countersigns
//! it. Later, in `delegated` mode, it checks the relayed delegation names it,
//! comes from the principal, is in its window and covers the use asked for;
//! it returns the delegation as it is, cosigns any consent for the principal
//! that stays within it, and signs.
//!
//! Unlike a real wallet it doesn't resolve the requester's did:web or read
//! status lists: it has no network but the WebSocket. Tests check those.
//! Nor does it resolve a did:web principal: the requester does.

use anyhow::{anyhow, bail, Result};
use ed25519_dalek::{Signer as _, SigningKey};
use owt_didcomm::Message;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use signer::sig_structure;

use crate::{
    agent::{now, PROBLEM_REPORT, TRUST_PING_RESPONSE},
    client::WsSession,
    keys, principal,
    proof,
    signoff::{self, problem, AcceptanceBody, AckBody, ConsentBody, GrantBody, NoticeBody, RequestBody, RevokeBody, SignRequestBody, SignatureBody},
};

/// What the wallet shows its user before approving.
#[derive(Debug, Clone)]
pub struct RequestView {
    pub id: String,
    /// The `request` as it came, e.g. to check the requester's proof.
    pub message: Message,
    pub body: RequestBody,
    /// (media type, bytes) of the thumbnail, if one was attached.
    pub thumbnail: Option<(String, Vec<u8>)>,
    /// The consent credential to cosign (issuer proof applied), if any.
    pub consent: Option<Value>,
    /// The private agreement (`{ salt, agreement }`), if sent.
    pub agreement: Option<Value>,
    /// `delegated`: the delegation the agent signs under. `accept`: the one
    /// it is asked to accept.
    pub delegation: Option<Value>,
}

/// How an exchange ended.
#[derive(Debug, Clone)]
pub enum Outcome {
    Signed(AckBody),
    /// A delegation was granted: its id and the credential as
    /// countersigned by the agent.
    Granted { grant_id: String, credential: Value },
    /// This wallet, as an agent, accepted a delegation.
    Accepted { grant_id: String, credential: Value },
    Declined,
}

/// Something did-com-o-tron sent about a grant after it was made.
#[derive(Debug, Clone)]
pub enum GrantEvent {
    /// An asset was signed under the grant.
    Notice(NoticeBody),
    /// did-com-o-tron revoked the grant. With the message, to check its proof.
    Revoked(RevokeBody, Box<Message>),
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
    /// What the certificate says, if it can be read.
    leaf: Option<signer::x509::LeafCert>,
    /// Refuse consent whose subject isn't who this wallet's certificate is for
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
        let leaf = chain.first().and_then(|leaf| signer::x509::leaf_info(leaf).ok());
        Self { key, chain, leaf, check_consent_subject: true, tamper_consent: None, root, did_key }
    }

    pub fn did_key(&self) -> &str {
        &self.did_key
    }

    /// Runs one exchange on `session`: waits for a `request`, asks
    /// `approve`, then answers (consents and signs, grants or accepts) until
    /// `ack`. Sends a `decline` if
    /// `approve` says no.
    pub async fn run(&self, session: &mut WsSession, mut approve: impl FnMut(&RequestView) -> bool, mut observer: impl Observer) -> Result<Outcome> {
        let mut request: Option<RequestView> = None;
        let mut consented = false;
        // The delegation this wallet signed, to compare with the one in `ack`.
        let mut delegation: Option<Value> = None;
        // What this wallet signed: the decoded Sig_structure and its signature,
        // to confirm the identity assertion returned in `ack`.
        let mut signed: Option<(sig_structure::SignerPayloadInfo, Vec<u8>)> = None;

        loop {
            let msg = session.recv().await?;
            match msg.type_.as_str() {
                TRUST_PING_RESPONSE => {}
                PROBLEM_REPORT => {
                    let (code, comment) = signoff::problem_of(&msg);
                    bail!("did-com-o-tron reported a problem: {code}: {comment}");
                }
                signoff::REQUEST => {
                    if let Err((code, e)) = check_envelope(&msg) {
                        self.problem(session, &msg, code, &e).await?;
                        bail!("refused the request: {e}");
                    }
                    let view = RequestView {
                        id: msg.id.clone(),
                        message: msg.clone(),
                        body: signoff::body(&msg)?,
                        thumbnail: signoff::base64_data(&msg, signoff::ATTACH_THUMB),
                        consent: signoff::json_data(&msg, signoff::ATTACH_CONSENT),
                        agreement: signoff::json_data(&msg, signoff::ATTACH_AGREEMENT),
                        delegation: signoff::json_data(&msg, signoff::ATTACH_DELEGATION),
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
                    if view.body.mode == signoff::MODE_ACCEPT {
                        let mut credential = view.delegation.clone().unwrap_or_default();
                        signoff::add_credential_proof(&mut credential, &self.key)?;
                        let grant_id = credential["id"].as_str().unwrap_or_default().to_string();
                        let body = AcceptanceBody { challenge: view.body.challenge.clone(), grant_id, signer_key: self.did_key.clone() };
                        let out = reply(&msg, signoff::ACCEPTANCE, serde_json::to_value(body)?)
                            .attach(signoff::x5c_attachment(&self.chain))
                            .attach(signoff::json_attachment(signoff::ATTACH_DELEGATION, signoff::MEDIA_TYPE_VC, credential.clone()));
                        session.send_with_proof(&out, &self.key).await?;
                        observer.on("delegation accepted");
                        delegation = Some(credential);
                        request = Some(view);
                        continue;
                    }
                    if view.body.mode == signoff::MODE_DELEGATE {
                        let credential = match self.issue_delegation(&msg, &view) {
                            Ok(c) => c,
                            Err(e) => {
                                self.problem(session, &msg, problem::DELEGATION_INVALID, &format!("{e:#}")).await?;
                                bail!("could not issue the delegation: {e:#}");
                            }
                        };
                        let grant = GrantBody { challenge: view.body.challenge.clone(), signer_key: self.did_key.clone() };
                        let mut out = reply(&msg, signoff::GRANT, serde_json::to_value(grant)?);
                        out.attachments = Some(vec![
                            signoff::x5c_attachment(&self.chain),
                            signoff::json_attachment(signoff::ATTACH_DELEGATION, signoff::MEDIA_TYPE_VC, credential.clone()),
                        ]);
                        delegation = Some(credential);
                        session.send_with_proof(&out, &self.key).await?;
                        observer.on(&format!("grant sent, signed by {}", self.did_key));
                        request = Some(view);
                        continue;
                    }
                    let consent = ConsentBody { challenge: view.body.challenge.clone(), signer_key: self.did_key.clone() };
                    let mut msg_out = reply(&msg, signoff::CONSENT, serde_json::to_value(consent)?);
                    let mut attachments = vec![signoff::x5c_attachment(&self.chain)];
                    // As it is: both its proofs were made before it could be used
                    if let Some(delegation) = view.delegation.clone() {
                        attachments.push(signoff::json_attachment(signoff::ATTACH_DELEGATION, signoff::MEDIA_TYPE_VC, delegation));
                    }
                    if let Some(mut credential) = view.consent.clone() {
                        if let Some(tamper) = self.tamper_consent {
                            tamper(&mut credential);
                        }
                        signoff::add_credential_proof(&mut credential, &self.key)?;
                        attachments.push(signoff::json_attachment(signoff::ATTACH_CONSENT, signoff::MEDIA_TYPE_VC, credential));
                        observer.on("consent credential cosigned");
                    }
                    msg_out.attachments = Some(attachments);
                    session.send_with_proof(&msg_out, &self.key).await?;
                    observer.on(&format!("consent sent, signed by {}", self.did_key));
                    request = Some(view);
                    consented = true;
                }
                signoff::SIGN_REQUEST => {
                    let Some(req) = request.as_ref().filter(|r| consented && signoff::thread_of(&msg) == r.id) else {
                        self.problem(session, &msg, problem::PAYLOAD_MISMATCH, "no consent was given in this thread").await?;
                        bail!("sign-request without consent");
                    };
                    let in_time = signoff::check_times(&msg, now())
                        .and_then(|()| signoff::check_deadline(&msg, req.message.expires_time.unwrap_or_default()).map_err(|e| (problem::PAYLOAD_MISMATCH, e.to_string())));
                    if let Err((code, e)) = in_time {
                        self.problem(session, &msg, code, &e).await?;
                        bail!("sign-request refused: {e}");
                    }
                    let body: SignRequestBody = signoff::body(&msg)?;
                    let tbs = signoff::from_b64url(&body.to_be_signed)?;
                    let checked = (body.alg == signoff::ALG_ED25519)
                        .then_some(())
                        .ok_or_else(|| anyhow!("unsupported alg {}", body.alg))
                        .and_then(|_| sig_structure::decode(&tbs))
                        .and_then(|info| sig_structure::check(&info, &req.body.announced_labels(), Some(&req.body.role), &self.chain).map(|_| info));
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
                    signed = Some((info, signature.to_vec()));
                    observer.on("signature sent");
                }
                signoff::ACK => {
                    let ack: AckBody = signoff::body(&msg)?;
                    observer.on(&format!("ack: {}", ack.status));
                    let Some(req) = request.as_ref().filter(|r| signoff::thread_of(&msg) == r.id) else { bail!("an ack for another thread") };
                    signoff::check_deadline(&msg, req.message.expires_time.unwrap_or_default())?;
                    if let Some(signed) = &delegation {
                        signoff::expect_attachments(&msg, &[signoff::ATTACH_DELEGATION])?;
                        let grant_id = ack.grant_id.clone().ok_or_else(|| anyhow!("ack without grant_id"))?;
                        let credential = signoff::json_data(&msg, signoff::ATTACH_DELEGATION).unwrap_or_default();
                        // What we signed, with both proofs, whoever the agent is.
                        let agent = signed["credentialSubject"]["id"].as_str().unwrap_or_default();
                        check_countersigned(&credential, signed["issuer"].as_str().unwrap_or_default(), agent)?;
                        let same = cawg_consent_test::unsecured(&credential)? == cawg_consent_test::unsecured(signed)?;
                        if ack.status != "granted" || credential["id"] != grant_id.as_str() || !same {
                            bail!("the ack is not for the delegation this wallet signed");
                        }
                        return Ok(match req.body.mode.as_str() {
                            signoff::MODE_ACCEPT => Outcome::Accepted { grant_id, credential },
                            _ => Outcome::Granted { grant_id, credential },
                        });
                    }
                    signoff::expect_attachments(&msg, &[signoff::ATTACH_IDENTITY])?;
                    // The identity assertion as it went into the manifest.
                    let confirmed = signed
                        .as_ref()
                        .ok_or_else(|| anyhow!("ack without a signature from this wallet"))
                        .and_then(|(info, signature)| {
                            let (_, cbor) = signoff::base64_data(&msg, signoff::ATTACH_IDENTITY).ok_or_else(|| anyhow!("ack without the identity assertion"))?;
                            sig_structure::confirm(&cbor, info, signature)
                        });
                    if let Err(e) = confirmed {
                        self.problem(session, &msg, problem::ASSERTION_MISMATCH, &format!("{e:#}")).await?;
                        bail!("the identity assertion in the manifest is not what this wallet signed: {e:#}");
                    }
                    observer.on(&format!("identity assertion confirmed: {}", ack.identity_label.as_deref().unwrap_or("cawg.identity")));
                    return Ok(Outcome::Signed(ack));
                }
                other => observer.on(&format!("ignored {other}")),
            }
        }
    }

    /// Waits for the next `notice` or `revoke` about a grant.
    pub async fn next_event(&self, session: &mut WsSession) -> Result<GrantEvent> {
        loop {
            let msg = session.recv().await?;
            match msg.type_.as_str() {
                signoff::NOTICE => {
                    signoff::check_times(&msg, now()).map_err(|(_, e)| anyhow!(e))?;
                    signoff::check_lifetime(&msg, signoff::DAY)?;
                    signoff::expect_attachments(&msg, &[])?;
                    return Ok(GrantEvent::Notice(signoff::body(&msg)?));
                }
                signoff::REVOKE => {
                    signoff::check_times(&msg, now()).map_err(|(_, e)| anyhow!(e))?;
                    signoff::check_lifetime(&msg, signoff::DAY)?;
                    signoff::expect_attachments(&msg, &[proof::ATTACHMENT_ID])?;
                    return Ok(GrantEvent::Revoked(signoff::body(&msg)?, Box::new(msg)));
                }
                _ => {}
            }
        }
    }

    /// Revokes a grant this wallet issued: a `revoke` signed with the
    /// principal's key. Waits for did-com-o-tron's ack.
    pub async fn revoke(&self, session: &mut WsSession, grant_id: &str, reason: Option<&str>) -> Result<()> {
        let body = RevokeBody { grant_id: grant_id.into(), reason: reason.map(str::to_string), request_id: None };
        let msg = Message::new(signoff::REVOKE, serde_json::to_value(body)?);
        session.send_with_proof(&msg, &self.key).await?;
        loop {
            let reply = session.recv().await?;
            match reply.type_.as_str() {
                signoff::ACK if signoff::thread_of(&reply) == msg.id => {
                    if reply.body != json!({ "status": "revoked", "grant_id": grant_id }) {
                        bail!("the ack doesn't say that this grant was revoked");
                    }
                    return Ok(());
                }
                PROBLEM_REPORT if reply.pthid.as_deref() == Some(&msg.id) => {
                    let (code, comment) = signoff::problem_of(&reply);
                    bail!("revoke refused: {code}: {comment}");
                }
                _ => {}
            }
        }
    }

    /// The delegation credential this wallet issues for a `delegate`
    /// request, with its proof.
    fn issue_delegation(&self, msg: &Message, view: &RequestView) -> Result<Value> {
        let delegation = view.body.delegation.as_ref().ok_or_else(|| anyhow!("no delegation"))?;
        let leaf = self.leaf.as_ref().ok_or_else(|| anyhow!("this wallet has no readable certificate"))?;
        let id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
        let mut credential = signoff::delegation_credential(&id, &self.did_key, &principal::of(leaf), &msg.id, &view.body.challenge, delegation);
        signoff::add_credential_proof(&mut credential, &self.key)?;
        Ok(credential)
    }

    fn check_request(&self, msg: &Message, view: &RequestView, session: &WsSession) -> std::result::Result<(), (&'static str, String)> {
        let body = &view.body;
        match body.mode.as_str() {
            signoff::MODE_DIRECT if body.asset.is_none() => return Err((problem::PAYLOAD_MISMATCH, "a direct request needs an asset".into())),
            signoff::MODE_DIRECT => {}
            signoff::MODE_DELEGATE => {
                let d = check_delegation(body)?;
                if d.principal.is_some() {
                    return Err((problem::DELEGATION_INVALID, "a delegate request doesn't name the principal".into()));
                }
            }
            signoff::MODE_ACCEPT => self.check_accept(msg, check_delegation(body)?, view.delegation.as_ref())?,
            signoff::MODE_DELEGATED if body.asset.is_none() => return Err((problem::PAYLOAD_MISMATCH, "a delegated request needs an asset".into())),
            signoff::MODE_DELEGATED => self.check_delegated(body, view.delegation.as_ref())?,
            other => return Err((problem::UNSUPPORTED_MODE, format!("mode `{other}` is not supported"))),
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
        if let Some(principal) = body.delegation.as_ref().and_then(|d| d.principal.as_deref()) {
            // An agent consents for its principal, within the delegation.
            if !principal::same(subject, principal) {
                let code = if principal.starts_with("did:") { problem::DID_MISMATCH } else { problem::EMAIL_MISMATCH };
                return Err((code, format!("the consent names {subject}, not the principal {principal}")));
            }
            let held = signoff::consent_evidence(credential).ok_or_else(|| tampered("the consent does not carry the delegation as evidence".into()))?;
            let uses = signoff::consent_uses(credential);
            let granted: Vec<String> =
                held["credentialSubject"]["scope"]["uses"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
            if held["credentialSubject"]["id"] != self.did_key.as_str() {
                return Err(tampered("the consent's evidence is not a delegation to this agent".into()));
            }
            if credential["credentialSubject"]["consentDomain"] != held["credentialSubject"]["scope"]["domain"] {
                return Err((problem::OUT_OF_SCOPE, "the consent is for another domain than the delegation".into()));
            }
            if uses.is_empty() || !uses.iter().all(|u| granted.contains(u)) {
                return Err((problem::OUT_OF_SCOPE, format!("the consent allows {} but the delegation covers {}", uses.join(", "), granted.join(", "))));
            }
        } else if self.check_consent_subject {
            let leaf = self.leaf.as_ref().ok_or_else(|| (problem::UNTRUSTED_CERT, "this wallet has no readable certificate".to_string()))?;
            principal::supported(subject, leaf)?;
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

    /// What a remote agent checks before signing under a delegation: the
    /// relayed credential is to this agent, from the principal named, signed
    /// by them and then by this agent, in its window, with no onward
    /// delegation, and its scope covers the use asked for. (The requester
    /// hosts the status list and checks it live.)
    fn check_delegated(&self, body: &RequestBody, vc: Option<&Value>) -> std::result::Result<(), (&'static str, String)> {
        let invalid = |e: String| (problem::DELEGATION_INVALID, e);
        let d = body.delegation.as_ref().ok_or_else(|| invalid("a delegated request needs `delegation`".into()))?;
        let vc = vc.ok_or_else(|| invalid("no delegation credential attached".into()))?;
        let subject = &vc["credentialSubject"];
        if subject["id"] != self.did_key.as_str() || d.agent != self.did_key {
            return Err(invalid("the delegation is not to this agent".into()));
        }
        if d.principal.as_deref() != subject["principal"].as_str() {
            return Err(invalid("the delegation is from another principal".into()));
        }
        let types = vc["type"].as_array().cloned().unwrap_or_default();
        if !types.iter().any(|t| t == signoff::DELEGATION_TYPE) || subject["onwardDelegation"] != false {
            return Err(invalid("not a CAWG delegation credential without onward delegation".into()));
        }
        let issuer = vc["issuer"].as_str().unwrap_or_default();
        check_countersigned(vc, issuer, &self.did_key).map_err(|e| invalid(e.to_string()))?;
        if vc["credentialStatus"] != d.status.credential_status() || vc["validFrom"] != d.valid_from.as_str() || vc["validUntil"] != d.valid_until.as_str() {
            return Err(invalid("the delegation's dates or status entry are not the request's".into()));
        }
        let now = cawg_consent_test::now();
        if vc["validFrom"].as_str().is_none_or(|t| t > now.as_str()) || vc["validUntil"].as_str().is_none_or(|t| t < now.as_str()) {
            return Err(invalid("the delegation is not valid now".into()));
        }
        let held: signoff::Scope = serde_json::from_value(subject["scope"].clone()).map_err(|e| invalid(format!("scope: {e}")))?;
        if !held.permits(&d.scope) {
            return Err((problem::OUT_OF_SCOPE, format!("the delegation covers {} for {}, not {} for {}", held.production, held.uses.join(", "), d.scope.production, d.scope.uses.join(", "))));
        }
        if !body.assertions.iter().any(|a| a.label == signoff::DELEGATION_LABEL) {
            return Err(invalid("`cawg.delegation` is not announced".into()));
        }
        Ok(())
    }

    /// What a remote agent checks before accepting a delegation: that it is
    /// to this agent, by the person whose certificate comes with it, and
    /// exactly what the request says.
    fn check_accept(&self, msg: &Message, d: &signoff::DelegationRequest, vc: Option<&Value>) -> std::result::Result<(), (&'static str, String)> {
        let invalid = |e: &str| (problem::DELEGATION_INVALID, e.to_string());
        let vc = vc.ok_or_else(|| invalid("no delegation credential attached"))?;
        let principal = d.principal.as_deref().ok_or_else(|| invalid("an accept request names the principal"))?;
        if d.agent != self.did_key {
            return Err(invalid("the delegation is not to this agent"));
        }
        let chain: Vec<String> = signoff::json_data(msg, signoff::ATTACH_PRINCIPAL_X5C).and_then(|v| serde_json::from_value(v).ok()).unwrap_or_default();
        let leaf = chain
            .first()
            .and_then(|der| base64::Engine::decode(&base64::engine::general_purpose::STANDARD, der).ok())
            .and_then(|der| signer::x509::leaf_info(&der).ok())
            .ok_or_else(|| (problem::UNTRUSTED_CERT, "the principal's certificate is missing".to_string()))?;
        principal::supported(principal, &leaf)?;
        let issuer = keys::did_key(&leaf.ed25519_key);
        // The principal chose the id; the request and challenge are of their own exchange
        let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
        let evidence = &vc["evidence"][0];
        let expected = signoff::delegation_credential(&text(&vc["id"]), &issuer, principal, &text(&evidence["request"]), &text(&evidence["challenge"]), d);
        if cawg_consent_test::unsecured(vc).ok() != Some(expected) {
            return Err(invalid("the delegation is not what the request says"));
        }
        let proofs = cawg_consent_test::verify_proofs(vc).map_err(|e| invalid(&e.to_string()))?;
        if proofs.len() != 1 || !proofs[0].valid || cawg_consent_test::did_of_vm(&proofs[0].verification_method) != issuer {
            return Err(invalid("the delegation needs one proof, by the principal"));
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

/// A `request`'s times, and exactly the attachments its mode has.
fn check_envelope(msg: &Message) -> std::result::Result<(), (&'static str, String)> {
    let mismatch = |e: anyhow::Error| (problem::PAYLOAD_MISMATCH, format!("{e:#}"));
    signoff::check_times(msg, now())?;
    let body: RequestBody = signoff::body(msg).map_err(mismatch)?;
    let mut expected = vec![proof::REQUESTER_ATTACHMENT_ID];
    let longest = match body.mode.as_str() {
        signoff::MODE_DELEGATE => signoff::WEEK,
        signoff::MODE_ACCEPT => {
            expected.extend([signoff::ATTACH_DELEGATION, signoff::ATTACH_PRINCIPAL_X5C]);
            signoff::WEEK
        }
        mode => {
            expected.push(signoff::ATTACH_THUMB);
            if mode == signoff::MODE_DELEGATED {
                expected.push(signoff::ATTACH_DELEGATION);
            }
            if body.consent.is_some() {
                expected.push(signoff::ATTACH_CONSENT);
                // Optional: only when the credential has private terms
                if signoff::json_data(msg, signoff::ATTACH_AGREEMENT).is_some() {
                    expected.push(signoff::ATTACH_AGREEMENT);
                }
            }
            signoff::DAY
        }
    };
    signoff::check_lifetime(msg, longest).and_then(|()| signoff::expect_attachments(msg, &expected)).map_err(mismatch)
}

/// Checks that a delegation has exactly two valid proofs: by the principal,
/// then by the agent.
fn check_countersigned(vc: &Value, principal: &str, agent: &str) -> Result<()> {
    let proofs = cawg_consent_test::verify_proofs(vc)?;
    let signers: Vec<&str> = proofs.iter().map(|p| cawg_consent_test::did_of_vm(&p.verification_method)).collect();
    if signers != [principal, agent] || !proofs.iter().all(|p| p.valid) {
        bail!("the delegation needs valid proofs by the principal, then the agent");
    }
    Ok(())
}

/// What a wallet checks before granting a delegation: a sane scope, a
/// window of at most [`signoff::MAX_DELEGATION_DAYS`] that hasn't ended, an
/// agent did:key, and a status entry.
fn check_delegation(body: &RequestBody) -> std::result::Result<&signoff::DelegationRequest, (&'static str, String)> {
    let invalid = |e: String| (problem::DELEGATION_INVALID, e);
    let d = body.delegation.as_ref().ok_or_else(|| invalid("a delegate request needs `delegation`".into()))?;
    if body.asset.is_some() || body.consent.is_some() {
        return Err(invalid("a request for a delegation carries no asset or consent".into()));
    }
    d.scope.validate().map_err(|e| invalid(format!("{e:#}")))?;
    let parse = |t: &str| chrono::DateTime::parse_from_rfc3339(t).map_err(|e| invalid(format!("bad time {t}: {e}")));
    let (from, until) = (parse(&d.valid_from)?, parse(&d.valid_until)?);
    if until <= from || until - from > chrono::Duration::days(signoff::MAX_DELEGATION_DAYS) {
        return Err(invalid(format!("the window must be at most {} days", signoff::MAX_DELEGATION_DAYS)));
    }
    if until < chrono::Utc::now() {
        return Err(invalid("the window has already ended".into()));
    }
    if keys::did_key_ed25519(&d.agent).is_err() {
        return Err(invalid("the agent must be an Ed25519 did:key".into()));
    }
    if !d.status.list.starts_with("https://") || d.status.index.parse::<u64>().is_err() {
        return Err(invalid("the status entry needs an https list URL and a numeric index".into()));
    }
    // A DID of its own, on the requester's host
    let host = |did: &str| did.strip_prefix("did:web:").map(|rest| rest.split(':').next().unwrap_or_default().to_string());
    if host(&d.status.issuer).is_none() || host(&d.status.issuer) != host(&body.requester_did) || d.status.issuer.matches(':').count() < 3 || d.status.issuer == body.requester_did {
        return Err(invalid("the status list needs a did:web of its own, on the requester's host".into()));
    }
    Ok(d)
}

/// A reply in `to`'s thread, no longer valid than it. `from`/`to` are
/// filled in by [`WsSession::send`].
fn reply(to: &Message, type_: &str, body: serde_json::Value) -> Message {
    let mut reply = Message::new(type_, body).thid(signoff::thread_of(to));
    reply.expires_time = to.expires_time;
    reply
}
