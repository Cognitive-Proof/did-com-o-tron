//! Flows 1 and 3 over DIDComm: CAWG Sign-off 1.0 `direct` and `delegated`
//! modes, requester side.
//!
//! In `delegated` mode (flow 3) the wallet is a remote agent holding a
//! person's delegation. The request names the delegation (principal, the
//! use needed) and relays the stored credential; the agent's `consent`
//! returns it countersigned (if it wasn't yet) and, with consent, cosigns
//! the consent credential, which carries the delegation as evidence. The
//! grant's window, status and scope are checked again before signing, and
//! the result is checked for the chain human → agent → consent.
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
use didcomm_agent::{
    agent::{now, PROBLEM_REPORT},
    keys,
    signoff::{
        self, problem, AckBody, AssertionSummary, AssetInfo, ConsentBody, DelegationRequest, RequestBody, Scope, SignRequestBody, SignatureBody,
        StatusEntry, X509Params,
    },
    Agent, AgentEvent, Inbound, Message,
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
    delegated,
    grants::{self, Grant, SignUnderGrant},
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
    /// `delegated`: the delegation as returned by the agent (countersigned).
    delegation: Option<serde_json::Value>,
}

/// Options for a sign-off request (`POST /api/sessions/{id}/signoff`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SignoffOptions {
    pub purpose: Option<String>,
    pub roles: Option<Vec<String>>,
    /// Consent for the person to cosign; it goes into `cawg.consent`.
    pub consent: Option<ConsentForm>,
    /// Flow 3: a remote agent signs under this grant instead of the person.
    pub delegated: Option<DelegatedOptions>,
}

/// Flow 3: which grant the remote agent signs under, and for what use.
#[derive(Debug, Clone, Deserialize)]
pub struct DelegatedOptions {
    pub grant_id: String,
    pub production: String,
    pub uses: Vec<String>,
}

impl SignoffOptions {
    /// The grant check for flow 3, in the shape flow 2 uses.
    pub fn under_grant(&self) -> Option<SignUnderGrant> {
        self.delegated.as_ref().map(|d| SignUnderGrant {
            grant_id: d.grant_id.clone(),
            production: d.production.clone(),
            uses: d.uses.clone(),
            roles: self.roles.clone().unwrap_or_default(),
            consent: None,
        })
    }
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
        let under_grant = self.options.under_grant();
        let grant = match &under_grant {
            None => None,
            Some(req) => Some(grants::authorize(&self.state, req).map_err(|(code, e)| anyhow!("{code}: {e}"))?.0),
        };
        let mut announced = vec![AssertionSummary {
            label: "c2pa.actions.v2".into(),
            summary: "Opened and signed off by did-com-o-tron (edit of the uploaded image)".into(),
        }];
        if let (Some(grant), Some(req)) = (&grant, &under_grant) {
            announced.push(AssertionSummary {
                label: grants::DELEGATION_LABEL.into(),
                summary: format!("Delegation from {}: {} for {}", grant.principal, req.production, req.uses.join(", ")),
            });
        }
        if let Some(issued) = &self.issued {
            announced.push(AssertionSummary { label: consent::CONSENT_LABEL.into(), summary: consent::summary(issued) });
        }
        let roles = self.options.roles.clone().unwrap_or_else(|| vec!["cawg.creator".into()]);
        let mut challenge = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut challenge);
        let challenge = signoff::b64url(&challenge);
        let root = signer::x509::pem_chain_to_der(self.state.engine.cawg_root())?.into_iter().next().context("CAWG root")?;
        let default_purpose = match &grant {
            Some(g) => format!("Sign {filename} for {} under their delegation", g.principal),
            None => format!("Confirm that you created {filename}"),
        };
        let body = RequestBody {
            mode: if grant.is_some() { signoff::MODE_DELEGATED } else { signoff::MODE_DIRECT }.into(),
            purpose: self.options.purpose.clone().unwrap_or(default_purpose),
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
            delegation: grant.as_ref().zip(under_grant.as_ref()).map(|(g, req)| DelegationRequest {
                agent: g.agent().to_string(),
                principal: Some(g.principal.clone()),
                scope: Scope { domain: g.scope.domain.clone(), production: req.production.trim().to_string(), uses: req.uses.clone() },
                valid_from: g.valid_from.clone(),
                valid_until: g.valid_until.clone(),
                status: StatusEntry { list: self.state.grants.list_url().to_string(), index: g.status_index.to_string() },
            }),
        };
        let connection = agent.connection_by_did(&self.our_did).context("connection gone")?;
        let mut request = Message::new(signoff::REQUEST, serde_json::to_value(&body)?)
            .pthid(connection.invitation_id.clone())
            .expires_time(now() + REQUEST_TTL.as_secs());
        let mut attachments = Vec::new();
        if let Some(thumb) = &thumbnail {
            attachments.push(signoff::base64_attachment(signoff::ATTACH_THUMB, "image/jpeg", thumb));
        }
        if let Some(grant) = &grant {
            attachments.push(signoff::json_attachment(signoff::ATTACH_DELEGATION, signoff::MEDIA_TYPE_VC, grant.credential.clone()));
        }
        if let Some(issued) = &self.issued {
            attachments.push(signoff::json_attachment(signoff::ATTACH_CONSENT, signoff::MEDIA_TYPE_VC, issued.credential.clone()));
            attachments.push(signoff::json_attachment(signoff::ATTACH_AGREEMENT, "application/json", issued.private_agreement.clone()));
        }
        if !attachments.is_empty() {
            request.attachments = Some(attachments);
        }
        let request_id = agent.send_request(&self.our_did, request).await?;
        self.status("requested", Some("waiting for the person to approve in their wallet".into()), None);

        // consent (or decline / problem report)
        let deadline = Instant::now() + REQUEST_TTL;
        let Consented { chain, signer, cosigned, delegation } = loop {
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
                signoff::CONSENT if signoff::thread_of(msg) == request_id => match self.check_consent(&inbound, &challenge, grant.as_ref()) {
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

        // Flow 3: keep the agent's countersignature, then check the grant
        // again (window, status, scope) right before signing.
        let mut extra: Vec<(String, serde_json::Value)> = Vec::new();
        let mut signed_grant: Option<Grant> = None;
        if let (Some(grant), Some(req), Some(countersigned)) = (&grant, &under_grant, delegation) {
            if countersigned != grant.credential {
                self.state.grants.countersigned(&grant.id, countersigned)?;
            }
            match grants::authorize(&self.state, req) {
                Ok((grant, status_check)) => {
                    extra.push((grants::DELEGATION_LABEL.to_string(), grants::delegation_assertion(&grant, status_check, req)));
                    signed_grant = Some(grant);
                }
                Err((code, e)) => {
                    self.problem(&request_id, code, &e).await;
                    bail!("{code}: {e}");
                }
            }
        }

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
            extra.into_iter().chain(cosigned.iter().map(|c| (consent::CONSENT_LABEL.to_string(), json!({ "credentials": [c] })))).collect();
        let engine = self.state.engine.clone();
        let consent_root = self.state.consent_root.clone();
        let with_consent = cosigned.is_some();
        let title = filename.clone();
        let result = tokio::task::spawn_blocking(move || -> Result<_> {
            let signed = engine.sign_edit_with_assertions(format, &original, Some(&title), Some(identity), &assertions)?;
            let inspection = engine.inspect(format, &signed)?;
            // consent-a-tron's verifier, offline: schema, proof set, binding
            // to the hard-binding hash, participant = identity signer.
            let report = if with_consent {
                Some(cawg_consent_test::verify::verify_asset(&consent_root, format, &signed, &Default::default()).context("consent verification")?)
            } else {
                None
            };
            // The identity assertion this wallet signed, to return in `ack`.
            let identity = engine.identity_assertions_cbor(format, &signed)?.into_iter().next().ok_or_else(|| anyhow!("no identity assertion in the signed asset"))?;
            Ok((signed, inspection, report, identity))
        })
        .await?;
        let (signed, inspection, report, (identity_label, identity_cbor)) = match result {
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
        // Flow 3: the chain human → agent → consent.
        let chain_view = match &signed_grant {
            None => None,
            Some(_) => {
                let grants = self.state.grants.clone();
                let list_url = grants.list_url().to_string();
                let lookup = move |url: &str, index: usize| (url == list_url).then(|| grants.is_revoked(index));
                let view = delegated::verify(&inspection, self.state.engine.cawg_root(), Some(&lookup));
                match view {
                    Some(v) if v.valid => Some(v),
                    other => {
                        let failed: Vec<String> = other.iter().flat_map(|v| &v.verification).filter(|o| !o.pass).map(|o| o.code.clone()).collect();
                        let e = format!("the delegation chain did not verify: {}", failed.join(", "));
                        self.problem(&request_id, problem::SIGNING_FAILED, &e).await;
                        bail!(e);
                    }
                }
            }
        };
        if let Some(report) = &report {
            let mut view = ConsentView::verified(report);
            if let Some(chain) = &chain_view {
                view = delegated::merge_consent_outcomes(view, chain);
            }
            let valid = view.iter().all(|o| o.pass);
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
        if let (Some(grant), Some(req)) = (&signed_grant, &under_grant) {
            grants::record(&self.state, grant, &filename, &signed, manifest_label.as_deref().unwrap_or_default(), &req.uses).await;
        }
        {
            let mut sessions = self.state.sessions.lock().unwrap();
            let Some(s) = sessions.get_mut(&self.session) else { return Ok(None) };
            s.signed = Some(Arc::new(signed));
            s.delegation = chain_view;
        }
        let ack = AckBody {
            status: "signed".into(),
            grant_id: signed_grant.map(|g| g.id),
            manifest_label,
            asset_sha256: Some(asset_sha256),
            identity_label: Some(identity_label),
        };
        let ack = Message::new(signoff::ACK, serde_json::to_value(ack)?)
            .thid(request_id.clone())
            .attach(signoff::base64_attachment(signoff::ATTACH_IDENTITY, signoff::MEDIA_TYPE_CBOR, &identity_cbor));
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

    /// Checks a `consent`: challenge, key binding, certificate chain; with
    /// a grant (flow 3), that the signer is the delegated agent and the
    /// delegation it returns.
    fn check_consent(&self, inbound: &Inbound, challenge: &str, grant: Option<&Grant>) -> std::result::Result<Consented, Refusal> {
        let msg = &inbound.message;
        let body: ConsentBody = signoff::body(msg).map_err(|e| (problem::KEY_BINDING, format!("{e:#}")))?;
        let (chain, leaf) = verify_signer(&self.state, inbound, &body.challenge, challenge, &body.signer_key)?;
        let delegation = match grant {
            None => None,
            Some(grant) => Some(check_returned_delegation(grant, msg, &body.signer_key)?),
        };
        let cosigned = match &self.issued {
            None => None,
            Some(issued) => {
                let returned = signoff::json_data(msg, signoff::ATTACH_CONSENT)
                    .ok_or((problem::CONSENT_TAMPERED, "the consent credential was not returned".to_string()))?;
                let emails = grant.is_none().then_some(leaf.emails.as_slice());
                Some(consent::check_cosigned(&issued.credential, &returned, &body.signer_key, emails)?)
            }
        };
        Ok(Consented { chain, signer: SignerView { common_name: leaf.common_name, emails: leaf.emails, did_key: body.signer_key }, cosigned, delegation })
    }
}

/// Flow 3: the signer must be the grant's agent, and the delegation it
/// returns must be the stored one, unchanged, with its proofs kept and at
/// most the agent's proof added, ending as principal + agent.
fn check_returned_delegation(grant: &Grant, msg: &Message, signer_key: &str) -> std::result::Result<serde_json::Value, Refusal> {
    use cawg_consent_test::{did_of_vm, unsecured, verify_proofs};
    let invalid = |e: &str| (problem::DELEGATION_INVALID, e.to_string());
    if signer_key != grant.agent() {
        return Err((problem::KEY_BINDING, format!("the grant is for the agent {}, not {signer_key}", grant.agent())));
    }
    let returned = signoff::json_data(msg, signoff::ATTACH_DELEGATION).ok_or_else(|| invalid("the delegation was not returned"))?;
    if unsecured(&returned).ok() != unsecured(&grant.credential).ok() {
        return Err(invalid("the delegation was changed"));
    }
    let proofs = |v: &serde_json::Value| v["proof"].as_array().cloned().unwrap_or_default();
    let (stored, back) = (proofs(&grant.credential), proofs(&returned));
    if !stored.iter().all(|p| back.contains(p)) || back.len() > stored.len() + 1 {
        return Err(invalid("the agent may only add its own proof to the delegation"));
    }
    let results = verify_proofs(&returned).map_err(|e| invalid(&e.to_string()))?;
    let signers: Vec<&str> = results.iter().map(|p| did_of_vm(&p.verification_method)).collect();
    if !results.iter().all(|p| p.valid) || signers != [grant.principal_key.as_str(), signer_key] {
        return Err(invalid("the delegation needs valid proofs by the principal, then the agent"));
    }
    Ok(returned)
}

/// Key binding for a `consent` or `grant`: the echoed challenge, the
/// message's proof (attachment) signed by `signer_key` (a did:key), that key being the leaf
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
    let signed_by = inbound.signed_by.as_deref().ok_or((problem::KEY_BINDING, "the message must carry a proof by `signer_key`".to_string()))?;
    if signed_by.split_once('#').map_or(signed_by, |(d, _)| d) != signer_key {
        return Err((problem::KEY_BINDING, format!("the proof is by {signed_by}, not the signer_key {signer_key}")));
    }
    let chain = signoff::x5c(&inbound.message).map_err(|e| (problem::UNTRUSTED_CERT, format!("{e:#}")))?;
    let leaf = verify_bound_chain(state, &chain, signer_key)?;
    Ok((chain, leaf))
}

pub(crate) fn verify_bound_chain(state: &AppState, chain: &[Vec<u8>], signer_key: &str) -> std::result::Result<signer::x509::LeafCert, Refusal> {
    let key = keys::did_key_ed25519(signer_key).map_err(|e| (problem::KEY_BINDING, format!("{e:#}")))?;
    let leaf = signer::x509::verify_chain(chain, state.engine.cawg_root()).map_err(|e| {
        let code = if e.is::<signer::x509::StatusUnavailable>() { problem::STATUS_UNAVAILABLE } else { problem::UNTRUSTED_CERT };
        (code, format!("{e:#}"))
    })?;
    if leaf.ed25519_key != key {
        return Err((problem::KEY_BINDING, "signer_key is not the certificate's key".into()));
    }
    Ok(leaf)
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
        let msg = Message::new(PROBLEM_REPORT, json!({ "code": code, "comment": comment })).pthid(request_id);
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
            let msg = Message::new(signoff::SIGN_REQUEST, serde_json::to_value(body)?)
                .thid(self.thid.clone())
                .expires_time(now() + SIGN_TTL.as_secs());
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
