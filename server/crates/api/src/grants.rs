//! Flow 2: delegation to did-com-o-tron.
//!
//! **2a (grant, once):** a `delegate` request over DIDComm. The person's
//! wallet answers with a signed `grant` carrying a `CawgDelegationCredential`
//! (issuer: their did:key; subject: did-com-o-tron's agent did:key, the key
//! of its CAWG agent certificate; scope, window ≤ 1 month, no onward
//! delegation, a status entry in did-com-o-tron's list). did-com-o-tron
//! checks it is exactly what it asked for, adds the agent's proof (proof
//! set), stores it and returns it in `ack`.
//!
//! **2b (sign, many times):** no person in the loop. Before each signature
//! did-com-o-tron checks the grant's window, its status bit and that the
//! requested use is in scope, then signs the identity assertion with the
//! agent certificate, covering a `cawg.delegation` assertion (the
//! credential and the status check). Each asset is logged and the person
//! gets a `notice` (now if their wallet is connected, else when it next
//! connects). Either side can revoke; revocation sets the status bit.
//!
//! Grants, the status list and the signing log are kept in a [`Storage`]:
//! a JSON file locally, Firestore once deployed.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context as _, Result};
use cawg_consent_test::{add_proof, build_status_list, did_of_vm, now, unsecured, verify_proofs};
use didcomm_agent::{
    agent::{now as unix_now, PROBLEM_REPORT},
    keys,
    signoff::{self, problem, AckBody, DelegationRequest, GrantBody, NoticeBody, RequestBody, RevokeBody, Scope, StatusEntry, X509Params},
    Agent, AgentEvent, Inbound, Message,
};
use ed25519_dalek::SigningKey;
use rand_core::RngCore as _;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;

use crate::{
    signoff::{recv_until, verify_bound_chain, verify_signer, wait_for_websocket},
    AppState,
};

pub use didcomm_agent::signoff::DELEGATION_LABEL;
pub const STATUS_LIST_ID: &str = "delegations-1";
const REQUEST_TTL: Duration = Duration::from_secs(10 * 60);

// ------------------------------------------------------------------ storage

/// A delegation did-com-o-tron holds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    /// The credential's id (`urn:uuid:…`).
    pub id: String,
    /// `active` or `revoked`.
    pub status: String,
    /// The delegation credential with both proofs (principal + agent).
    pub credential: Value,
    /// `mailto:…` from the principal's certificate.
    pub principal: String,
    pub principal_name: Option<String>,
    /// The principal's did:key (their certificate's key).
    pub principal_key: String,
    /// The principal's CAWG certificate chain (base64 DER, leaf first), as
    /// sent with the grant. Carried in `cawg.delegation` so verifiers can
    /// tie the delegation's issuer key to a person.
    #[serde(default)]
    pub principal_x5c: Vec<String>,
    pub scope: Scope,
    pub valid_from: String,
    pub valid_until: String,
    pub status_index: usize,
    pub created: String,
    pub revoked_at: Option<String>,
    pub revoked_by: Option<String>,
    pub revoke_reason: Option<String>,
    /// Our pairwise DID for the principal's connection (notices, revoke).
    pub our_did: Option<String>,
    /// Notices not yet delivered (the wallet wasn't connected).
    #[serde(default)]
    pub pending_notices: Vec<NoticeBody>,
}

/// One asset signed under a grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub grant_id: String,
    pub filename: String,
    pub asset_sha256: String,
    pub manifest_label: String,
    pub signed_at: String,
    pub uses: Vec<String>,
    pub notice_delivered: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GrantData {
    pub grants: Vec<Grant>,
    /// Next free index in the status list.
    pub next_index: usize,
    pub log: Vec<LogEntry>,
}

/// Where grants, the status list and the signing log live.
pub trait Storage: Send + Sync {
    fn load(&self) -> Result<GrantData>;
    fn save(&self, data: &GrantData) -> Result<()>;
}

/// A JSON file (local runs and tests).
pub struct JsonFile(pub PathBuf);

impl Storage for JsonFile {
    fn load(&self) -> Result<GrantData> {
        match std::fs::read_to_string(&self.0) {
            Ok(s) => serde_json::from_str(&s).with_context(|| self.0.display().to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(GrantData::default()),
            Err(e) => Err(e).with_context(|| self.0.display().to_string()),
        }
    }

    fn save(&self, data: &GrantData) -> Result<()> {
        if let Some(dir) = self.0.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.0.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(data)?)?;
        std::fs::rename(&tmp, &self.0)?;
        Ok(())
    }
}

/// Grants and the status list, cached in memory and written through.
pub struct Grants {
    storage: Box<dyn Storage>,
    data: Mutex<GrantData>,
    /// The agent's CAWG certificate key and chain (PEM). Flow 2 is off
    /// without them.
    pub agent: Option<AgentKeys>,
    /// did-com-o-tron's service key: signs the status list.
    service_key: SigningKey,
    list_url: String,
}

pub struct AgentKeys {
    pub key: SigningKey,
    pub key_pem: String,
    pub chain: Vec<Vec<u8>>,
    pub did_key: String,
}

impl Grant {
    /// The delegated agent's did:key.
    pub fn agent(&self) -> &str {
        self.credential["credentialSubject"]["id"].as_str().unwrap_or_default()
    }
}

impl Grants {
    /// Whether `grant` is for did-com-o-tron's own agent (flow 2).
    pub fn is_ours(&self, grant: &Grant) -> bool {
        self.agent.as_ref().is_some_and(|a| a.did_key == grant.agent())
    }

    /// Stores the delegation as countersigned by a remote agent.
    pub fn countersigned(&self, id: &str, credential: Value) -> Result<()> {
        self.update(|d| {
            let g = d.grants.iter_mut().find(|g| g.id == id).ok_or_else(|| anyhow!("no such grant"))?;
            g.credential = credential;
            Ok(())
        })
    }

    pub fn new(storage: Box<dyn Storage>, agent: Option<AgentKeys>, service_key: SigningKey, origin: &str) -> Result<Self> {
        let data = storage.load()?;
        Ok(Self { storage, data: Mutex::new(data), agent, service_key, list_url: format!("{}/status/{STATUS_LIST_ID}", origin.trim_end_matches('/')) })
    }

    pub fn list_url(&self) -> &str {
        &self.list_url
    }

    fn update<T>(&self, f: impl FnOnce(&mut GrantData) -> Result<T>) -> Result<T> {
        let mut data = self.data.lock().unwrap();
        let mut copy = data.clone();
        let out = f(&mut copy)?;
        self.storage.save(&copy)?;
        *data = copy;
        Ok(out)
    }

    pub fn snapshot(&self) -> GrantData {
        self.data.lock().unwrap().clone()
    }

    pub fn get(&self, id: &str) -> Option<Grant> {
        self.data.lock().unwrap().grants.iter().find(|g| g.id == id).cloned()
    }

    fn reserve_index(&self) -> Result<usize> {
        self.update(|d| {
            let i = d.next_index;
            if i >= cawg_consent_test::STATUS_LIST_BITS {
                bail!("the status list is full");
            }
            d.next_index += 1;
            Ok(i)
        })
    }

    /// Whether status bit `index` is set (revoked), from the hosted list.
    pub fn is_revoked(&self, index: usize) -> bool {
        self.data.lock().unwrap().grants.iter().any(|g| g.status_index == index && g.status == "revoked")
    }

    /// The Bitstring Status List credential, signed by the service did:key.
    pub fn status_list(&self) -> Result<Value> {
        let revoked: Vec<usize> = self.data.lock().unwrap().grants.iter().filter(|g| g.status == "revoked").map(|g| g.status_index).collect();
        let issuer = keys::did_key(&self.service_key.verifying_key().to_bytes());
        let mut list = build_status_list(&self.list_url, &issuer, &revoked)?;
        add_proof(&mut list, &self.service_key, &now())?;
        Ok(list)
    }

    /// Marks a grant revoked. Returns false if it already was.
    pub fn revoke(&self, id: &str, by: &str, reason: Option<String>) -> Result<bool> {
        self.update(|d| {
            let g = d.grants.iter_mut().find(|g| g.id == id).ok_or_else(|| anyhow!("no such grant"))?;
            if g.status == "revoked" {
                return Ok(false);
            }
            g.status = "revoked".into();
            g.revoked_at = Some(now());
            g.revoked_by = Some(by.into());
            g.revoke_reason = reason;
            Ok(true)
        })
    }
}

// ------------------------------------------------------------------ 2a: the grant exchange

/// `POST /api/grants` body.
#[derive(Debug, Clone, Deserialize)]
pub struct GrantForm {
    /// Flow 3: a remote agent's did:key (its CAWG certificate's key). Unset:
    /// did-com-o-tron's own agent (flow 2).
    #[serde(default)]
    pub agent: Option<String>,
    pub production: String,
    pub uses: Vec<String>,
    #[serde(default = "default_domain")]
    pub domain: String,
    /// 1–31.
    #[serde(default = "default_days")]
    pub days: i64,
}

fn default_domain() -> String {
    "identity".into()
}

fn default_days() -> i64 {
    30
}

/// A grant request in progress, as the UI sees it.
#[derive(Debug, Clone, Serialize)]
pub struct GrantRequestStatus {
    /// `waiting`, `requested`, `granted`, `declined` or `failed`.
    pub status: String,
    pub detail: Option<String>,
    pub grant_id: Option<String>,
    pub scope: Scope,
    pub valid_until: String,
}

/// The agent session key for a grant request.
pub fn session_key(request: Uuid) -> String {
    format!("grant:{request}")
}

/// Validates the form and builds what will be asked for.
pub fn plan(grants: &Grants, form: &GrantForm) -> Result<DelegationRequest> {
    let agent = match form.agent.as_deref().map(str::trim).filter(|a| !a.is_empty()) {
        Some(remote) => {
            keys::did_key_ed25519(remote).map_err(|_| anyhow!("the agent must be an Ed25519 did:key (its CAWG certificate's key)"))?;
            remote.to_string()
        }
        None => grants
            .agent
            .as_ref()
            .ok_or_else(|| anyhow!("flow 2 is off: the agent certificate (agent.key, agent.chain.pem) is missing from the PKI"))?
            .did_key
            .clone(),
    };
    let scope = Scope { domain: form.domain.clone(), production: form.production.trim().to_string(), uses: form.uses.clone() };
    scope.validate()?;
    if !(1..=signoff::MAX_DELEGATION_DAYS).contains(&form.days) {
        bail!("a delegation lasts 1 to {} days", signoff::MAX_DELEGATION_DAYS);
    }
    let from = chrono::Utc::now();
    let until = from + chrono::Duration::days(form.days);
    let fmt = |t: chrono::DateTime<chrono::Utc>| t.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let index = grants.reserve_index()?;
    Ok(DelegationRequest {
        agent,
        principal: None,
        scope,
        valid_from: fmt(from),
        valid_until: fmt(until),
        status: StatusEntry { list: grants.list_url().to_string(), index: index.to_string() },
    })
}

/// Runs a grant exchange on the invitation `our_did`. Subscribes to agent
/// events before returning.
pub fn spawn_exchange(state: AppState, request: Uuid, our_did: String, delegation: DelegationRequest) {
    let events = state.agent.subscribe();
    let status = GrantRequestStatus {
        status: "waiting".into(),
        detail: Some("waiting for the wallet to connect".into()),
        grant_id: None,
        scope: delegation.scope.clone(),
        valid_until: delegation.valid_until.clone(),
    };
    state.grant_requests.lock().unwrap().insert(request, (Instant::now(), status));
    tokio::spawn(async move {
        let exchange = GrantExchange { state: state.clone(), request, our_did, delegation };
        if let Err(e) = exchange.run(events).await {
            tracing::warn!(%request, "grant exchange failed: {e:#}");
            exchange.status("failed", Some(format!("{e:#}")), None);
        }
    });
}

struct GrantExchange {
    state: AppState,
    request: Uuid,
    our_did: String,
    delegation: DelegationRequest,
}

impl GrantExchange {
    async fn run(&self, events: broadcast::Receiver<AgentEvent>) -> Result<()> {
        let agent = self.state.agent.clone();
        let mut inbox = agent.take_inbox(&self.our_did).context("connection gone")?;
        if !wait_for_websocket(&agent, &self.our_did, events).await? {
            bail!("the invitation was replaced");
        }
        let mut challenge = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut challenge);
        let challenge = signoff::b64url(&challenge);
        let root = signer::x509::pem_chain_to_der(self.state.engine.cawg_root())?.into_iter().next().context("CAWG root")?;
        let scope = &self.delegation.scope;
        let body = RequestBody {
            mode: signoff::MODE_DELEGATE.into(),
            purpose: format!(
                "Allow {} to sign images in {} for you ({}) until {}",
                if self.state.grants.agent.as_ref().is_some_and(|a| a.did_key == self.delegation.agent) {
                    "did-com-o-tron".to_string()
                } else {
                    format!("the agent {}", self.delegation.agent)
                },
                scope.production,
                scope.uses.join(", "),
                self.delegation.valid_until
            ),
            requester_did: agent.web_did().did.clone(),
            challenge: challenge.clone(),
            asset: None,
            assertions: vec![],
            role: vec![],
            x509: X509Params { accepted_roots: vec![signoff::b64url(&Sha256::digest(&root))], alg: vec![signoff::ALG_ED25519.into()] },
            consent: None,
            delegation: Some(self.delegation.clone()),
        };
        let connection = agent.connection_by_did(&self.our_did).context("connection gone")?;
        let request = Message::new(signoff::REQUEST, serde_json::to_value(&body)?)
            .pthid(connection.invitation_id.clone())
            .expires_time(unix_now() + REQUEST_TTL.as_secs());
        let request_id = agent.send_request(&self.our_did, request).await?;
        self.status("requested", Some("waiting for the person to approve in their wallet".into()), None);

        let deadline = Instant::now() + REQUEST_TTL;
        let grant = loop {
            let Some(inbound) = recv_until(&mut inbox, deadline).await? else { bail!("the connection closed") };
            let msg = &inbound.message;
            match msg.type_.as_str() {
                signoff::DECLINE if signoff::thread_of(msg) == request_id => {
                    self.status("declined", msg.body.get("reason").and_then(Value::as_str).map(str::to_string), None);
                    return Ok(());
                }
                PROBLEM_REPORT if msg.pthid.as_deref() == Some(&request_id) => {
                    let (code, comment) = signoff::problem_of(msg);
                    bail!("the wallet reported a problem: {code}: {comment}");
                }
                signoff::GRANT if signoff::thread_of(msg) == request_id => match self.check_grant(&inbound, &request_id, &challenge) {
                    Ok(grant) => break grant,
                    Err((code, e)) => {
                        let report = Message::new(PROBLEM_REPORT, json!({ "code": code, "comment": e })).pthid(request_id.clone());
                        let _ = agent.send_on(&self.our_did, report).await;
                        bail!("grant refused: {e}");
                    }
                },
                other => tracing::debug!("ignored {other} while waiting for a grant"),
            }
        };

        let grants = self.state.grants.clone();
        let id = grant.id.clone();
        grants.update(|d| {
            d.grants.push(grant.clone());
            Ok(())
        })?;
        let ack = AckBody { status: "granted".into(), grant_id: Some(id.clone()), manifest_label: None, asset_sha256: None, identity_label: None };
        let mut ack = Message::new(signoff::ACK, serde_json::to_value(ack)?).thid(request_id);
        ack.attachments = Some(vec![signoff::json_attachment(signoff::ATTACH_DELEGATION, signoff::MEDIA_TYPE_VC, grant.credential.clone())]);
        agent.send_on(&self.our_did, ack).await?;
        self.status("granted", None, Some(id.clone()));

        // The connection stays open for notices and for the wallet's revoke.
        listen(self.state.clone(), id, self.our_did.clone(), inbox).await;
        Ok(())
    }

    /// Checks a `grant`: key binding, and that the credential is exactly
    /// the delegation asked for, issued and signed by the principal. Adds
    /// the agent's proof.
    fn check_grant(&self, inbound: &Inbound, request_id: &str, challenge: &str) -> std::result::Result<Grant, (&'static str, String)> {
        let invalid = |e: &str| (problem::DELEGATION_INVALID, e.to_string());
        let body: GrantBody = signoff::body(&inbound.message).map_err(|e| invalid(&format!("{e:#}")))?;
        let (chain, leaf) = verify_signer(&self.state, inbound, &body.challenge, challenge, &body.signer_key)?;
        let mut vc = signoff::json_data(&inbound.message, signoff::ATTACH_DELEGATION).ok_or_else(|| invalid("no delegation credential"))?;
        let id = vc["id"].as_str().unwrap_or_default().to_string();
        if !id.starts_with("urn:uuid:") || self.state.grants.get(&id).is_some() {
            return Err(invalid("the credential needs a fresh urn:uuid id"));
        }
        let principal = vc["credentialSubject"]["principal"].as_str().unwrap_or_default().to_string();
        let email_ok = principal.strip_prefix("mailto:").is_some_and(|e| leaf.emails.iter().any(|m| m.eq_ignore_ascii_case(e)));
        if !email_ok {
            return Err((problem::EMAIL_MISMATCH, format!("the principal {principal} is not the certificate's email ({})", leaf.emails.join(", "))));
        }
        let expected = signoff::delegation_credential(&id, &body.signer_key, &principal, request_id, challenge, &self.delegation);
        if unsecured(&vc).map_err(|e| invalid(&e.to_string()))? != expected {
            return Err(invalid("the delegation credential is not what was requested (scope, window, agent, status or evidence differ)"));
        }
        let proofs = verify_proofs(&vc).map_err(|e| invalid(&e.to_string()))?;
        if proofs.len() != 1 || !proofs[0].valid || did_of_vm(&proofs[0].verification_method) != body.signer_key {
            return Err(invalid("the credential needs exactly one valid proof, by the principal"));
        }
        // Our own agent countersigns now. A remote agent (flow 3) adds its
        // proof in its first `delegated` exchange.
        if let Some(agent) = self.state.grants.agent.as_ref().filter(|a| a.did_key == self.delegation.agent) {
            verify_bound_chain(&self.state, &agent.chain, &agent.did_key)?;
            add_proof(&mut vc, &agent.key, &now()).map_err(|e| invalid(&e.to_string()))?;
        }
        Ok(Grant {
            id,
            status: "active".into(),
            credential: vc,
            principal,
            principal_name: leaf.common_name,
            principal_key: body.signer_key,
            principal_x5c: chain.iter().map(|c| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, c)).collect(),
            scope: self.delegation.scope.clone(),
            valid_from: self.delegation.valid_from.clone(),
            valid_until: self.delegation.valid_until.clone(),
            status_index: self.delegation.status.index.parse().unwrap_or_default(),
            created: now(),
            revoked_at: None,
            revoked_by: None,
            revoke_reason: None,
            our_did: Some(self.our_did.clone()),
            pending_notices: vec![],
        })
    }

    fn status(&self, status: &str, detail: Option<String>, grant_id: Option<String>) {
        if let Some((_, s)) = self.state.grant_requests.lock().unwrap().get_mut(&self.request) {
            s.status = status.into();
            s.detail = detail.clone();
            if grant_id.is_some() {
                s.grant_id = grant_id;
            }
        }
        self.state.agent.notify(&session_key(self.request), status, detail);
    }
}

/// After a grant: handles the principal's `revoke` on the same connection.
async fn listen(state: AppState, grant_id: String, our_did: String, mut inbox: mpsc::UnboundedReceiver<Inbound>) {
    while let Some(inbound) = inbox.recv().await {
        let msg = &inbound.message;
        if msg.type_ != signoff::REVOKE {
            continue;
        }
        let result = (|| -> std::result::Result<RevokeBody, (&'static str, String)> {
            let body: RevokeBody = signoff::body(msg).map_err(|e| (problem::DELEGATION_INVALID, format!("{e:#}")))?;
            let grant = state.grants.get(&body.grant_id).filter(|g| g.id == grant_id).ok_or((problem::DELEGATION_INVALID, "unknown grant".to_string()))?;
            let signer = inbound.signed_by.as_deref().map(did_of_vm);
            if signer != Some(grant.principal_key.as_str()) {
                return Err((problem::KEY_BINDING, "revoke must carry a proof by the principal's key".into()));
            }
            Ok(body)
        })();
        let reply = match result {
            Ok(body) => {
                match state.grants.revoke(&body.grant_id, "principal", body.reason.clone()) {
                    Ok(_) => tracing::info!(grant = body.grant_id, "revoked by the principal"),
                    Err(e) => tracing::warn!("revoke failed: {e:#}"),
                }
                let ack = AckBody { status: "revoked".into(), grant_id: Some(body.grant_id), manifest_label: None, asset_sha256: None, identity_label: None };
                Message::new(signoff::ACK, serde_json::to_value(ack).unwrap_or_default()).thid(msg.id.clone())
            }
            Err((code, e)) => Message::new(PROBLEM_REPORT, json!({ "code": code, "comment": e })).pthid(msg.id.clone()),
        };
        if let Err(e) = state.agent.send_on(&our_did, reply).await {
            tracing::debug!("revoke reply not delivered: {e:#}");
        }
    }
}

// ------------------------------------------------------------------ 2b: signing under a grant

/// `POST /api/sessions/{id}/sign-under-grant` body.
#[derive(Debug, Clone, Deserialize)]
pub struct SignUnderGrant {
    pub grant_id: String,
    pub production: String,
    pub uses: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    /// Consent to give on the principal's behalf (milestone 7): did-com-o-tron
    /// issues it and its agent adds the participant proof, with the
    /// delegation as evidence. The consent's uses must be within the grant.
    #[serde(default)]
    pub consent: Option<crate::consent::ConsentForm>,
}

/// Why a grant can't be used, as (problem code, explanation).
pub type Refused = (&'static str, String);

/// The checks before signing: window, status bit (live, from our list),
/// scope. Returns the grant and the status check to record.
pub fn authorize(state: &AppState, req: &SignUnderGrant) -> std::result::Result<(Grant, Value), Refused> {
    let grants = &state.grants;
    let origin_did = &state.agent.web_did().did;
    let grant = grants.get(&req.grant_id).ok_or((problem::DELEGATION_INVALID, "no such grant".to_string()))?;
    let t = now();
    if t < grant.valid_from || t > grant.valid_until {
        return Err((problem::DELEGATION_INVALID, format!("the grant is valid {} to {}", grant.valid_from, grant.valid_until)));
    }
    if grant.status == "revoked" || grants.is_revoked(grant.status_index) {
        return Err((problem::DELEGATION_REVOKED, format!("the grant was revoked{}", grant.revoked_at.as_deref().map(|t| format!(" at {t}")).unwrap_or_default())));
    }
    let requested = Scope { domain: grant.scope.domain.clone(), production: req.production.trim().to_string(), uses: req.uses.clone() };
    requested.validate().map_err(|e| (problem::OUT_OF_SCOPE, format!("{e:#}")))?;
    if !grant.scope.permits(&requested) {
        return Err((
            problem::OUT_OF_SCOPE,
            format!("the grant covers {} for {}, not {} for {}", grant.scope.production, grant.scope.uses.join(", "), requested.production, requested.uses.join(", ")),
        ));
    }
    // Recheck the stored principal before every delegated use.
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let chain = grant.principal_x5c.iter().map(|der| STANDARD.decode(der))
        .collect::<Result<Vec<_>, _>>().map_err(|e| (problem::UNTRUSTED_CERT, e.to_string()))?;
    verify_bound_chain(state, &chain, &grant.principal_key)?;
    let status_check = json!({
        "statusListCredential": grants.list_url(),
        "statusListIndex": grant.status_index.to_string(),
        "checked_at": t,
        "result": "active",
        "checked_by": origin_did,
    });
    Ok((grant, status_check))
}

/// The `cawg.delegation` assertion.
pub fn delegation_assertion(grant: &Grant, status_check: Value, req: &SignUnderGrant) -> Value {
    json!({
        "delegation": grant.credential,
        "principal_x5c": grant.principal_x5c,
        "status_check": status_check,
        "use": { "domain": grant.scope.domain, "production": req.production.trim(), "uses": req.uses },
    })
}

/// Logs an asset signed under `grant` and sends (or queues) the notice.
pub async fn record(state: &AppState, grant: &Grant, filename: &str, signed: &[u8], manifest_label: &str, uses: &[String]) {
    let notice = NoticeBody {
        grant_id: grant.id.clone(),
        asset_sha256: signoff::b64url(&Sha256::digest(signed)),
        manifest_label: manifest_label.into(),
        signed_at: now(),
        agent: grant.agent().to_string(),
    };
    let delivered = deliver(&state.agent, grant.our_did.as_deref(), &notice).await;
    let entry = LogEntry {
        grant_id: grant.id.clone(),
        filename: filename.into(),
        asset_sha256: notice.asset_sha256.clone(),
        manifest_label: manifest_label.into(),
        signed_at: notice.signed_at.clone(),
        uses: uses.to_vec(),
        notice_delivered: delivered,
    };
    let result = state.grants.update(|d| {
        d.log.push(entry);
        if !delivered {
            if let Some(g) = d.grants.iter_mut().find(|g| g.id == grant.id) {
                g.pending_notices.push(notice);
            }
        }
        Ok(())
    });
    if let Err(e) = result {
        tracing::error!("signing log not saved: {e:#}");
    }
}

async fn deliver(agent: &Agent, our_did: Option<&str>, notice: &NoticeBody) -> bool {
    let Some(our_did) = our_did else { return false };
    if !agent.connection_by_did(our_did).is_some_and(|c| c.websocket) {
        return false;
    }
    let msg = Message::new(signoff::NOTICE, serde_json::to_value(notice).unwrap_or_default());
    agent.send_on(our_did, msg).await.is_ok()
}

/// Delivers queued notices when a principal's wallet reconnects.
pub fn spawn_notice_flusher(state: AppState) {
    let mut events = state.agent.subscribe();
    tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(e) if e.session.starts_with("grant:") => {}
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
            let pending: Vec<(String, String, Vec<NoticeBody>)> = state
                .grants
                .snapshot()
                .grants
                .into_iter()
                .filter(|g| !g.pending_notices.is_empty())
                .filter_map(|g| Some((g.id, g.our_did?, g.pending_notices)))
                .collect();
            for (id, our_did, notices) in pending {
                let mut sent = 0;
                for n in &notices {
                    if !deliver(&state.agent, Some(&our_did), n).await {
                        break;
                    }
                    sent += 1;
                }
                if sent > 0 {
                    let _ = state.grants.update(|d| {
                        if let Some(g) = d.grants.iter_mut().find(|g| g.id == id) {
                            g.pending_notices.drain(..sent.min(g.pending_notices.len()));
                        }
                        for entry in d.log.iter_mut().filter(|l| l.grant_id == id) {
                            if notices[..sent].iter().any(|n| n.asset_sha256 == entry.asset_sha256) {
                                entry.notice_delivered = true;
                            }
                        }
                        Ok(())
                    });
                }
            }
        }
    });
}

/// Tells the principal did-com-o-tron revoked their grant (best effort).
pub async fn notify_revoked(agent: &Agent, grant: &Grant, reason: Option<String>) {
    if let Some(our_did) = &grant.our_did {
        let body = RevokeBody { grant_id: grant.id.clone(), reason };
        let msg = Message::new(signoff::REVOKE, serde_json::to_value(body).unwrap_or_default());
        let _ = agent.send_on(our_did, msg).await;
    }
}

/// Grant requests older than this are dropped from memory.
pub const GRANT_REQUEST_TTL: Duration = Duration::from_secs(3600);

pub type GrantRequests = Arc<Mutex<HashMap<Uuid, (Instant, GrantRequestStatus)>>>;
