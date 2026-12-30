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
//! **Flow 3, a remote agent:** the grant is stored as `pending`. The agent
//! gets an invitation of its own and an `accept` request with the person's
//! delegation, and answers with it countersigned. Only then is the grant
//! active, and both get the countersigned credential in `ack`.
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
use cawg_consent_test::{did_of_vm, now, unsecured, verify_proofs};
use didcomm_agent::{
    agent::{now as unix_now, PROBLEM_REPORT},
    keys, principal, proof,
    signoff::{
        self, problem, AcceptanceBody, AckBody, DelegationRequest, GrantBody, NoticeBody, RequestBody, RevokeBody, Scope, StatusEntry, X509Params, DAY,
    },
    status::StatusAuthority,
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
    signoff::{recv_until, verify_bound_chain, verify_signer, wait_for_websocket, CONNECT_TIMEOUT},
    AppState, InvitationView,
};

pub use didcomm_agent::signoff::DELEGATION_LABEL;
pub const STATUS_LIST_ID: &str = "delegations-1";
/// How long the person has to approve.
const REQUEST_TTL: Duration = Duration::from_secs(10 * 60);
/// The same with a remote agent, who has to accept in that time too.
const REMOTE_REQUEST_TTL: Duration = Duration::from_secs(DAY);

// ------------------------------------------------------------------ storage

/// A delegation did-com-o-tron holds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Grant {
    /// The credential's id (`urn:uuid:…`).
    pub id: String,
    /// `pending` (a remote agent hasn't accepted it), `active`, `revoked`,
    /// or `failed` (it never became active).
    pub status: String,
    /// The delegation credential with both proofs (principal + agent). While
    /// pending, with the principal's only.
    pub credential: Value,
    /// Who granted it: `mailto:…` or a DID, from the principal's certificate.
    pub principal: String,
    pub principal_name: Option<String>,
    /// Set when that is a professional name, not a legal one.
    #[serde(default)]
    pub principal_pseudonym: Option<String>,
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
    /// The `granted` ack, if it couldn't be delivered yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_ack: Option<Message>,
    /// The person is still to be told that it was revoked.
    #[serde(default)]
    pub pending_revoke: bool,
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
    /// The DID that signs the status list.
    pub status: StatusAuthority,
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

    /// The id of the `delegate` request it answered.
    fn request_id(&self) -> Option<String> {
        self.credential["evidence"][0]["request"].as_str().map(str::to_string)
    }
}

impl Grants {
    /// Whether `grant` is for did-com-o-tron's own agent (flow 2).
    pub fn is_ours(&self, grant: &Grant) -> bool {
        self.agent.as_ref().is_some_and(|a| a.did_key == grant.agent())
    }

    /// Makes a pending grant active, with the delegation as its agent
    /// countersigned it. Not one that was revoked meanwhile.
    fn activate(&self, id: &str, credential: Value) -> Result<()> {
        self.update(|d| {
            let g = d.grants.iter_mut().find(|g| g.id == id).ok_or_else(|| anyhow!("no such grant"))?;
            if g.status != "pending" {
                bail!("the grant was {} meanwhile", g.status);
            }
            g.status = "active".into();
            g.credential = credential;
            Ok(())
        })
    }

    /// Ends a pending grant.
    fn fail(&self, id: &str) {
        let result = self.update(|d| {
            if let Some(g) = d.grants.iter_mut().find(|g| g.id == id && g.status == "pending") {
                g.status = "failed".into();
            }
            Ok(())
        });
        if let Err(e) = result {
            tracing::error!("could not end a pending grant: {e:#}");
        }
    }

    pub fn new(storage: Box<dyn Storage>, agent: Option<AgentKeys>, status: StatusAuthority) -> Result<Self> {
        let mut data = storage.load()?;
        // Their exchanges ended with the last run
        for g in data.grants.iter_mut().filter(|g| g.status == "pending") {
            g.status = "failed".into();
        }
        let list_url = status.list_url(STATUS_LIST_ID);
        Ok(Self { storage, data: Mutex::new(data), agent, status, list_url })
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

    fn change(&self, id: &str, f: impl FnOnce(&mut Grant)) -> Result<()> {
        self.update(|d| {
            d.grants.iter_mut().find(|g| g.id == id).map(f);
            Ok(())
        })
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

    /// The status entry of the grant with `index`.
    pub fn status_entry(&self, index: usize) -> StatusEntry {
        StatusEntry { list: self.list_url.clone(), index: index.to_string(), issuer: self.status.did.clone() }
    }

    /// Whether `entry` (a `credentialStatus`) is set, if it is one of ours.
    pub fn lookup(&self, entry: &Value) -> Option<bool> {
        let index: usize = entry["statusListIndex"].as_str()?.parse().ok()?;
        if *entry != self.status_entry(index).credential_status() {
            return None;
        }
        self.data.lock().unwrap().grants.iter().find(|g| g.status_index == index).map(ended)
    }

    /// The Bitstring Status List credential, signed by the status DID.
    pub fn status_list(&self) -> Result<Value> {
        let ended: Vec<usize> = self.data.lock().unwrap().grants.iter().filter(|g| ended(g)).map(|g| g.status_index).collect();
        self.status.list(STATUS_LIST_ID, &ended)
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

/// Whether the grant's status bit is set. A person signed a failed one too.
fn ended(grant: &Grant) -> bool {
    matches!(grant.status.as_str(), "revoked" | "failed")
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
    /// `waiting`, `requested`, `accepting` (the remote agent has to accept
    /// it), `granted`, `declined` or `failed`.
    pub status: String,
    pub detail: Option<String>,
    pub grant_id: Option<String>,
    pub scope: Scope,
    pub valid_until: String,
    /// While `accepting`: the invitation for the remote agent.
    pub agent_invitation: Option<InvitationView>,
}

/// The agent session key for the remote agent's side of a grant request.
pub fn accept_session_key(request: Uuid) -> String {
    format!("accept:{request}")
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
        status: grants.status_entry(index),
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
        agent_invitation: None,
    };
    state.grant_requests.lock().unwrap().insert(request, (Instant::now(), status));
    tokio::spawn(async move {
        let exchange = GrantExchange { state: state.clone(), request, our_did, delegation, accepting: Mutex::default() };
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
    /// The remote agent's exchange, once its request was sent: our DID on
    /// its connection, and the request's id.
    accepting: Mutex<Option<(String, String)>>,
}

/// When an exchange ends: as message times have it, and for waiting.
#[derive(Clone, Copy)]
struct Deadline {
    unix: u64,
    at: Instant,
}

impl GrantExchange {
    async fn run(&self, events: broadcast::Receiver<AgentEvent>) -> Result<()> {
        let agent = self.state.agent.clone();
        let mut inbox = agent.take_inbox(&self.our_did).context("connection gone")?;
        if !wait_for_websocket(&agent, &self.our_did, events, Instant::now() + CONNECT_TIMEOUT).await? {
            bail!("the invitation was replaced");
        }
        let ours = self.state.grants.agent.as_ref().is_some_and(|a| a.did_key == self.delegation.agent);
        let ttl = if ours { REQUEST_TTL } else { REMOTE_REQUEST_TTL };
        let deadline = Deadline { unix: unix_now() + ttl.as_secs(), at: Instant::now() + ttl };
        let challenge = new_challenge();
        let scope = &self.delegation.scope;
        let body = RequestBody {
            mode: signoff::MODE_DELEGATE.into(),
            purpose: format!(
                "Allow {} to sign images in {} for you ({}) until {}",
                if ours {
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
            x509: self.x509()?,
            consent: None,
            delegation: Some(self.delegation.clone()),
        };
        let connection = agent.connection_by_did(&self.our_did).context("connection gone")?;
        let request = Message::new(signoff::REQUEST, serde_json::to_value(&body)?)
            .pthid(connection.invitation_id.clone())
            .expires_time(deadline.unix);
        let request_id = agent.send_request(&self.our_did, request).await?;
        self.status("requested", Some("waiting for the person to approve in their wallet".into()), None);

        let grant = loop {
            let Some(inbound) = recv_until(&mut inbox, deadline.at).await? else { bail!("the connection closed") };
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
                signoff::GRANT if signoff::thread_of(msg) == request_id => match self.check_grant(&inbound, &request_id, &challenge, deadline.unix).await {
                    Ok(grant) => break grant,
                    Err((code, e)) => {
                        report(&agent, &self.our_did, &request_id, code, &e, deadline.unix).await;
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
        let mut credential = grant.credential.clone();
        if !ours {
            match self.accepted(&grant, &request_id, &mut inbox, deadline).await {
                Ok(Some(countersigned)) => credential = countersigned,
                Ok(None) => return Ok(()),
                Err((code, e)) => {
                    // Whoever ended it, both hear of it
                    grants.fail(&id);
                    report(&agent, &self.our_did, &request_id, code, &e, deadline.unix).await;
                    self.end_accepting(code, &e, deadline.unix).await;
                    bail!("the agent did not accept the delegation: {e}");
                }
            }
        }
        let ack = granted(&id, &request_id, credential, deadline.unix)?;
        if let Err(e) = agent.send_on(&self.our_did, ack.clone()).await {
            tracing::info!(grant = id, "the ack waits until the wallet reconnects: {e:#}");
            grants.change(&id, |g| g.pending_ack = Some(ack))?;
        }
        self.status("granted", None, Some(id.clone()));

        // The connection stays open for notices and for the wallet's revoke.
        listen(self.state.clone(), id, self.our_did.clone(), inbox).await;
        Ok(())
    }

    /// Flow 3: waits until the remote agent accepted `grant`, and makes it
    /// active. Returns the countersigned delegation; `None` if the person
    /// ended the grant meanwhile.
    async fn accepted(
        &self,
        grant: &Grant,
        request_id: &str,
        inbox: &mut mpsc::UnboundedReceiver<Inbound>,
        deadline: Deadline,
    ) -> std::result::Result<Option<Value>, Refused> {
        let accept = self.accept(grant, deadline);
        tokio::pin!(accept);
        loop {
            let inbound = tokio::select! {
                accepted = &mut accept => return accepted.map(Some),
                inbound = inbox.recv() => inbound.ok_or((problem::DELEGATION_INVALID, "the person's connection closed".to_string()))?,
            };
            let msg = &inbound.message;
            match msg.type_.as_str() {
                signoff::REVOKE if revoked_by_principal(&self.state, &grant.id, &self.our_did, &inbound).await => {
                    self.end_accepting(problem::DELEGATION_REVOKED, "the person revoked the delegation", deadline.unix).await;
                    self.status("failed", Some("the person revoked the delegation".into()), None);
                    return Ok(None);
                }
                signoff::DECLINE if signoff::thread_of(msg) == request_id => {
                    return Err((problem::DELEGATION_REVOKED, "the person took the delegation back".into()));
                }
                PROBLEM_REPORT if msg.pthid.as_deref() == Some(request_id) => {
                    let (code, comment) = signoff::problem_of(msg);
                    return Err((problem::DELEGATION_INVALID, format!("the person's wallet reported a problem: {code}: {comment}")));
                }
                other => tracing::debug!("ignored {other} while waiting for the agent"),
            }
        }
    }

    /// Asks the remote agent to accept `grant`, on an invitation of its own.
    async fn accept(&self, grant: &Grant, deadline: Deadline) -> std::result::Result<Value, Refused> {
        let failed = |e: anyhow::Error| (problem::DELEGATION_INVALID, format!("{e:#}"));
        let agent = &self.state.agent;
        let events = agent.subscribe();
        let goal = "Accept a delegation to sign images for someone";
        let invitation = crate::invitation_for(&self.state, &accept_session_key(self.request), didcomm_agent::agent::GOAL_DELEGATE, goal).await.map_err(failed)?;
        let our_did = invitation.our_did.clone();
        let invitation_id = invitation.invitation_id.clone();
        if let Some((_, s)) = self.state.grant_requests.lock().unwrap().get_mut(&self.request) {
            s.agent_invitation = Some(invitation);
        }
        self.status("accepting", Some("the person approved; the agent has to accept with its own wallet".into()), Some(grant.id.clone()));

        let timeout = || (problem::TIMEOUT, "the agent did not accept in time".to_string());
        let mut inbox = agent.take_inbox(&our_did).ok_or_else(|| failed(anyhow!("connection gone")))?;
        if !wait_for_websocket(agent, &our_did, events, deadline.at).await.map_err(|_| timeout())? {
            return Err(failed(anyhow!("the agent's invitation was replaced")));
        }
        let challenge = new_challenge();
        let scope = &self.delegation.scope;
        let body = RequestBody {
            mode: signoff::MODE_ACCEPT.into(),
            purpose: format!("Sign images in {} for {} ({}) until {}", scope.production, grant.principal, scope.uses.join(", "), grant.valid_until),
            requester_did: agent.web_did().did.clone(),
            challenge: challenge.clone(),
            asset: None,
            assertions: vec![],
            role: vec![],
            x509: self.x509().map_err(failed)?,
            consent: None,
            delegation: Some(DelegationRequest { principal: Some(grant.principal.clone()), ..self.delegation.clone() }),
        };
        let request = Message::new(signoff::REQUEST, serde_json::to_value(&body).map_err(|e| failed(e.into()))?)
            .pthid(invitation_id)
            .expires_time(deadline.unix)
            .attach(signoff::json_attachment(signoff::ATTACH_DELEGATION, signoff::MEDIA_TYPE_VC, grant.credential.clone()))
            .attach(signoff::chain_attachment(signoff::ATTACH_PRINCIPAL_X5C, &grant.principal_x5c));
        let request_id = agent.send_request(&our_did, request).await.map_err(failed)?;
        *self.accepting.lock().unwrap() = Some((our_did.clone(), request_id.clone()));

        loop {
            let inbound = recv_until(&mut inbox, deadline.at).await.map_err(|_| timeout())?;
            let inbound = inbound.ok_or_else(|| failed(anyhow!("the agent's connection closed")))?;
            let msg = &inbound.message;
            match msg.type_.as_str() {
                signoff::DECLINE if signoff::thread_of(msg) == request_id => {
                    // It ended its own thread
                    self.accepting.lock().unwrap().take();
                    let reason = msg.body.get("reason").and_then(Value::as_str).map(|r| format!(": {r}")).unwrap_or_default();
                    return Err((problem::DELEGATION_INVALID, format!("the agent declined{reason}")));
                }
                PROBLEM_REPORT if msg.pthid.as_deref() == Some(&request_id) => {
                    self.accepting.lock().unwrap().take();
                    let (code, comment) = signoff::problem_of(msg);
                    return Err((problem::DELEGATION_INVALID, format!("the agent's wallet reported a problem: {code}: {comment}")));
                }
                signoff::ACCEPTANCE if signoff::thread_of(msg) == request_id => {
                    let credential = self.check_acceptance(&inbound, grant, &challenge, deadline.unix).await?;
                    self.state.grants.activate(&grant.id, credential.clone()).map_err(|e| (problem::DELEGATION_REVOKED, format!("{e:#}")))?;
                    let ack = granted(&grant.id, &request_id, credential.clone(), deadline.unix).map_err(failed)?;
                    // If it is lost the agent sends its acceptance again, and gets it then
                    if let Err(e) = agent.send_on(&our_did, ack).await {
                        tracing::warn!(grant = grant.id, "the agent's ack was not delivered: {e:#}");
                    }
                    return Ok(credential);
                }
                other => tracing::debug!("ignored {other} while waiting for an acceptance"),
            }
        }
    }

    /// Ends the remote agent's exchange, or its invitation if it never came.
    async fn end_accepting(&self, code: &str, comment: &str, expires: u64) {
        let accepting = self.accepting.lock().unwrap().take();
        match accepting {
            Some((our_did, request_id)) => report(&self.state.agent, &our_did, &request_id, code, comment, expires).await,
            None => self.state.agent.remove_session(&accept_session_key(self.request)).await,
        }
    }

    /// Checks an `acceptance`: by the agent the person named, with the
    /// delegation unchanged but for its proof. Checks the person's
    /// certificate again too, right before the grant becomes active.
    async fn check_acceptance(&self, inbound: &Inbound, grant: &Grant, challenge: &str, expires: u64) -> std::result::Result<Value, Refused> {
        let invalid = |e: &str| (problem::DELEGATION_INVALID, e.to_string());
        let msg = &inbound.message;
        let body: AcceptanceBody = signoff::body(msg).map_err(|e| invalid(&format!("{e:#}")))?;
        signoff::check_deadline(msg, expires)
            .and_then(|()| signoff::expect_attachments(msg, &[signoff::ATTACH_DELEGATION, signoff::ATTACH_X5C, proof::ATTACHMENT_ID]))
            .map_err(|e| (problem::PAYLOAD_MISMATCH, e.to_string()))?;
        verify_signer(&self.state, inbound, &body.challenge, challenge, &body.signer_key)?;
        if body.signer_key != grant.agent() {
            return Err((problem::KEY_BINDING, format!("the delegation is to {}, not {}", grant.agent(), body.signer_key)));
        }
        if body.grant_id != grant.id {
            return Err(invalid("the acceptance is for another grant"));
        }
        let vc = signoff::json_data(msg, signoff::ATTACH_DELEGATION).ok_or_else(|| invalid("no delegation credential"))?;
        let proofs = |v: &Value| v["proof"].as_array().cloned().unwrap_or_default();
        let (before, after) = (proofs(&grant.credential), proofs(&vc));
        if unsecured(&vc).ok() != unsecured(&grant.credential).ok() || after.len() != before.len() + 1 || !after.starts_with(&before) {
            return Err(invalid("the agent may only add its own proof to the delegation"));
        }
        let results = verify_proofs(&vc).map_err(|e| invalid(&e.to_string()))?;
        let signers: Vec<&str> = results.iter().map(|p| did_of_vm(&p.verification_method)).collect();
        if signers != [grant.principal_key.as_str(), grant.agent()] || !results.iter().all(|p| p.valid) {
            return Err(invalid("the delegation needs valid proofs by the principal, then the agent"));
        }
        check_principal(&self.state, grant).await?;
        Ok(vc)
    }

    fn x509(&self) -> Result<X509Params> {
        let root = signer::x509::pem_chain_to_der(self.state.engine.cawg_root())?.into_iter().next().context("CAWG root")?;
        Ok(X509Params { accepted_roots: vec![signoff::b64url(&Sha256::digest(&root))], alg: vec![signoff::ALG_ED25519.into()] })
    }

    /// Checks a `grant`: key binding, and that the credential is exactly
    /// the delegation asked for, issued and signed by the principal. Adds
    /// the agent's proof.
    async fn check_grant(&self, inbound: &Inbound, request_id: &str, challenge: &str, expires: u64) -> std::result::Result<Grant, (&'static str, String)> {
        let invalid = |e: &str| (problem::DELEGATION_INVALID, e.to_string());
        let body: GrantBody = signoff::body(&inbound.message).map_err(|e| invalid(&format!("{e:#}")))?;
        signoff::check_deadline(&inbound.message, expires)
            .and_then(|()| signoff::expect_attachments(&inbound.message, &[signoff::ATTACH_X5C, signoff::ATTACH_DELEGATION, proof::ATTACHMENT_ID]))
            .map_err(|e| (problem::PAYLOAD_MISMATCH, e.to_string()))?;
        let (chain, leaf) = verify_signer(&self.state, inbound, &body.challenge, challenge, &body.signer_key)?;
        let mut vc = signoff::json_data(&inbound.message, signoff::ATTACH_DELEGATION).ok_or_else(|| invalid("no delegation credential"))?;
        let id = vc["id"].as_str().unwrap_or_default().to_string();
        if !id.starts_with("urn:uuid:") || self.state.grants.get(&id).is_some() {
            return Err(invalid("the credential needs a fresh urn:uuid id"));
        }
        let principal = vc["credentialSubject"]["principal"].as_str().unwrap_or_default().to_string();
        principal::check(&principal, &leaf, self.state.agent.web()).await?;
        let expected = signoff::delegation_credential(&id, &body.signer_key, &principal, request_id, challenge, &self.delegation);
        if unsecured(&vc).map_err(|e| invalid(&e.to_string()))? != expected {
            return Err(invalid("the delegation credential is not what was requested (scope, window, agent, status or evidence differ)"));
        }
        let proofs = verify_proofs(&vc).map_err(|e| invalid(&e.to_string()))?;
        if proofs.len() != 1 || !proofs[0].valid || did_of_vm(&proofs[0].verification_method) != body.signer_key {
            return Err(invalid("the credential needs exactly one valid proof, by the principal"));
        }
        // Our own agent countersigns now. A remote agent (flow 3) is asked
        // to: until then the grant is pending.
        let mut status = "pending";
        if let Some(agent) = self.state.grants.agent.as_ref().filter(|a| a.did_key == self.delegation.agent) {
            verify_bound_chain(&self.state, &agent.chain, &agent.did_key)?;
            signoff::add_credential_proof(&mut vc, &agent.key).map_err(|e| invalid(&e.to_string()))?;
            status = "active";
        }
        Ok(Grant {
            id,
            status: status.into(),
            credential: vc,
            principal,
            principal_name: leaf.common_name,
            principal_pseudonym: leaf.pseudonym,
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
            pending_ack: None,
            pending_revoke: false,
        })
    }

    fn status(&self, status: &str, detail: Option<String>, grant_id: Option<String>) {
        if let Some((_, s)) = self.state.grant_requests.lock().unwrap().get_mut(&self.request) {
            s.status = status.into();
            s.detail = detail.clone();
            if grant_id.is_some() {
                s.grant_id = grant_id;
            }
            if status != "accepting" {
                s.agent_invitation = None;
            }
        }
        self.state.agent.notify(&session_key(self.request), status, detail);
    }
}

fn new_challenge() -> String {
    let mut challenge = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut challenge);
    signoff::b64url(&challenge)
}

/// The `ack` with the delegation as both signed it.
fn granted(grant_id: &str, request_id: &str, credential: Value, expires: u64) -> Result<Message> {
    let ack = AckBody { status: "granted".into(), grant_id: Some(grant_id.into()), ..Default::default() };
    Ok(Message::new(signoff::ACK, serde_json::to_value(ack)?)
        .thid(request_id)
        .expires_time(expires)
        .attach(signoff::json_attachment(signoff::ATTACH_DELEGATION, signoff::MEDIA_TYPE_VC, credential)))
}

/// Tells the wallet on `our_did` why the exchange `request_id` ends.
async fn report(agent: &Agent, our_did: &str, request_id: &str, code: &str, comment: &str, expires: u64) {
    let report = Message::new(PROBLEM_REPORT, json!({ "code": code, "comment": comment })).pthid(request_id).expires_time(expires.max(unix_now() + 60));
    if let Err(e) = agent.send_on(our_did, report).await {
        tracing::debug!("problem report not delivered: {e:#}");
    }
}

/// After a grant: handles the principal's `revoke` on the same connection.
async fn listen(state: AppState, grant_id: String, our_did: String, mut inbox: mpsc::UnboundedReceiver<Inbound>) {
    while let Some(inbound) = inbox.recv().await {
        if inbound.message.type_ == signoff::REVOKE {
            revoked_by_principal(&state, &grant_id, &our_did, &inbound).await;
        }
    }
}

/// Handles the principal's `revoke` of `grant_id`, and answers it. Returns
/// whether the grant is revoked.
async fn revoked_by_principal(state: &AppState, grant_id: &str, our_did: &str, inbound: &Inbound) -> bool {
    let msg = &inbound.message;
    let result = (|| -> std::result::Result<(), Refused> {
        let body: RevokeBody = signoff::body(msg).map_err(|e| (problem::DELEGATION_INVALID, format!("{e:#}")))?;
        signoff::check_lifetime(msg, DAY)
            .and_then(|()| signoff::expect_attachments(msg, &[proof::ATTACHMENT_ID]))
            .map_err(|e| (problem::KEY_BINDING, e.to_string()))?;
        if body.request_id.is_some() {
            return Err((problem::PAYLOAD_MISMATCH, "`request_id` is only for the requester's revoke".into()));
        }
        let grant = state.grants.get(&body.grant_id).filter(|g| g.id == grant_id).ok_or((problem::DELEGATION_INVALID, "unknown grant".to_string()))?;
        if inbound.signed_by.as_deref().map(did_of_vm) != Some(grant.principal_key.as_str()) {
            return Err((problem::KEY_BINDING, "revoke must carry a proof by the principal's key".into()));
        }
        // The list is made from the grants whenever it is asked for: from here on the bit is set
        state.grants.revoke(grant_id, "principal", body.reason).map_err(|e| {
            tracing::error!(grant = grant_id, "revoke failed: {e:#}");
            (problem::REVOCATION_FAILED, "the revocation could not be stored".to_string())
        })?;
        Ok(())
    })();
    let expires = msg.expires_time.unwrap_or_default();
    match &result {
        Ok(()) => {
            tracing::info!(grant = grant_id, "revoked by the principal");
            let ack = AckBody { status: "revoked".into(), grant_id: Some(grant_id.into()), ..Default::default() };
            let ack = Message::new(signoff::ACK, serde_json::to_value(ack).unwrap_or_default()).thid(msg.id.clone()).expires_time(expires);
            if let Err(e) = state.agent.send_on(our_did, ack).await {
                tracing::debug!("revoke reply not delivered: {e:#}");
            }
        }
        Err((code, e)) => report(&state.agent, our_did, &msg.id, code, e, expires).await,
    }
    result.is_ok()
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
/// scope, both certificates and the principal's DID. Returns the grant and
/// the status check to record.
pub async fn authorize(state: &AppState, req: &SignUnderGrant) -> std::result::Result<(Grant, Value), Refused> {
    let grants = &state.grants;
    let origin_did = &state.agent.web_did().did;
    let grant = grants.get(&req.grant_id).ok_or((problem::DELEGATION_INVALID, "no such grant".to_string()))?;
    let t = now();
    if t < grant.valid_from || t > grant.valid_until {
        return Err((problem::DELEGATION_INVALID, format!("the grant is valid {} to {}", grant.valid_from, grant.valid_until)));
    }
    if grant.status == "pending" {
        return Err((problem::DELEGATION_INVALID, "the agent has not accepted the grant yet".into()));
    }
    if grant.credential["credentialStatus"] != grants.status_entry(grant.status_index).credential_status() {
        return Err((problem::DELEGATION_INVALID, "the grant doesn't name who signs its status list: ask the person for a new one".into()));
    }
    if grant.status != "active" {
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
    // Before every use: both certificates still stand
    check_principal(state, &grant).await?;
    if let Some(agent) = grants.agent.as_ref().filter(|a| a.did_key == grant.agent()) {
        verify_bound_chain(state, &agent.chain, &agent.did_key)?;
    }
    let status_check = json!({
        "statusListCredential": grants.list_url(),
        "statusListIndex": grant.status_index.to_string(),
        "checked_at": t,
        "result": "active",
        "checked_by": origin_did,
    });
    Ok((grant, status_check))
}

/// Checks the principal's certificate, as it came with the grant, and that
/// their DID still goes with it.
async fn check_principal(state: &AppState, grant: &Grant) -> std::result::Result<(), Refused> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let chain: Vec<Vec<u8>> =
        grant.principal_x5c.iter().map(|der| STANDARD.decode(der)).collect::<Result<_, _>>().map_err(|e| (problem::UNTRUSTED_CERT, e.to_string()))?;
    let leaf = verify_bound_chain(state, &chain, &grant.principal_key)?;
    principal::check(&grant.principal, &leaf, state.agent.web()).await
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
    let msg = Message::new(signoff::NOTICE, serde_json::to_value(notice).unwrap_or_default()).expires_time(unix_now() + DAY);
    agent.send_on(our_did, msg).await.is_ok()
}

/// Delivers what waits for a principal's wallet when it reconnects: the
/// `ack`, notices, and that the grant was revoked.
pub fn spawn_notice_flusher(state: AppState) {
    let mut events = state.agent.subscribe();
    tokio::spawn(async move {
        loop {
            match events.recv().await {
                Ok(e) if e.session.starts_with("grant:") => {}
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
            for grant in state.grants.snapshot().grants {
                let Some(our_did) = grant.our_did.as_deref().filter(|d| state.agent.connection_by_did(d).is_some_and(|c| c.websocket)) else { continue };
                if let Some(ack) = &grant.pending_ack {
                    let expired = ack.expires_time.is_none_or(|t| t <= unix_now());
                    if expired || state.agent.send_on(our_did, ack.clone()).await.is_ok() {
                        let _ = state.grants.change(&grant.id, |g| g.pending_ack = None);
                    }
                }
                if grant.pending_revoke {
                    notify_revoked(&state, &grant).await;
                }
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

/// Tells the principal that did-com-o-tron revoked their grant, signed with
/// its did:web key: now, or when their wallet next connects.
pub async fn notify_revoked(state: &AppState, grant: &Grant) {
    let body = RevokeBody { grant_id: grant.id.clone(), reason: grant.revoke_reason.clone(), request_id: grant.request_id() };
    let msg = Message::new(signoff::REVOKE, serde_json::to_value(body).unwrap_or_default()).expires_time(unix_now() + DAY);
    let sent = match &grant.our_did {
        Some(our_did) => state.agent.send_signed(our_did, msg).await.is_ok(),
        None => return,
    };
    if sent == grant.pending_revoke {
        let _ = state.grants.change(&grant.id, |g| g.pending_revoke = !sent);
    }
}

/// Grant requests older than this are dropped from memory.
pub const GRANT_REQUEST_TTL: Duration = Duration::from_secs(DAY + 3600);

pub type GrantRequests = Arc<Mutex<HashMap<Uuid, (Instant, GrantRequestStatus)>>>;
