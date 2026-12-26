//! Sign-off sessions over DIDComm.
//!
//! Each session gets a fresh pairwise did:peer:2 (the invitation's `from`).
//! A wallet accepts by sending its first authcrypt message to that DID; that
//! fixes the connection's other party. Replies go back on the same
//! transport: the HTTP response when the message asks for
//! `return_route: all`, or the wallet's WebSocket, which also carries the
//! messages did-com-o-tron sends on its own (e.g. `sign-request`).
//!
//! The framework (`owt_agent`) does all of that. This module keeps which
//! session a connection belongs to, and hands the session's CAWG Sign-off
//! messages to its exchange.

use std::{
    sync::{Arc, Mutex},
};

use anyhow::{anyhow, Result};
use async_trait::async_trait;
use owt_agent::{
    protocols::{problem_report, REPORT_PROBLEM_PROTOCOL},
    AgentConfig, Channel, Hooks, Invitation, Outcome, PeerMethod, Protocol,
};
use owt_didcomm::did::web::{did_web_of, WebDid};
use owt_didcomm::{Message, PublicKey};
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{broadcast, mpsc};

use crate::{keys::KeyPair, proof, signoff};

pub use owt_agent::protocols::{PROBLEM_REPORT, TRUST_PING, TRUST_PING_RESPONSE};
pub use owt_didcomm::message::now_seconds as now;

/// Goal code for sign-off invitations (protocol spec).
pub const GOAL_SIGNOFF: &str = "cawg.signoff";
/// Goal code for delegation (grant) invitations.
pub const GOAL_DELEGATE: &str = "cawg.delegate";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectionState {
    Invited,
    Connected,
}

/// What the UI and API see about a session's connection.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectionInfo {
    pub session: String,
    pub invitation_id: String,
    pub our_did: String,
    pub their_did: Option<String>,
    pub state: ConnectionState,
    /// Whether the wallet holds a WebSocket we can push messages on.
    pub websocket: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentEvent {
    pub session: String,
    #[serde(flatten)]
    pub kind: EventKind,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EventKind {
    Connected { their_did: String },
    TrustPing { their_did: String },
    Message { message_type: String, their_did: String },
    /// Progress of a CAWG sign-off exchange (set by the requester logic).
    Signoff { status: String, detail: Option<String> },
}

/// A protocol message delivered to the session's handler (CAWG Sign-off
/// messages and problem reports).
#[derive(Debug, Clone)]
pub struct Inbound {
    pub message: Message,
    /// The did:key verification method of its verified [`proof`], if any.
    pub signed_by: Option<String>,
}

/// did-com-o-tron's did:web: its keys, published at
/// `<origin>/.well-known/did.json`, with DIDComm endpoints on the origin.
pub struct ServiceDid {
    pub did: String,
    pub keys: KeyPair,
    /// The id of the Ed25519 key, which the document lists under `assertionMethod`.
    kid: String,
    document: Value,
}

impl ServiceDid {
    /// The published `did.json`.
    pub fn did_json(&self) -> Value {
        self.document.clone()
    }
}

struct Session {
    name: String,
    invitation_id: String,
    our_did: String,
    /// The framework's connection and the wallet's DID, once it connected.
    connection: Option<(String, String)>,
    inbox: mpsc::UnboundedSender<Inbound>,
    /// Taken once by the session's handler ([`Agent::take_inbox`]).
    inbox_rx: Option<mpsc::UnboundedReceiver<Inbound>>,
}

/// The sessions with an invitation, one each, and who listens to them.
struct Sessions {
    list: Mutex<Vec<Session>>,
    events: broadcast::Sender<AgentEvent>,
}

impl Sessions {
    fn emit(&self, session: &str, kind: EventKind) {
        let _ = self.events.send(AgentEvent { session: session.to_string(), kind });
    }

    /// Reports something on a connection to its session's listeners.
    fn emit_on(&self, connection_id: &str, kind: impl FnOnce(String) -> EventKind) {
        let found = self.list.lock().unwrap().iter().find_map(|s| {
            let (id, their_did) = s.connection.as_ref()?;
            (id == connection_id).then(|| (s.name.clone(), their_did.clone()))
        });
        if let Some((session, their_did)) = found {
            self.emit(&session, kind(their_did));
        }
    }
}

impl Hooks for Sessions {
    fn event(&self, event: &owt_agent::AgentEvent) {
        use owt_agent::AgentEvent as E;
        match event {
            E::ConnectionCreated { connection } | E::ConnectionUpdated { connection } => {
                if let Some(session) = self.list.lock().unwrap().iter_mut().find(|s| s.our_did == connection.our_did) {
                    session.connection = Some((connection.id.clone(), connection.their_did.clone()));
                }
                if matches!(event, E::ConnectionCreated { .. }) {
                    self.emit_on(&connection.id, |their_did| EventKind::Connected { their_did });
                }
            }
            E::TrustPingReceived { connection_id, .. } => self.emit_on(connection_id, |their_did| EventKind::TrustPing { their_did }),
            E::Unhandled { connection_id: Some(id), message } => {
                let message_type = message["type"].as_str().unwrap_or_default().to_string();
                self.emit_on(id, |their_did| EventKind::Message { message_type, their_did });
            }
            _ => {}
        }
    }
}

/// CAWG Sign-off 1.0: messages go to the session's exchange, which runs in
/// the API. So do problem reports, which may be about it.
struct SignoffProtocol(Arc<Sessions>);

#[async_trait]
impl Protocol for SignoffProtocol {
    fn protocols(&self) -> &[&str] {
        &[signoff::PIURI, REPORT_PROBLEM_PROTOCOL]
    }

    fn disclosed(&self) -> &[&str] {
        &[signoff::PIURI]
    }

    async fn handle(&self, _: &owt_agent::Agent, inbound: &owt_agent::Inbound) -> owt_agent::Result<Outcome> {
        let (id, message) = (&inbound.connection_id, &inbound.message);
        let reply = |code, comment: &str| Ok(Outcome::Reply(Box::new(problem_report(message, code, comment))));
        let inbox = {
            let sessions = self.0.list.lock().unwrap();
            sessions.iter().find(|s| s.connection.as_ref().is_some_and(|(c, _)| c == id)).map(|s| s.inbox.clone())
        };
        let deliver = |signed_by| inbox.is_some_and(|inbox| inbox.send(Inbound { message: message.clone(), signed_by }).is_ok());
        if message.type_ == PROBLEM_REPORT {
            tracing::warn!("problem report from {:?}: {}", message.from, message.body);
            deliver(None);
            return Ok(Outcome::Done);
        }
        self.0.emit_on(id, |their_did| EventKind::Message { message_type: message.type_.clone(), their_did });
        // A `proof` attachment: a did:key signature over the message.
        match proof::verify(message, message.from.as_deref().unwrap_or_default()) {
            Err(e) => reply(signoff::problem::KEY_BINDING, &format!("proof: {e:#}")),
            Ok(signed_by) => match deliver(signed_by) {
                true => Ok(Outcome::Done),
                false => reply("e.p.msg.cawg-signoff.no-exchange", "no sign-off exchange is waiting on this connection"),
            },
        }
    }
}

pub struct Agent {
    didcomm: owt_agent::Agent,
    service: ServiceDid,
    sessions: Arc<Sessions>,
}

impl Agent {
    /// `origin`: the public origin, e.g. `https://did-tron.cognitive-proof.com`.
    /// `service_keys`: the did:web keys.
    pub fn new(origin: &str, service_keys: KeyPair) -> Result<Self> {
        let origin = origin.trim_end_matches('/');
        let sessions = Arc::new(Sessions { list: Mutex::default(), events: broadcast::channel(256).0 });
        let config = AgentConfig {
            hooks: sessions.clone(),
            // For wallets that don't resolve did:peer:4
            peer_method: PeerMethod::Peer2,
            invitation_base_url: format!("{origin}/oob"),
            ..AgentConfig::service(&format!("{origin}/didcomm"))
        };
        let web = WebDid {
            did: did_web_of(origin),
            authentication: PublicKey::Ed25519(service_keys.ed25519.verifying_key().to_bytes()),
            key_agreement: service_keys.x25519.public(),
            endpoints: config.endpoint.iter().chain(&config.websocket_endpoint).cloned().collect(),
        };
        let didcomm = owt_agent::Agent::new(config)?;
        didcomm.register(Arc::new(SignoffProtocol(sessions.clone())));
        Ok(Self { didcomm, service: ServiceDid { document: web.document(), kid: web.authentication_kid(), did: web.did, keys: service_keys }, sessions })
    }

    pub fn web_did(&self) -> &ServiceDid {
        &self.service
    }

    /// The endpoints wallets send to, for `<origin>/didcomm`.
    pub fn router(&self) -> axum::Router {
        self.didcomm.router()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AgentEvent> {
        self.sessions.events.subscribe()
    }

    /// Creates an OOB 2.0 invitation for `session` from a fresh did:peer:2,
    /// with the invitation's `goal_code` and human-readable `goal`. It
    /// replaces any earlier invitation or connection of the session.
    pub async fn create_invitation(&self, session: &str, goal_code: &str, goal: &str) -> Result<Invitation> {
        let invitation = self.didcomm.create_invitation(Some(goal), Some(goal_code), false).await?;
        let (inbox, inbox_rx) = mpsc::unbounded_channel();
        let new = Session {
            name: session.to_string(),
            invitation_id: invitation.id.clone(),
            our_did: invitation.did.clone(),
            connection: None,
            inbox,
            inbox_rx: Some(inbox_rx),
        };
        self.replace(session, Some(new)).await;
        Ok(invitation)
    }

    /// Forgets a session's connection and keys.
    pub async fn remove_session(&self, session: &str) {
        self.replace(session, None).await;
    }

    async fn replace(&self, session: &str, new: Option<Session>) {
        let old: Vec<Session> = {
            let mut list = self.sessions.list.lock().unwrap();
            let (old, mut kept): (Vec<_>, Vec<_>) = std::mem::take(&mut *list).into_iter().partition(|s| s.name == session);
            kept.extend(new);
            *list = kept;
            old
        };
        for old in old {
            if let Err(e) = self.didcomm.end_invitation(&old.invitation_id).await {
                tracing::warn!(session, "could not forget a connection: {e:#}");
            }
        }
    }

    fn info(&self, which: impl Fn(&Session) -> bool) -> Option<ConnectionInfo> {
        let list = self.sessions.list.lock().unwrap();
        let session = list.iter().find(|s| which(s))?;
        Some(ConnectionInfo {
            session: session.name.clone(),
            invitation_id: session.invitation_id.clone(),
            our_did: session.our_did.clone(),
            their_did: session.connection.as_ref().map(|(_, their_did)| their_did.clone()),
            state: if session.connection.is_some() { ConnectionState::Connected } else { ConnectionState::Invited },
            websocket: session.connection.as_ref().is_some_and(|(id, _)| self.didcomm.has_peer_socket(id)),
        })
    }

    /// The session's current connection, if an invitation exists.
    pub fn connection(&self, session: &str) -> Option<ConnectionInfo> {
        self.info(|s| s.name == session)
    }

    /// The connection whose pairwise DID (ours) is `our_did`.
    pub fn connection_by_did(&self, our_did: &str) -> Option<ConnectionInfo> {
        self.info(|s| s.our_did == our_did)
    }

    /// The receiving end for protocol messages on the connection `our_did`
    /// (CAWG Sign-off messages and problem reports). Only the first caller
    /// gets it. It closes when the connection is dropped (new invitation or
    /// session expiry).
    pub fn take_inbox(&self, our_did: &str) -> Option<mpsc::UnboundedReceiver<Inbound>> {
        self.sessions.list.lock().unwrap().iter_mut().find(|s| s.our_did == our_did)?.inbox_rx.take()
    }

    /// Reports sign-off progress to the session's listeners (SSE).
    pub fn notify(&self, session: &str, status: &str, detail: Option<String>) {
        self.sessions.emit(session, EventKind::Signoff { status: status.to_string(), detail });
    }

    /// Handles one inbound packed message. Returns a packed reply when it
    /// should go back in the HTTP response (`return_route: all`); replies on
    /// a WebSocket are sent on the socket.
    pub async fn receive(&self, packed: &str, channel: Channel) -> Result<Option<String>> {
        Ok(self.didcomm.receive_on(packed.as_bytes(), channel).await?)
    }

    /// Sends a Sign-off `request` on the connection `our_did`, with a proof
    /// by our did:web key, so that the wallet can tell who asks.
    pub async fn send_request(&self, our_did: &str, mut request: Message) -> Result<String> {
        let their_did = self.connection_by_did(our_did).and_then(|c| c.their_did).ok_or_else(|| anyhow!("the wallet has not connected yet"))?;
        request.from = Some(our_did.to_string());
        request.to = Some(vec![their_did]);
        proof::attach_requester(&mut request, &self.service.kid, &self.service.keys.ed25519)?;
        self.send_on(our_did, request).await
    }

    /// Sends `msg` on the connection `our_did` over the wallet's WebSocket,
    /// filling in `from` and `to`. Returns the message id.
    pub async fn send_on(&self, our_did: &str, msg: Message) -> Result<String> {
        let connection = {
            let list = self.sessions.list.lock().unwrap();
            let session = list.iter().find(|s| s.our_did == our_did).ok_or_else(|| anyhow!("the connection is gone"))?;
            session.connection.clone()
        };
        let (id, _) = connection.ok_or_else(|| anyhow!("the wallet has not connected yet"))?;
        let message_id = msg.id.clone();
        self.didcomm.send(&id, msg).await?;
        Ok(message_id)
    }
}
