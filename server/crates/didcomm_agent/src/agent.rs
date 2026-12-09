//! did-com-o-tron's side of DIDComm: invitations, connections, trust ping.
//!
//! Each sign-off session gets a fresh pairwise did:peer:2 (the invitation's
//! `from`). A wallet accepts by sending its first authcrypt message to that
//! DID; that fixes the connection's other party. Replies go back on the
//! same transport: the HTTP response when the message asks for
//! `return_route: all`, or the wallet's WebSocket, which is also kept for
//! messages did-com-o-tron sends on its own (e.g. `sign-request` later).

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Result};
use didcomm::Message;
use serde::Serialize;
use serde_json::{json, Value};
use tokio::sync::{broadcast, mpsc};

use crate::{
    envelope,
    keys::KeyPair,
    oob::{Invitation, INVITATION_TYPE},
    peer, proof,
    resolver::{Resolver, SecretStore},
    signoff,
    web::WebDid,
};

pub const TRUST_PING: &str = "https://didcomm.org/trust-ping/2.0/ping";
pub const TRUST_PING_RESPONSE: &str = "https://didcomm.org/trust-ping/2.0/ping-response";
pub const PROBLEM_REPORT: &str = "https://didcomm.org/report-problem/2.0/problem-report";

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

/// How a packed message arrived, and so where a reply goes.
pub enum Transport {
    Http,
    WebSocket(mpsc::UnboundedSender<String>),
}

struct Connection {
    info: ConnectionInfo,
    outbound: Option<mpsc::UnboundedSender<String>>,
    created: Instant,
    inbox: mpsc::UnboundedSender<Inbound>,
    /// Taken once by the session's handler ([`Agent::take_inbox`]).
    inbox_rx: Option<mpsc::UnboundedReceiver<Inbound>>,
}

pub struct Agent {
    origin: String,
    web: WebDid,
    resolver: Resolver,
    secrets: SecretStore,
    /// Keyed by our pairwise DID.
    connections: Mutex<HashMap<String, Connection>>,
    events: broadcast::Sender<AgentEvent>,
}

impl Agent {
    /// `origin`: the public origin, e.g. `https://did-tron.cognitive-proof.com`.
    /// `service_keys`: the did:web keys.
    pub fn new(origin: &str, service_keys: KeyPair) -> Self {
        let origin = origin.trim_end_matches('/').to_string();
        let endpoints = endpoints_for(&origin);
        let web = WebDid::new(&origin, service_keys, endpoints);
        let resolver = Resolver::default();
        let secrets = SecretStore::default();
        resolver.register(web.doc());
        secrets.insert(web.keys.secrets(&web.x25519_kid(), &web.ed25519_kid()));
        let (events, _) = broadcast::channel(256);
        Self { origin, web, resolver, secrets, connections: Mutex::default(), events }
    }

    pub fn web_did(&self) -> &WebDid {
        &self.web
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AgentEvent> {
        self.events.subscribe()
    }

    /// Creates an OOB 2.0 invitation for `session` from a fresh did:peer:2.
    /// Returns the invitation and its URL (`<origin>/oob?_oob=…`).
    pub fn create_invitation(&self, session: &str) -> (Invitation, String) {
        self.create_invitation_for(session, GOAL_SIGNOFF, "Sign off on an image with did-com-o-tron")
    }

    /// As [`Agent::create_invitation`], with the invitation's `goal_code`
    /// and human-readable `goal`.
    pub fn create_invitation_for(&self, session: &str, goal_code: &str, goal: &str) -> (Invitation, String) {
        let keys = KeyPair::generate();
        let our_did = peer::create(&keys, &endpoints_for(&self.origin));
        let (x_kid, ed_kid) = peer::kids(&our_did);
        self.secrets.insert(keys.secrets(&x_kid, &ed_kid));

        let invitation = Invitation {
            type_: INVITATION_TYPE.into(),
            id: uuid::Uuid::new_v4().to_string(),
            from: our_did.clone(),
            body: json!({
                "goal_code": goal_code,
                "goal": goal,
                "accept": ["didcomm/v2"],
            }),
        };
        let url = invitation.to_url(&format!("{}/oob", self.origin));

        let mut connections = self.connections.lock().unwrap();
        // One live invitation per session: drop any earlier one.
        let stale: Vec<String> = connections.iter().filter(|(_, c)| c.info.session == session).map(|(d, _)| d.clone()).collect();
        for did in stale {
            connections.remove(&did);
            self.secrets.remove_did(&did);
        }
        let (inbox, inbox_rx) = mpsc::unbounded_channel();
        connections.insert(
            our_did.clone(),
            Connection {
                inbox,
                inbox_rx: Some(inbox_rx),
                info: ConnectionInfo {
                    session: session.to_string(),
                    invitation_id: invitation.id.clone(),
                    our_did,
                    their_did: None,
                    state: ConnectionState::Invited,
                    websocket: false,
                },
                outbound: None,
                created: Instant::now(),
            },
        );
        (invitation, url)
    }

    /// The session's current connection, if an invitation exists.
    pub fn connection(&self, session: &str) -> Option<ConnectionInfo> {
        let connections = self.connections.lock().unwrap();
        connections.values().filter(|c| c.info.session == session).max_by_key(|c| c.created).map(|c| {
            let mut info = c.info.clone();
            info.websocket = c.outbound.as_ref().is_some_and(|tx| !tx.is_closed());
            info
        })
    }

    /// The connection whose pairwise DID (ours) is `our_did`.
    pub fn connection_by_did(&self, our_did: &str) -> Option<ConnectionInfo> {
        let connections = self.connections.lock().unwrap();
        connections.get(our_did).map(|c| {
            let mut info = c.info.clone();
            info.websocket = c.outbound.as_ref().is_some_and(|tx| !tx.is_closed());
            info
        })
    }

    /// The receiving end for protocol messages on the connection `our_did`
    /// (CAWG Sign-off messages and problem reports). Only the first caller
    /// gets it. It closes when the connection is dropped (new invitation or
    /// session expiry).
    pub fn take_inbox(&self, our_did: &str) -> Option<mpsc::UnboundedReceiver<Inbound>> {
        self.connections.lock().unwrap().get_mut(our_did)?.inbox_rx.take()
    }

    /// Reports sign-off progress to the session's listeners (SSE).
    pub fn notify(&self, session: &str, status: &str, detail: Option<String>) {
        self.emit(session, EventKind::Signoff { status: status.to_string(), detail });
    }

    /// Forgets a session's connections and keys.
    pub fn remove_session(&self, session: &str) {
        let mut connections = self.connections.lock().unwrap();
        let dids: Vec<String> = connections.iter().filter(|(_, c)| c.info.session == session).map(|(d, _)| d.clone()).collect();
        for did in dids {
            connections.remove(&did);
            self.secrets.remove_did(&did);
        }
    }

    /// Handles one inbound packed message. Returns a packed reply when it
    /// should go back in the HTTP response (`return_route: all`); replies on
    /// a WebSocket are sent on the socket.
    pub async fn receive(&self, packed: &str, transport: Transport) -> Result<Option<String>> {
        let received = envelope::unpack(packed, &self.resolver, &self.secrets).await?;
        let (msg, from, our_did) = (received.message, received.from, received.to);
        // A `proof` attachment: a did:key signature over the message.
        let proof = proof::verify(&msg, &from);

        let (session, inbox) = {
            let mut connections = self.connections.lock().unwrap();
            let conn = connections.get_mut(&our_did).ok_or_else(|| anyhow!("no connection for {our_did}"))?;
            match &conn.info.their_did {
                None => {
                    conn.info.their_did = Some(from.clone());
                    conn.info.state = ConnectionState::Connected;
                    self.emit(&conn.info.session, EventKind::Connected { their_did: from.clone() });
                }
                Some(their) if *their != from => bail!("message from {from}, but this connection belongs to {their}"),
                Some(_) => {}
            }
            if let Transport::WebSocket(tx) = &transport {
                conn.outbound = Some(tx.clone());
            }
            (conn.info.session.clone(), conn.inbox.clone())
        };

        let reply = match msg.type_.as_str() {
            TRUST_PING => {
                self.emit(&session, EventKind::TrustPing { their_did: from.clone() });
                (msg.body.get("response_requested") != Some(&Value::Bool(false)))
                    .then(|| Message::build(new_id(), TRUST_PING_RESPONSE.into(), json!({})).thid(msg.id.clone()))
            }
            TRUST_PING_RESPONSE => None,
            PROBLEM_REPORT => {
                tracing::warn!(session, "problem report from {from}: {}", msg.body);
                let _ = inbox.send(Inbound { message: msg.clone(), signed_by: None });
                None
            }
            t if signoff::is_signoff(t) => {
                self.emit(&session, EventKind::Message { message_type: t.to_string(), their_did: from.clone() });
                match proof {
                    Err(e) => Some(problem_report(&msg, signoff::problem::KEY_BINDING, &format!("proof: {e:#}"))),
                    Ok(signed_by) => {
                        if inbox.send(Inbound { message: msg.clone(), signed_by }).is_err() {
                            Some(problem_report(&msg, "e.p.msg.cawg-signoff.no-exchange", "no sign-off exchange is waiting on this connection"))
                        } else {
                            None
                        }
                    }
                }
            }
            other => {
                self.emit(&session, EventKind::Message { message_type: other.to_string(), their_did: from.clone() });
                Some(problem_report(&msg, "e.p.msg.unsupported", &format!("message type {other} is not supported")))
            }
        };
        let Some(reply) = reply else { return Ok(None) };
        let reply = reply.from(our_did.clone()).to(from.clone()).created_time(now()).finalize();
        let packed = envelope::pack(&reply, &from, &our_did, &self.resolver, &self.secrets).await?;

        match transport {
            Transport::WebSocket(tx) => {
                tx.send(packed).map_err(|_| anyhow!("WebSocket closed"))?;
                Ok(None)
            }
            Transport::Http if return_route_all(&msg) => Ok(Some(packed)),
            Transport::Http => {
                // No return route: use the wallet's socket if it holds one.
                if !self.push(&our_did, packed) {
                    tracing::warn!(session, "reply to {from} dropped: no return route or WebSocket");
                }
                Ok(None)
            }
        }
    }

    /// Sends a message to the session's wallet over its WebSocket.
    pub async fn send(&self, session: &str, type_: &str, body: Value, thid: Option<&str>) -> Result<()> {
        let info = self.connection(session).ok_or_else(|| anyhow!("no connection for session"))?;
        let their = info.their_did.ok_or_else(|| anyhow!("the wallet has not connected yet"))?;
        let mut builder = Message::build(new_id(), type_.into(), body).from(info.our_did.clone()).to(their.clone()).created_time(now());
        if let Some(thid) = thid {
            builder = builder.thid(thid.into());
        }
        let packed = envelope::pack(&builder.finalize(), &their, &info.our_did, &self.resolver, &self.secrets).await?;
        if !self.push(&info.our_did, packed) {
            bail!("the wallet has no open WebSocket");
        }
        Ok(())
    }

    /// Sends `msg` on the connection `our_did` over the wallet's WebSocket,
    /// filling in `from`, `to` and `created_time`. Returns the message id.
    pub async fn send_on(&self, our_did: &str, mut msg: Message) -> Result<String> {
        let info = self.connection_by_did(our_did).ok_or_else(|| anyhow!("the connection is gone"))?;
        let their = info.their_did.ok_or_else(|| anyhow!("the wallet has not connected yet"))?;
        msg.from = Some(our_did.to_string());
        msg.to = Some(vec![their.clone()]);
        msg.created_time = Some(now());
        let packed = envelope::pack(&msg, &their, our_did, &self.resolver, &self.secrets).await?;
        if !self.push(our_did, packed) {
            bail!("the wallet has no open WebSocket");
        }
        Ok(msg.id)
    }

    fn push(&self, our_did: &str, packed: String) -> bool {
        let connections = self.connections.lock().unwrap();
        connections.get(our_did).and_then(|c| c.outbound.as_ref()).is_some_and(|tx| tx.send(packed).is_ok())
    }

    fn emit(&self, session: &str, kind: EventKind) {
        let _ = self.events.send(AgentEvent { session: session.to_string(), kind });
    }
}

/// HTTP and WebSocket endpoints on `origin`.
pub fn endpoints_for(origin: &str) -> Vec<String> {
    let ws = if let Some(rest) = origin.strip_prefix("https://") {
        format!("wss://{rest}/didcomm/ws")
    } else if let Some(rest) = origin.strip_prefix("http://") {
        format!("ws://{rest}/didcomm/ws")
    } else {
        format!("{origin}/didcomm/ws")
    };
    vec![format!("{origin}/didcomm"), ws]
}

fn return_route_all(msg: &Message) -> bool {
    msg.extra_headers.get("return_route").and_then(Value::as_str) == Some("all")
}

fn problem_report(msg: &Message, code: &str, comment: &str) -> didcomm::MessageBuilder {
    Message::build(new_id(), PROBLEM_REPORT.into(), json!({ "code": code, "comment": comment }))
        .pthid(msg.thid.clone().unwrap_or_else(|| msg.id.clone()))
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default()
}
