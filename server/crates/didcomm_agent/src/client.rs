//! A minimal DIDComm v2 wallet, for tests and the `test-agent` binary.
//! It accepts an OOB invitation and talks to the inviter over HTTP (with
//! `return_route: all`) or a WebSocket.

use anyhow::{anyhow, bail, Context as _, Result};
use didcomm::Message;
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::{tungstenite::Message as WsMessage, MaybeTlsStream, WebSocketStream};

use crate::{
    agent::{new_id, now, TRUST_PING},
    envelope::{self, MEDIA_TYPE_ENCRYPTED},
    keys::KeyPair,
    oob::Invitation,
    peer,
    resolver::{Resolver, SecretStore},
};

/// A wallet identity: a did:peer:2 with no service endpoint (it only
/// receives on return routes and its own WebSocket).
#[derive(Clone)]
pub struct WalletClient {
    did: String,
    resolver: Resolver,
    secrets: SecretStore,
    http: reqwest::Client,
}

/// An accepted invitation.
#[derive(Debug, Clone)]
pub struct Inviter {
    pub invitation: Invitation,
    pub did: String,
    pub http_endpoint: Option<String>,
    pub ws_endpoint: Option<String>,
}

impl Default for WalletClient {
    fn default() -> Self {
        Self::new()
    }
}

impl WalletClient {
    pub fn new() -> Self {
        let keys = KeyPair::generate();
        let did = peer::create(&keys, &[]);
        let (x_kid, ed_kid) = peer::kids(&did);
        let secrets = SecretStore::default();
        secrets.insert(keys.secrets(&x_kid, &ed_kid));
        Self { did, resolver: Resolver::default(), secrets, http: reqwest::Client::new() }
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    /// Parses an invitation URL and resolves the inviter's endpoints.
    pub fn accept(&self, invitation_url: &str) -> Result<Inviter> {
        let invitation = Invitation::from_url(invitation_url)?;
        let doc = peer::resolve(&invitation.from).context("inviter DID")?;
        let endpoints = peer::endpoints(&doc);
        let http_endpoint = endpoints.iter().find(|e| e.starts_with("http")).cloned();
        let ws_endpoint = endpoints.iter().find(|e| e.starts_with("ws")).cloned();
        Ok(Inviter { did: invitation.from.clone(), invitation, http_endpoint, ws_endpoint })
    }

    /// Builds a message from this wallet to the inviter. The first message
    /// of a connection carries the invitation id as `pthid`.
    pub fn message(&self, inviter: &Inviter, type_: &str, body: Value) -> Message {
        Message::build(new_id(), type_.into(), body)
            .from(self.did.clone())
            .to(inviter.did.clone())
            .pthid(inviter.invitation.id.clone())
            .created_time(now())
            .finalize()
    }

    pub async fn pack(&self, msg: &Message, to: &str) -> Result<String> {
        envelope::pack(msg, to, &self.did, &self.resolver, &self.secrets).await
    }

    pub async fn unpack(&self, packed: &str) -> Result<Message> {
        Ok(envelope::unpack(packed, &self.resolver, &self.secrets).await?.message)
    }

    /// Sends `msg` over HTTP with `return_route: all` and returns the reply,
    /// if any.
    pub async fn send_http(&self, inviter: &Inviter, mut msg: Message) -> Result<Option<Message>> {
        let endpoint = inviter.http_endpoint.as_deref().ok_or_else(|| anyhow!("inviter has no HTTP endpoint"))?;
        msg.extra_headers.insert("return_route".into(), json!("all"));
        let packed = self.pack(&msg, &inviter.did).await?;
        let res = self.http.post(endpoint).header("content-type", MEDIA_TYPE_ENCRYPTED).body(packed).send().await?;
        let status = res.status();
        let body = res.text().await?;
        if !status.is_success() {
            bail!("{endpoint} answered {status}: {body}");
        }
        if body.trim().is_empty() {
            return Ok(None);
        }
        Ok(Some(self.unpack(&body).await?))
    }

    /// Sends a trust ping over HTTP and returns the ping-response.
    pub async fn ping_http(&self, inviter: &Inviter) -> Result<Message> {
        let ping = self.message(inviter, TRUST_PING, json!({ "response_requested": true }));
        self.send_http(inviter, ping).await?.ok_or_else(|| anyhow!("no ping-response"))
    }

    /// Opens a WebSocket to the inviter.
    pub async fn connect_ws(&self, inviter: &Inviter) -> Result<WsSession> {
        let endpoint = inviter.ws_endpoint.as_deref().ok_or_else(|| anyhow!("inviter has no WebSocket endpoint"))?;
        // Other dependencies compile in both of rustls's crypto providers, so it can't choose one by
        // itself and wss:// would panic. Install ring unless the process already chose a provider.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (stream, _) = tokio_tungstenite::connect_async(endpoint).await.with_context(|| format!("connect {endpoint}"))?;
        Ok(WsSession { client: self.clone(), inviter: inviter.clone(), stream })
    }
}

/// A WebSocket connection to the inviter.
pub struct WsSession {
    client: WalletClient,
    inviter: Inviter,
    stream: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
}

impl WsSession {
    /// Sends `msg` to the inviter (filling in `from` and `to` if unset).
    pub async fn send(&mut self, msg: &Message) -> Result<()> {
        let msg = self.address(msg);
        let packed = self.client.pack(&msg, &self.inviter.did).await?;
        self.stream.send(WsMessage::text(packed)).await?;
        Ok(())
    }

    /// As [`WsSession::send`], with a [`crate::proof`] by `key` (a did:key
    /// signature over the message, for `consent`, `grant` and `revoke`).
    pub async fn send_with_proof(&mut self, msg: &Message, key: &SigningKey) -> Result<()> {
        let mut msg = self.address(msg);
        crate::proof::attach(&mut msg, key)?;
        let packed = self.client.pack(&msg, &self.inviter.did).await?;
        self.stream.send(WsMessage::text(packed)).await?;
        Ok(())
    }

    fn address(&self, msg: &Message) -> Message {
        let mut msg = msg.clone();
        msg.from.get_or_insert_with(|| self.client.did.clone());
        msg.to.get_or_insert_with(|| vec![self.inviter.did.clone()]);
        msg
    }

    /// Waits for the next DIDComm message from the inviter.
    pub async fn recv(&mut self) -> Result<Message> {
        while let Some(frame) = self.stream.next().await {
            match frame? {
                WsMessage::Text(text) => return self.client.unpack(text.as_str()).await,
                WsMessage::Binary(bytes) => return self.client.unpack(std::str::from_utf8(&bytes)?).await,
                WsMessage::Close(_) => break,
                _ => {}
            }
        }
        bail!("WebSocket closed")
    }

    /// Sends a trust ping and waits for the ping-response.
    pub async fn ping(&mut self) -> Result<Message> {
        let ping = self.client.message(&self.inviter, TRUST_PING, json!({ "response_requested": true }));
        self.send(&ping).await?;
        self.recv().await
    }

    pub fn client(&self) -> &WalletClient {
        &self.client
    }

    pub fn inviter(&self) -> &Inviter {
        &self.inviter
    }
}
