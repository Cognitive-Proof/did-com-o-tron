//! A minimal DIDComm v2 wallet, for tests and the `test-agent` binary.
//! It accepts an OOB invitation and talks to the inviter over HTTP (with
//! `return_route: all`) or a WebSocket.

use std::sync::Arc;

use anyhow::{anyhow, bail, Context as _, Result};
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use owt_agent::{protocols::trust_ping, OutOfBandInvitation};
use owt_didcomm::{
    did::{peer::create_peer2, resolve_local},
    pack_authcrypt, unpack, Ed25519KeyPair, LocalResolver, Message, SecretsResolver, X25519KeyPair, DIDCOMM_ENCRYPTED_MEDIA_TYPE,
};
use serde_json::Value;
use tokio_tungstenite::{tungstenite::Message as WsMessage, MaybeTlsStream, WebSocketStream};

/// A wallet identity: a did:peer:2 with no service endpoint (it only
/// receives on return routes and its own WebSocket).
#[derive(Clone)]
pub struct WalletClient {
    did: String,
    key: Arc<X25519KeyPair>,
    http: reqwest::Client,
}

/// An accepted invitation.
#[derive(Debug, Clone)]
pub struct Inviter {
    pub invitation: OutOfBandInvitation,
    pub did: String,
    pub http_endpoint: Option<String>,
    pub ws_endpoint: Option<String>,
}

impl Default for WalletClient {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretsResolver for WalletClient {
    fn key_agreement_secret(&self, kid: &str) -> Option<X25519KeyPair> {
        (kid == self.kid()).then(|| (*self.key).clone())
    }
}

impl WalletClient {
    pub fn new() -> Self {
        let key = X25519KeyPair::generate();
        let did = create_peer2(&Ed25519KeyPair::generate().public(), &key.public(), &[]);
        Self { did, key: Arc::new(key), http: reqwest::Client::new() }
    }

    pub fn did(&self) -> &str {
        &self.did
    }

    /// The key-agreement key's id: did:peer:2 numbers its keys.
    fn kid(&self) -> String {
        format!("{}#key-1", self.did)
    }

    /// Parses an invitation URL and resolves the inviter's endpoints.
    pub fn accept(&self, invitation_url: &str) -> Result<Inviter> {
        let invitation = OutOfBandInvitation::parse(invitation_url)?;
        let doc = resolve_local(&invitation.from).context("inviter DID")?;
        let endpoint = |scheme: &str| doc.didcomm_v2_services().iter().map(|s| s.uri.clone()).find(|uri| uri.starts_with(scheme));
        Ok(Inviter { did: invitation.from.clone(), http_endpoint: endpoint("http"), ws_endpoint: endpoint("ws"), invitation })
    }

    /// Builds a message from this wallet to the inviter. The first message
    /// of a connection carries the invitation id as `pthid`.
    pub fn message(&self, inviter: &Inviter, type_: &str, body: Value) -> Message {
        self.address(Message::new(type_, body), inviter)
    }

    fn address(&self, message: Message, inviter: &Inviter) -> Message {
        let mut message = message.pthid(inviter.invitation.id.clone());
        message.from = Some(self.did.clone());
        message.to = Some(vec![inviter.did.clone()]);
        message
    }

    pub fn pack(&self, msg: &Message, to: &str) -> Result<String> {
        Ok(pack_authcrypt(msg, &self.kid(), &self.key, &resolve_local(to)?)?.to_string())
    }

    pub fn unpack(&self, packed: &str) -> Result<Message> {
        let unpacked = unpack(packed.as_bytes(), &LocalResolver, self)?;
        if !unpacked.metadata.authenticated {
            bail!("only authcrypt messages are accepted");
        }
        Ok(unpacked.message)
    }

    /// Sends `msg` over HTTP with `return_route: all` and returns the reply,
    /// if any.
    pub async fn send_http(&self, inviter: &Inviter, mut msg: Message) -> Result<Option<Message>> {
        let endpoint = inviter.http_endpoint.as_deref().ok_or_else(|| anyhow!("inviter has no HTTP endpoint"))?;
        msg.return_route = Some("all".into());
        let packed = self.pack(&msg, &inviter.did)?;
        let res = self.http.post(endpoint).header("content-type", DIDCOMM_ENCRYPTED_MEDIA_TYPE).body(packed).send().await?;
        let status = res.status();
        let body = res.text().await?;
        if !status.is_success() {
            bail!("{endpoint} answered {status}: {body}");
        }
        if body.trim().is_empty() {
            return Ok(None);
        }
        Ok(Some(self.unpack(&body)?))
    }

    /// Sends a trust ping over HTTP and returns the ping-response.
    pub async fn ping_http(&self, inviter: &Inviter) -> Result<Message> {
        let ping = self.address(trust_ping(true), inviter);
        self.send_http(inviter, ping).await?.ok_or_else(|| anyhow!("no ping-response"))
    }

    /// Opens a WebSocket to the inviter.
    pub async fn connect_ws(&self, inviter: &Inviter) -> Result<WsSession> {
        let endpoint = inviter.ws_endpoint.as_deref().ok_or_else(|| anyhow!("inviter has no WebSocket endpoint"))?;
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
        let packed = self.client.pack(&msg, &self.inviter.did)?;
        self.stream.send(WsMessage::text(packed)).await?;
        Ok(())
    }

    /// As [`WsSession::send`], with a [`crate::proof`] by `key` (a did:key
    /// signature over the message, for `consent`, `grant` and `revoke`).
    pub async fn send_with_proof(&mut self, msg: &Message, key: &SigningKey) -> Result<()> {
        let mut msg = self.address(msg);
        crate::proof::attach(&mut msg, key)?;
        self.send(&msg).await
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
                WsMessage::Text(text) => return self.client.unpack(text.as_str()),
                WsMessage::Binary(bytes) => return self.client.unpack(std::str::from_utf8(&bytes)?),
                WsMessage::Close(_) => break,
                _ => {}
            }
        }
        bail!("WebSocket closed")
    }

    /// Sends a trust ping and waits for the ping-response.
    pub async fn ping(&mut self) -> Result<Message> {
        let ping = self.client.address(trust_ping(true), &self.inviter);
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
