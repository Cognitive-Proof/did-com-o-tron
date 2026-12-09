//! did-com-o-tron's DIDComm v2 agent (milestone 3).
//!
//! - [`peer`]: did:peer:2 create/resolve (pairwise connection DIDs)
//! - [`web`]: did-com-o-tron's did:web document
//! - [`oob`]: Out-of-Band 2.0 invitations
//! - [`agent`]: connections, Trust Ping 2.0, replies, server push
//! - [`client`]: a minimal wallet for tests and `test-agent`
//!
//! Built on the `didcomm` crate (DIF/SICPA reference implementation).
//! Only authcrypt messages are accepted.

pub mod agent;
pub mod client;
pub mod envelope;
pub mod keys;
pub mod oob;
pub mod peer;
pub mod peer4;
pub mod proof;
pub mod resolver;
pub mod signoff;
pub mod signoff_wallet;
pub mod web;

pub use agent::{Agent, AgentEvent, ConnectionInfo, ConnectionState, EventKind, Inbound, Transport};
pub use keys::KeyPair;
