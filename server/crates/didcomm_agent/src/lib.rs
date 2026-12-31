//! did-com-o-tron's side of DIDComm v2, on the `owt-agent` framework (Open
//! Wallet Tauri's), which does envelopes, DIDs, connections and transports.
//!
//! - [`agent`]: sign-off sessions, each on a connection of its own
//! - [`keys`]: the service's keys, and did:key helpers
//! - [`signoff`], [`proof`]: CAWG Sign-off 1.0 messages
//! - [`principal`]: who a certificate stands for
//! - [`status`]: the DID that signs the status lists, and reading one
//! - [`client`], [`signoff_wallet`]: a minimal wallet for tests and `test-agent`

pub mod agent;
pub mod client;
pub mod keys;
pub mod principal;
pub mod proof;
pub mod signoff;
pub mod signoff_wallet;
pub mod status;

pub use agent::{Agent, AgentEvent, ConnectionInfo, ConnectionState, EventKind, Inbound};
pub use keys::KeyPair;
pub use owt_agent::{web::Web, Channel};
pub use owt_didcomm::{Attachment, DidDoc, Message};
