//! Wallet-held signing keys for CAWG identity assertions.
//!
//! Ported from consent-a-tron's `WalletSigner`: c2pa-rs asks the credential
//! holder's [`RawSigner`] for a signature partway through building the
//! manifest. [`WalletRawSigner`] passes the bytes to a [`Wallet`] and waits
//! for its signature. The `Wallet` is a stub with a local key (milestone 2)
//! or a DIDComm connection that sends `sign-request` (milestone 4).

use std::sync::Arc;

use anyhow::{anyhow, Result};
use c2pa::{RawSigner, RawSignerError, SigningAlg};
use ed25519_dalek::{pkcs8::DecodePrivateKey, Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};

use crate::sig_structure;

/// Something that can produce an Ed25519 signature for a CAWG identity
/// assertion, on behalf of a wallet. Implementations may block (e.g. while a
/// person decides); they must enforce their own timeout.
pub trait Wallet: Send + Sync {
    /// The wallet's certificate chain (DER, leaf first). For DIDComm this
    /// comes from the `consent` message.
    fn cert_chain(&self) -> &[Vec<u8>];

    /// Signs `to_be_signed` (a COSE `Sig_structure`) and returns the raw
    /// 64-byte Ed25519 signature.
    fn sign(&self, to_be_signed: &[u8]) -> Result<Vec<u8>>;
}

/// A c2pa [`RawSigner`] whose private key lives in a [`Wallet`].
///
/// It never trusts the wallet's answer blindly: the signature must be 64
/// bytes and verify against the certificate's key before it goes into the
/// manifest.
pub struct WalletRawSigner {
    wallet: Arc<dyn Wallet>,
    leaf_key: VerifyingKey,
}

impl WalletRawSigner {
    /// `leaf_key` is the Ed25519 key from the wallet's verified leaf
    /// certificate ([`crate::x509::verify_chain`]).
    pub fn new(wallet: Arc<dyn Wallet>, leaf_key: [u8; 32]) -> Result<Self> {
        let leaf_key = VerifyingKey::from_bytes(&leaf_key).map_err(|e| anyhow!("leaf key: {e}"))?;
        Ok(Self { wallet, leaf_key })
    }
}

impl RawSigner for WalletRawSigner {
    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, RawSignerError> {
        let signature = self.wallet.sign(data).map_err(|e| RawSignerError::InternalError(format!("wallet did not sign: {e:#}")))?;
        let signature: [u8; 64] = signature
            .as_slice()
            .try_into()
            .map_err(|_| RawSignerError::InternalError("the wallet returned a malformed signature".into()))?;
        self.leaf_key
            .verify(data, &Signature::from_bytes(&signature))
            .map_err(|_| RawSignerError::InternalError("the wallet's signature does not match its certificate".into()))?;
        Ok(signature.to_vec())
    }

    fn alg(&self) -> SigningAlg {
        SigningAlg::Ed25519
    }

    fn max_signature_size(&self) -> usize {
        64
    }
}

/// A test wallet with a local Ed25519 key, standing in for a person's
/// wallet until DIDComm exists. It runs the same checks a real wallet must
/// run before signing ([`sig_structure::check`]).
pub struct StubWallet {
    key: SigningKey,
    chain: Vec<Vec<u8>>,
    /// Assertion labels the wallet was told it would sign over.
    announced: Vec<String>,
    /// Roles the wallet was told it would sign with; `None` skips the check.
    roles: Option<Vec<String>>,
}

impl StubWallet {
    pub fn new(key_pem: &str, chain: Vec<Vec<u8>>, announced: Vec<String>) -> Result<Self> {
        let key = SigningKey::from_pkcs8_pem(key_pem).map_err(|e| anyhow!("wallet key: {e}"))?;
        Ok(Self { key, chain, announced, roles: None })
    }

    /// Also checks `signer_payload.role` against `roles`.
    pub fn with_roles(mut self, roles: Vec<String>) -> Self {
        self.roles = Some(roles);
        self
    }
}

impl Wallet for StubWallet {
    fn cert_chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    fn sign(&self, to_be_signed: &[u8]) -> Result<Vec<u8>> {
        let info = sig_structure::decode(to_be_signed)?;
        sig_structure::check(&info, &self.announced, self.roles.as_deref(), &self.chain)?;
        Ok(self.key.sign(to_be_signed).to_bytes().to_vec())
    }
}
