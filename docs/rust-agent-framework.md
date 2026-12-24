# Rust agent framework: plan

Status: **Phases 0 to 5 done**, December 2026, but for what is listed under Phase 5. Phases 0 to 3 are on branches named `agent-framework` in the four
repositories; Open Wallet Tauri's is tagged `v0.1.0`. Phase 4 is on Open Wallet Tauri's branch
`verifier`, and Phase 5 on its branch `issuer`.

- Phase 0: CI passes on GitHub.
- Phase 1: `KeyManager` (3.3) was not built. Nothing needs it before the issuer (Phase 5); DIDComm keys stay in the
  records of our DIDs.
- Phase 2, the decision point: did-com-o-tron did get simpler. The modules that the framework replaces went from 1,283
  lines to 587, and the `didcomm` crate and its old cryptography are gone. The cross-tests against that crate live on in
  `owt-didcomm`.
- Phase 3: both pass their tests without the `didcomm` crate, and old and new versions work with each other. The CA is
  on `owt-agent`; the mediator uses only `owt-didcomm` and keeps its MongoDB store and its DID. `src/` got 1,137 lines
  shorter in the CA and 789 in the mediator. `owt-didcomm` gained `Identity` (a DID with its keys, for a party that
  needs no agent) and `route_to`; `owt-agent` gained `end_invitation`. The projects depend on
  Open Wallet Tauri's tag `v0.1.0`.
- Phase 4: `owt-verifier`. Credo and our own wallet present to it over DIDComm (SD-JWT VC, JSON-LD) and OpenID4VP
  (SD-JWT VC, mdoc). Trust is a configured list of issuers (DIDs and certificates); it does not ask trust registries,
  and no service uses it yet.
- Phase 5: `owt-issuer`, with ES256 and EdDSA. Credo and our own wallet accept, and Credo verifies, SD-JWT VCs and
  JSON-LD credentials over DIDComm, and those and mdocs over OpenID4VCI (with a transaction code, and after signing in).
  - Credo refuses SD-JWT VCs and mdocs once they are revoked. It can't do so for the others: it has no support for the
    status of JSON-LD credentials, and doesn't check that of a `vc+jwt`. Our own code covers those in the tests.
  - Credo takes no `vc+jwt` over OpenID4VCI, so those are issued directly, and Credo verified one.
  - Over OpenID4VCI it also issues in batches, defers, refreshes tokens for wallets that wait, and encrypts, all tested with
    Credo. Our own wallet does them too, tested with
    our issuer and Credo's: it asks for up to 10 copies of a credential and shows each verifier another, waits for deferred
    credentials (also when it was closed in between), and encrypts whenever the issuer can. Nothing renews credentials.
  - Not built: Google Cloud KMS, and publishing status lists to Cloud Storage. `KeyManager` and `ListPublisher` are the
    places for them; only local keys, and lists served by the service itself, exist.
  - `KeyManager` is in `owt-issuer` and only signs, unlike in 3.3: nothing else needs it yet.
  - No service uses it yet. Whether the issuer service will be in Rust (section 7, question 3) is still open.

## Purpose

Get the parts of [Credo](https://github.com/digital-credential-frameworks/credo-ts) we use into Rust, by turning the
[Open Wallet Tauri](https://github.com/Cognitive-Proof/didcomm-tauri-wallet) crates (`owt-*`) into a framework that
servers can use as well as the wallet. This is not a port of credo-ts: we follow the published specs and use Credo as
the peer to test against.

**Done means:**

1. The wallet, did-com-o-tron, ca-example-cawg and didcomm-mediator share one DIDComm implementation.
2. A Rust service can request and verify a presentation, and issue a credential, over DIDComm and OpenID4VC, with
   Credo on the other side in the tests.
3. The wallet still opens existing wallet files and backups.

**Not included:** DIDComm v1 and AIP, AnonCreds, a TypeScript-compatible API, and replacing Credo in Bifold or
`credo-cawg`. The Credo scripts in `interop/credo` stay in TypeScript, because they are the independent check.

## 1. Where we start

### Four DIDComm layers

| Project | DIDComm layer | Lines |
|---|---|---|
| Open Wallet Tauri | `owt-didcomm`, our own implementation | 2,318 |
| did-com-o-tron | `didcomm_agent`, on the `didcomm` crate | about 1,100, without sign-off and the test wallet |
| ca-example-cawg | `src/didcomm`, on the `didcomm` crate | 1,962 |
| didcomm-mediator | `src/didcomm`, on the `didcomm` crate | 874 |

The last three each carry their own `envelope`, `keys`, `oob`, `peer`, `peer4` and `resolver`; in the CA and the
mediator, `oob`, `peer` and `peer4` are identical copies. The `didcomm` crate's upstream repository was last pushed in
August 2024, and our local checkout has a December 2026 fix (a signed message's signer must be its `from`) that is not
there.

### What `owt-*` has and lacks

| Area | Today | Needed for servers |
|---|---|---|
| Envelopes, `from_prior`, forwarding | Yes | |
| did:peer:4 | Create and resolve | |
| did:peer:2 | Resolve only | Create (did-com-o-tron's invitations use it) |
| did:web | Lookups for trust registries, and for issuers on the `utopia-sd-credentials` branch | Resolve for messages and credentials; publish our own |
| Inbound HTTP | Always answers `202` with no body | Reply in the response (`return_route: all`) |
| Inbound WebSocket | None | Accept sockets, and push on them later |
| Storage | One `WalletData` struct in one encrypted file | Records in a database |
| Keys | Private keys in memory, passed as `&Ed25519KeyPair` | Also keys held in a KMS, which only sign |
| Protocols | A fixed `match` in `Agent::dispatch` | Services add their own |
| SD-JWT VC | Hold; `issue` and `verify_key_binding` exist, and only tests call them | Issuer and verifier flows; ES256 issuing |
| JSON-LD | Hold; `ldp::sign` and `verify_presentation` exist | Issuer and verifier flows |
| mdoc | Hold | Verify a device response, then issue |
| `vc+jwt` (VC-JOSE) | None | Needed by the [issuer service design](credential-issuer-service.md) |
| Status lists | Read | Write |

So much of the issuing and verifying cryptography is already there. What is missing is the protocol side: requests,
sessions, state and policy.

## 2. Target layout

The crates stay in the Open Wallet Tauri repository, so the wallet and the framework change together.

| Crate | Contents | I/O |
|---|---|---|
| `owt-didcomm` | Messages, envelopes, DIDs, keys (as now, plus did:peer:2 creation and did:web documents) | None |
| `owt-vc` | Credential formats: verify, present, issue; status lists: read and write | None |
| `owt-agent` | **The framework:** connections, routing, transports, protocol registry, storage and key traits, did:web resolving | Yes |
| `owt-holder` *(new)* | Wallet behaviour: holder exchanges, OpenID4VC wallet, mediation client, CAWG wallet side, vault, keychain, backup, the `owt` CLI | Yes |
| `owt-verifier` *(new)* | Verifier flows over DIDComm and OpenID4VP | Yes |
| `owt-issuer` *(new)* | Issuer flows over DIDComm and OpenID4VCI | Yes |

A server depends on `owt-agent` and what it needs. It never pulls in `keyring`, `argon2` or `rpassword`.
(`owt-wallet` is already the name of the desktop app's crate, hence `owt-holder`.)

## 3. Design decisions

### 3.1 Protocols register themselves

```rust
#[async_trait]
pub trait Protocol: Send + Sync {
    /// Message types handled, as protocol URI prefixes; also what Discover Features reports.
    fn protocols(&self) -> &[&str];
    async fn handle(&self, cx: &Context, message: Inbound) -> Result<Outcome>;
}

pub enum Outcome { Done, Reply(Message), NotMine }
```

- `Reply` goes back the way the message came: the HTTP response, the open socket, or a new send.
- `NotMine` lets several protocols look at a problem report. Today `dispatch` does this with ordered match arms for
  sign-off and enrollment.
- `Inbound` carries the message, the connection, and whether the sender was authenticated.
- `AgentEvent` splits: the framework keeps the connection and transport events, and each protocol crate has its own.

### 3.2 Storage is a trait over records

```rust
#[async_trait]
pub trait Storage: Send + Sync {
    async fn get(&self, kind: &str, id: &str) -> Result<Option<Record>>;
    async fn find(&self, kind: &str, tags: &Tags) -> Result<Vec<Record>>;
    /// All or nothing. Each write names the version it read; a stale one fails with `Conflict`.
    async fn commit(&self, writes: Vec<Write>) -> Result<()>;
}
```

- A record is JSON with searchable tags and a version. Typed wrappers sit on top.
- **First implementations:** in memory; the wallet's encrypted file; PostgreSQL, which the issuer service design uses.
  Add MongoDB when the mediator moves.
- The wallet's file format does not change. Its implementation still loads and seals the whole `WalletData`.
- **This is the most invasive change.** `owt-agent` takes the store lock in about 100 places and saves in about 50.
  Code that relies on holding one lock across a read and a write must become one `commit`.

### 3.3 Keys are handles

```rust
#[async_trait]
pub trait KeyManager: Send + Sync {
    async fn create(&self, kind: KeyKind) -> Result<KeyRef>;
    async fn public(&self, key: &KeyRef) -> Result<PublicKey>;
    async fn sign(&self, key: &KeyRef, input: &[u8]) -> Result<Vec<u8>>;
    async fn agree(&self, key: &KeyRef, peer: &PublicKey) -> Result<SharedSecret>;
}
```

- `owt-vc` stays synchronous and free of I/O by splitting signing in two: `prepare` returns the bytes to sign, and
  `finish(signature)` returns the credential. A KMS call goes in between.
- Local keys come first. Google Cloud KMS (P-256, sign only) comes with the issuer.
- DIDComm needs X25519 key agreement. Assume those keys stay local even when signing keys are in a KMS.

### 3.4 did:web without making the core async

`DidResolver::resolve` is synchronous, and `unpack` and every verifier take one. Keep it that way:

1. The core returns a distinct `Error::DidNotCached(did)` when it needs a DID it does not have.
2. `owt-agent` fetches that DID into a cache and calls the core again, a small fixed number of times.

Fetching happens because a stranger's message named a DID, so the fetcher must be strict: HTTPS only except on
loopback in development, no private or link-local addresses, no redirects to them, short timeouts, a size limit, and
a cache with an expiry. `web.rs` on the `utopia-sd-credentials` branch already does HTTPS only, no redirects, a timeout
and a size limit; address checks and the cache are to add.

### 3.5 Inbound transports return a reply

`Agent::receive(raw, channel)` returns an optional packed reply. `owt-agent` offers an axum router for HTTP and
WebSocket that a service can mount on its own server, as did-com-o-tron needs. Refused messages keep returning an
error status, as did-com-o-tron does now.

## 4. Phases

Each phase lands on its own and leaves every project working. Size is relative.

### Phase 0: a clean base (small)

- Commit and merge what is open in Open Wallet Tauri: the uncommitted trust registry work on `wallet-claim-images`,
  then `utopia-sd-credentials`, which is built on that branch and has a second checkout. Both change `agent.rs`,
  `credentials.rs`, `ld.rs` and `store.rs`, so splitting crates first would make them painful to merge.
- Keep one did:web fetcher: the uncommitted `trqp.rs` and the branch's `web.rs` each have one.
- Add CI: `cargo test`, clippy, and the interop tests with `OWT_REQUIRE_INTEROP=1`. None of the four repositories has a
  GitHub Actions workflow today.
- Save a wallet file and a backup made by the current version as test fixtures.

**Done when** `main` has everything, CI passes, and the fixtures open in a test.

### Phase 1: split the wallet from the framework (large)

1. Add the `Protocol` registry; move each protocol onto it with no change in behaviour.
2. Add `Storage` and `KeyManager`, with the encrypted file and local keys behind them.
3. Move wallet-only modules to `owt-holder`: `vault`, `backup`, `credentials`, `ld`, `oid4vci`, `oid4vp`, `mediation`,
   `status`, `trqp`, `cawg`, `signoff` and the CLI.

**Done when** all existing tests pass, the desktop app works, the Phase 0 fixtures open, and
`cargo tree -p owt-agent` shows no keychain or passphrase crates.

### Phase 2: make it work as a server, and move did-com-o-tron (medium)

1. `owt-didcomm`: create did:peer:2, build did:web documents.
2. `owt-agent`: did:web resolving with the rules in 3.4, inbound WebSocket, `return_route` replies, pushing on a
   socket the peer opened, and refusing anything that is not authcrypt where a service asks for that.
3. In did-com-o-tron, replace `agent`, `client`, `envelope`, `keys`, `oob`, `peer`, `peer4`, `resolver` and `web`.
   Keep `signoff` and `proof`, with sign-off as a registered `Protocol`. Drop the `didcomm` dependency.

First add tests that pack with one implementation and unpack with the other, in both directions. They catch
differences before any service switches.

**Done when** did-com-o-tron's tests and the Credo `signoff` and `delegation` scripts pass unchanged, and
Open Wallet Tauri's `signoff_interop` test passes against it.

### Phase 3: move the CA and the mediator (medium)

- **ca-example-cawg** first: it is closest to did-com-o-tron, and `cawg_interop` and the
  Credo `enroll` script already cover it.
- **didcomm-mediator** second: it needs to handle `forward` messages and MongoDB. It may use only `owt-didcomm` and
  keep its own store.

**Done when** both pass their tests without the `didcomm` crate.

### Phase 4: verifier (medium)

1. Present Proof 2.0 with DCQL for SD-JWT VC, then with Presentation Exchange for JSON-LD.
2. OpenID4VP: signed request objects, `direct_post` and `direct_post.jwt`, for SD-JWT VC and then mdoc.
3. One result type: what was disclosed, by which issuer, with status and trust reported separately. The service
   decides what to accept.

Nonces are single use, expire, and are tied to one session. Tests must include replayed, expired, wrong-audience,
altered and revoked presentations, not only valid ones.

**Done when** a Credo holder and our own wallet can both present to it over DIDComm and OpenID4VP.

### Phase 5: issuer (large)

1. ES256 issuing through `KeyManager`, then `vc+jwt`, which the issuer service design needs.
2. Status list writing: Token Status List and Bitstring Status List. Follow the allocation and publish rules in
   [credential-issuer-service.md](credential-issuer-service.md): shuffled indexes, and revocation that cannot be
   undone.
3. Issue Credential 2.0 for SD-JWT VC and JSON-LD.
4. OpenID4VCI: pre-authorized code with a transaction code, then authorization code; DPoP, nonces and proof checks.
5. mdoc issuing last. It needs document signer certificates.

**Done when** Credo and our own wallet accept, and Credo then verifies, a credential issued each way, and revoking it
makes Credo refuse it.

### Later, only when something needs it

did:webvh (there is a maintained Rust crate, `didwebvh-rs`), issuing with Data Integrity cryptosuites (`utopia-sd-credentials` holds and
presents `ecdsa-sd-2023`), multi-tenancy, and Swift,
Kotlin or JavaScript bindings.

## 5. Order and stopping points

```
0 ─▶ 1 ─▶ 2 ─▶ 3
          └──▶ 4 ─▶ 5
```

Phases 3 and 4 are independent of each other. **Phase 2 is the decision point:** if the framework does not make
did-com-o-tron simpler, stop there and keep the crates for the wallet. Stopping after Phase 3 still leaves one DIDComm
implementation where there were four.

## 6. Risks

| Risk | What we do about it |
|---|---|
| **Our own cryptography in production.** `owt-didcomm` builds JWE and ECDH-1PU itself, on RustCrypto primitives | RFC vectors and Credo interop (exist); cross-tests with the `didcomm` crate; fuzz the parsers; an outside review before it guards anything valuable |
| **Losing wallets** in the storage change | Format unchanged; fixtures from Phase 0; test every step on copies |
| **Lost updates** when the single lock goes | Versioned `commit`; tests that run conflicting exchanges at once |
| **Credo 0.8 is an alpha** and its behaviour changes | Keep the version pinned; upgrade on its own, never inside a feature change |
| **Building too much framework** | Nothing goes into `owt-agent` until two projects need it |
| **Both ends share a bug** once wallet and server use the same code | Credo stays in every interop suite |

## 7. Decisions needed

1. **Is replacing the `didcomm` crate right?** Recommended: yes. The alternative is to put the three services on one
   shared wrapper around it, which is less work but leaves two implementations.
2. **How do other repositories depend on the crates?** Recommended: a git dependency pinned to a tag. A sibling path,
   as for consent-a-tron, is simpler but ties every checkout together.
3. **Is Rust the language for the issuer service?** Its design does not say. If not, Phase 5 has no first user and
   should wait. The [status list service](status-list-service.md) is designed for Cloudflare Workers and is not
   affected by this plan.
4. **Keep the `owt-` names?** Recommended: yes for now. Rename once, if and when the crates are published.
