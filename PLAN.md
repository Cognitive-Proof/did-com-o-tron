# did-com-o-tron — Plan

A conforming C2PA signer (assets readable by `c2pa-rs`) that gets **CAWG identity assertions** and,
optionally, **CAWG consent assertions** (`cawg.consent`) signed by people's wallets over **DIDComm v2**,
either directly or under a delegation.

## The three flows

| # | Flow | Who signs the CAWG identity assertion | Human involvement per image |
|---|---|---|---|
| **1** | **Remote sign.** Drop an image; the person signs the CAWG identity assertion from their wallet. | The person's wallet (`cawg.x509.cose`, their CAWG cert) | Approve each image |
| **2** | **Delegate to did-com-o-tron.** The person grants did-com-o-tron a scoped, time-limited right to sign for them, and did-com-o-tron signs many images. | did-com-o-tron's agent key (`cawg.x509.cose`, agent cert), with the person's delegation embedded | One grant, then none |
| **3** | **Remote sign under a delegation.** Drop an image; a remote agent wallet that holds the person's delegation signs. | The agent's wallet (`cawg.x509.cose`, agent cert), with the person's delegation embedded | None. The agent approves. |

**Any flow can include a consent assertion.** The consent credential (consent-a-tron's model) is
issued by the producer and cosigned by the person (flow 1), or by the agent acting under the
delegation (flows 2 and 3). The CAWG identity assertion then references `cawg.consent` as well.

Flows 2 and 3 share the same delegation credential and grant exchange. The only difference is who
the agent is: did-com-o-tron itself (custodial), or another DID's wallet (an assistant, agency or
second device).

## Hosting

**Test environment:** everything is served from one origin, **`https://did-tron.cognitive-proof.com/`**.
The production domain is still to be decided. Everything derives from `PUBLIC_ORIGIN`, so nothing is
hard-coded.

| What | Where |
|---|---|
| Web UI (Vite build, static) | `https://did-tron.cognitive-proof.com/` |
| REST API + SSE | `https://did-tron.cognitive-proof.com/api/…` |
| DIDComm v2 endpoint | `https://did-tron.cognitive-proof.com/didcomm` (+ `wss://did-tron.cognitive-proof.com/didcomm/ws`) |
| OOB invitation links (QR target) | `https://did-tron.cognitive-proof.com/oob?_oob=<b64url>` |
| Service DID | `did:web:did-tron.cognitive-proof.com` (`/.well-known/did.json`): DIDComm keys, agent key. Status lists are signed by `did:web:did-tron.cognitive-proof.com:status` (`/status/did.json`) |
| Status lists (delegations, consents) | `https://did-tron.cognitive-proof.com/status/<list-id>` |
| Protocol spec (human-readable copy) | `https://did-tron.cognitive-proof.com/protocols/cawg-signoff/1.0` |

The CAWG Sign-off protocol URI is fixed at `https://cawg.io/protocols/cawg-signoff/1.0` in every
environment. consent-a-tron's schema IDs also live under `https://cawg.io/consent/…`.

Assets signed in the test environment carry test DIDs and dev/test-CA certificates. They are for
interop testing only.

---

## 0. Building on prior work

### [consent-a-tron](../consent-a-tron) (deployed at `*.cognitive-proof.com`)

| Take | From | Use |
|---|---|---|
| **Wallet-signed CAWG identity assertion** | `crates/consent-o-tron/src/authoring.rs`: `WalletSigner` (a `RawSigner` that hands the COSE `Sig_structure` to the wallet and blocks, 300 s) inside `X509CredentialHolder` | Flows 1 and 3, with DIDComm as the transport instead of `postMessage` |
| **Consent credential library** | crate `cawg-consent-test` (`src/lib.rs`, `src/verify.rs`): `build_credential`, `add_proof` / `verify_proofs` (`eddsa-jcs-2022`), `private_terms_digest`, status lists, `trqp_authorized`, `manifest_definition`, `CONSENT_LABEL`, `verify_asset`; schemas in `schemas/`; templates in `templates/` | Consent in every flow. Start as a path/git dependency and extract a shared crate once both repos settle. |
| c2pa setup | `c2pa` **0.92.2** (published), `BuilderIntent::Edit`, `IdentityAssertionSigner`, ES256 claim signer, hard-binding hash computed *before* the manifest (JPEG) | Signing pipeline |
| Test PKI + CAWG CA | `scripts/make-pki.sh`, `certs.cognitive-proof.com` (Ed25519 certs carrying a verified email) | Participant and agent certs |
| Trust registry | `registry.cognitive-proof.com`, TRQP 2.0, **time-aware** (`issue`, `publish-status`) | Who may issue consent credentials, who may publish status, who may act as an agent |
| Deploy, storage | Cloud Run via WIF, Firestore (Mongo API), GCS, Resend | Same pattern |
| Web wallet | `wallet.cognitive-proof.com` (WebCrypto Ed25519 keys, CAWG certs) | Reference wallet: add a DIDComm v2 agent to it |

### [delegate](../delegate)

| Take | From | Use |
|---|---|---|
| **Scoped delegation VC** | `src/delegated_consent.rs`: domain, production URI, allowed uses, one-month validity, no onward delegation, participant and agent both sign | The delegation credential in flows 2 and 3 |
| **Delegated consent** | Agent signs consent credentials with the delegation as `evidence`; uses ⊆ delegated uses; same domain and production | Consent in flows 2 and 3 |
| Agent identity assertion + embedded permission | Agent signs `cawg.x509.cose`; the VC lives in a custom assertion the identity assertion references | Same structure, with the assertion label `cawg.delegation` |
| Own cert checks | Chain to a pinned root, checked by the service | c2pa-rs's CAWG X.509 trust is not fully enforced |
| Lessons | TSA trust failure (unexplained); status snapshots don't prove status at signing time; historical authority is "undetermined" | Risks |

delegate uses a local `../c2pa-rs` path dependency. did-com-o-tron uses the published `c2pa` 0.92.2,
like consent-a-tron.

---

## 1. Flows in detail

Common start: **A** (producer) uploads an image in the UI. did-com-o-tron reads it
(`Reader::from_stream`), keeps the bytes in memory, and shows the existing manifest. A chooses the
flow, optionally picks a consent template (consent-a-tron's `templates/*.json`) and fills in its
terms.

### Flow 1: remote sign

```
 A (browser)            did-com-o-tron                               B (wallet)
 1. upload, choose flow 1, consent terms, B's email
 2. ◀─ QR / URL ─────── OOB invitation ───── out of band ─────────▶ scan, connect
 3.                     [consent] A's issuer proof on consent VC
                        (subject mailto:B, expected hard-binding hash)
                        request ───────────────────────────────────▶ show thumbnail, terms,
                                                                     assertions
                        ◀──────────────────── consent (signed) ──── 4. B approves:
                          x5c chain, did:key = cert key,              cosign consent VC
                          [consent VC with B's proof]
 5.                     check key binding, chain, email = subject;
                        build manifest (cawg.consent) → builder.sign()
                        sign-request (Sig_structure) ─────────────▶ check sig_type, refs
                        ◀──────────────────────────── signature ── 6. sign with cert key
 7. ◀─ SSE "signed" ─── re-validate, ack ──────────────────────────▶
 8. download
```

Identity assertion: `cawg.x509.cose` by B's cert. It references `c2pa.actions` and `cawg.consent`
(if consent is present).

### Flow 2: delegate to did-com-o-tron

**2a. Grant (once).** From the Delegations page, A or B starts a grant: scope (domain, production,
allowed uses, optional consent template and terms constraints) and validity (≤ 1 month). Then:

```
 did-com-o-tron                                              B (wallet)
 request (mode: delegate, agent = agent cert's did:key, scope) ─▶ show scope, period
 ◀──────────────────────────────────── grant (signed) ──────── delegation VC, B's did:key proof
 verify; add agent proof (proof set); store; status bit
 ack (countersigned VC) ─────────────────────────────────────▶
```

Decided in milestone 6: the agent is named by its CAWG agent certificate's key as a `did:key`
(proofs resolve by `did:key`, and the identity assertion's signer key must equal
`credentialSubject.id`). The `delegate` request fixes the whole credential, including the status
entry did-com-o-tron assigns, so the wallet adds only its id, issuer, principal email and evidence,
and did-com-o-tron accepts only an exact match. Grant invitations use `goal_code: "cawg.delegate"`.

**2b. Sign (many times).** A uploads an image and picks an active grant. did-com-o-tron then does
the following with no human round trip:
1. Checks the grant: in its window, status bit clear, use ⊆ scope, production/domain match. The live
   status check is recorded.
2. **[consent]** builds the consent VC (subject = B; issuer proof by the producer), adds the
   **participant proof by the agent key** with the delegation VC as `evidence`, and checks
   consent uses ⊆ delegated uses. Decided in milestone 7: the evidence is
   `{type: "DelegationEvidence", delegationCredential}` (as in delegate), added before the issuer
   proof; consent uses are `permittedUses` plus `aiTraining` / `digitalReplica` when allowed;
   `cawg.delegation` also carries the principal's cert chain (`principal_x5c`) so a verifier can tie
   the delegation's issuer key to the person. consent-a-tron's participant check is superseded by
   the chain check, until milestone 9 extends `verify_asset`.
3. Builds the manifest: `cawg.delegation` (the delegation VC + status check), `cawg.consent` (if any),
   and an identity assertion `cawg.x509.cose` signed by **did-com-o-tron's agent cert**, referencing
   both.
4. Optionally sends B a DIDComm `notice` per signed asset (manifest label + hash) so B can see what
   was signed in their name and revoke if needed.

### Flow 3: remote sign under a delegation

The agent is a remote wallet (its own DID, CAWG cert and `did:key`) that already holds B's delegation
VC. The grant was made with the 2a exchange, but with `agent` = the agent's `did:key`, and
did-com-o-tron hosts the status list.

Decided in milestone 8: did-com-o-tron keeps the delegation and relays it in each `delegated`
request (the agent need not store it); A picks the grant when asking for a signature. Since draft
revision 3 the agent countersigns the VC in an `accept` exchange of its own, right after B's grant:
until then the grant is pending and can't be used. Consent names the countersigned VC exactly. `cawg.delegation` is announced like any other covered assertion.

```
 A (browser)            did-com-o-tron                             Agent (wallet)
 1. upload, choose flow 3 (+ consent terms)
 2. ◀─ QR / URL ─────── OOB invitation (or existing connection) ─▶ connect
 3.                     request (mode: delegated, scope needed) ─▶ pick matching delegation
                        ◀────────────── consent (signed) ──────── x5c, did:key = cert key,
                                                                  delegation VC,
                                                                  [consent VC, agent proof +
                                                                   delegation as evidence]
 4.                     check delegation: issuer B, agent = this key,
                        window, status, scope ⊇ use, consent uses ⊆ scope;
                        build manifest (cawg.delegation, cawg.consent) → builder.sign()
                        sign-request ────────────────────────────▶
                        ◀────────────────────────── signature ─── 5.
 6. ◀─ SSE "signed" ─── ack (+ notice to B) ─────────────────────▶
```

---

## 2. Assertions written into the manifest

| Assertion | Flow 1 | Flow 2 | Flow 3 | Content |
|---|---|---|---|---|
| `c2pa.actions.v2` | ✓ | ✓ | ✓ | `c2pa.opened` (parent ingredient via `BuilderIntent::Edit`) |
| `cawg.consent` | optional | optional | optional | consent-a-tron's consent VC: issuer = producer; participant proof by B (flow 1) or by the agent with the delegation as evidence (flows 2 and 3); bound to the expected hard-binding hash |
| `cawg.delegation` *(proposed)* | — | ✓ | ✓ | B's delegation VC (proof set: B + agent) and the signer's status check `{statusListCredential, index, checkedAt, result}` |
| `cawg.identity` | B's cert | did-com-o-tron agent cert | agent's cert | `cawg.x509.cose`; references `c2pa.actions.v2`, plus `cawg.consent` and `cawg.delegation` when present |

**Verifier rules (beyond standard C2PA/CAWG validation):**
- Our own X.509 chain checks against the pinned CAWG root (don't rely only on c2pa-rs).
- **Flow 1 with consent:** the identity signer's cert email = the consent subject, and B's participant
  proof uses the cert's key (consent-a-tron's rule).
- **Flows 2 and 3:** the identity signer's key = the delegation's agent; the delegation issuer = the
  consent subject; scope and window match; status bit clear (live) at verification; historical
  authority is "undetermined" unless trusted-timestamped.
- **Consent issuer:** TRQP `issue` authorization at `validFrom`. **Status signer:** TRQP `publish-status`.

**Key binding (flows 1 and 3):** the wallet's `consent` message is a signed DIDComm message whose
`did:key` is derived from the same Ed25519 key as its cert's SPKI. That ties the connection, the DID,
the cert and the consent/participant proof to one key.

**Issuer of the consent credential:** the producer. In v1, did-com-o-tron issues on the producer's
behalf (it needs a TRQP `issue` grant). Decided in milestone 5: the issuer is did-com-o-tron's Ed25519
service key as a **`did:key`**, because consent-a-tron's verifier resolves proofs by `did:key`. The
`did:web` document lists that `did:key` in `alsoKnownAs`. Guild templates are issued under
consent-a-tron's example governance framework with no status entry until consent status lists
exist (milestone 6 added the list for delegations only). Later, A can connect their own wallet over the same
DIDComm protocol and sign as issuer, as in consent-a-tron.

---

## 3. Architecture

**Backend: Rust.**

| Concern | Choice |
|---|---|
| HTTP, WebSocket, SSE | `axum` 0.8, `tokio`, `tower-http` |
| C2PA | `c2pa` 0.92.2 + `c2pa_raw_crypto` 0.3: `Builder` (`BuilderIntent::Edit`), `IdentityAssertionSigner`, `IdentityAssertionBuilder`, `X509CredentialHolder` with either `DidcommWalletSigner` (flows 1 and 3) or the local agent key (flow 2) |
| Consent + VCs | `cawg-consent-test` crate from consent-a-tron; `eddsa-jcs-2022`, `serde_json_canonicalizer`, `ed25519-dalek`; delegation model ported from delegate |
| DIDComm v2 | `didcomm` crate (pack/unpack, authcrypt, signed) |
| DIDs | `did:peer:2` per connection; `did:key` (Ed25519) for wallets and agents; `did:web:did-tron.cognitive-proof.com` for the service |
| Trust | TRQP client → `registry.cognitive-proof.com`; pinned C2PA and CAWG roots; `x509-parser` chain checks |
| Storage | Sessions and assets in memory with a TTL. **Grants, status lists, revocations and the signing log** need durable storage from flow 2 on: a local store behind a trait while everything runs locally, Firestore once deployed (milestone 10). |
| Keys | Claim signer (ES256), agent key + CAWG agent cert (Ed25519), DIDComm keys, status-list signer. GCP Secret Manager in deployed environments. |

**Frontend: Vite + React + TypeScript**
- **Sign page:** upload → manifest summary → choose flow (1 / 2 with a grant picker / 3) → optional
  consent template + terms → QR/status (SSE) → download.
- **Delegations page:** create a grant (scope, uses, period, agent = did-com-o-tron or a remote
  `did:key`) → QR → active/revoked list, signing log per grant, revoke.
- **Verify page:** upload any asset → CAWG identity, consent and delegation checks (reusing
  `verify_asset` and extending it for `cawg.delegation`).

### Repo layout
```
did-com-o-tron/
├─ server/crates/
│  ├─ api/            axum routes, SSE, sessions
│  ├─ signer/         Builder pipeline; DidcommWalletSigner; agent signer; assertion assembly
│  ├─ didcomm_agent/  DIDComm v2 inbox/WS, OOB, CAWG Sign-off state machine
│  ├─ credentials/    consent (wraps cawg-consent-test), delegation VC, status lists
│  └─ trust/          TRQP client, pinned roots, X.509 checks
├─ web/               Vite + React
├─ scripts/make-pki.sh (adds an agent cert)
├─ .github/workflows/ Cloud Run deploy
└─ docs/protocols/cawg-signoff-1.0.md
```

### HTTP surface (relative to `https://did-tron.cognitive-proof.com`)

| Method | Path | Purpose |
|---|---|---|
| `GET`  | `/oob` | invitation landing page (wallet deep link / QR for desktop) |
| `POST` | `/api/sessions` | upload → `{session_id, manifest_json}` |
| `POST` | `/api/sessions/:id/signoff` | `{flow: 1\|2\|3, grant_id?, consent?: {template, public_terms, private_terms, subject_email}}` → `{invitation_url, qr_svg}` (flows 1 and 3) or straight to signing (flow 2) |
| `GET`  | `/api/sessions/:id/events` | SSE status |
| `GET`  | `/api/sessions/:id/asset` | signed asset |
| `POST` | `/api/grants` | start a grant → `{invitation_url, qr_svg}` |
| `GET`  | `/api/grants` · `/api/grants/:id/log` | list grants, assets signed under each |
| `POST` | `/api/grants/:id/revoke` | revoke (also possible from the wallet) |
| `POST` | `/api/verify` | verify any asset |
| `GET`  | `/status/:list` | Bitstring Status List credentials |
| `POST` | `/didcomm` · `GET /didcomm/ws` | DIDComm v2 (WS needed to push `sign-request` mid-signing) |
| `GET`  | `/.well-known/did.json` | `did:web` document |
| `GET`  | `/status/did.json` | document of the `did:web` that signs the status lists |

### DIDComm protocols
- **Out-of-Band 2.0** (`goal_code: "cawg.signoff"` or `"cawg.delegate"`), **Trust Ping 2.0**,
  **Report Problem 2.0**.
- **CAWG Sign-off 1.0**, spec in [docs/protocols/cawg-signoff-1.0.md](docs/protocols/cawg-signoff-1.0.md):

| Mode | Flow | Exchange |
|---|---|---|
| `direct` | 1 | `request` → `consent` → `sign-request` → `signature` → `ack` |
| `delegate` | 2a / grant for 3 | `request` → `grant` → `ack` |
| `accept` | grant for 3 | `request` → `acceptance` → `ack` (to the agent and to B) |
| `delegated` | 3 | `request` → `consent` (with delegation) → `sign-request` → `signature` → `ack` |
| — | 2b, 3 | `notice` (did-com-o-tron → B: asset signed under your grant) |
| — | any | `revoke` (grant), `withdraw` (consent), `decline` |

---

## 4. Signing pipeline

1. **Ingest:** `Reader::from_stream`. Record the existing manifest and its validation state.
2. **Expected hard-binding hash** (JPEG) is computed before the manifest exists, as in consent-a-tron,
   so the consent VC can be bound to the file.
3. **Credentials:** build and sign the consent VC (issuer proof). Add the participant proof (B or the
   agent). Verify the delegation and check status live.
4. **Builder** (`BuilderIntent::Edit`): `cawg.consent` and `cawg.delegation` as needed.
5. **Identity:** `IdentityAssertionBuilder` for `X509CredentialHolder`, referencing those labels.
   - Flows 1 and 3: `DidcommWalletSigner` sends `sign-request` and waits (`spawn_blocking`, 300 s,
     64-byte Ed25519 check against the leaf key).
   - Flow 2: the local agent key.
6. **Claim signature:** ES256 claim signer, then a TSA (see risks).
7. **Verify on the way out:** `Reader`, the CAWG validator, our X.509 checks and `verify_asset`
   (extended). Fail the session if any check fails.
8. **Log:** grant id, asset hash and manifest label go to the signing log. Send a `notice` to B.

---

## 5. Milestones

Everything is built and tested locally with scripted agents first. Deployment and the phone wallet
come once all three flows work (decided after milestone 5).

| # | Milestone | Done when |
|---|---|---|
| 0 | Scaffold: workspace, Vite, PKI (with agent cert), `cawg-consent-test` dependency | upload round-trips; UI shows the manifest |
| 1 | C2PA in/out with `BuilderIntent::Edit` | output validates with `c2patool` / `Reader` |
| 2 | Flow 1 offline: port `WalletSigner`, stub wallet key | `cawg.x509.cose` validates; our chain checks pass |
| 3 | DIDComm core: `did:web`, `did:peer:2`, `/didcomm` + WS, OOB, trust ping | a test agent connects from the QR |
| 4 | **Flow 1 over DIDComm** (`direct`) | a scripted agent with a consent-a-tron CAWG cert signs end-to-end |
| 5 | **Consent in flow 1**: issuer proof, B's cosign in `consent`, `cawg.consent` referenced | `verify_asset` passes; tampered terms / wrong email fail |
| 6 | **Flow 2**: grant exchange, grant store, status list, agent signing, `cawg.delegation`, notices, revoke | many assets under one grant; revoked or out-of-scope requests are refused |
| 7 | **Consent under delegation** (flows 2 and 3): agent participant proof + delegation evidence | uses ⊄ scope is refused; the verifier checks the chain human → agent → consent |
| 8 | **Flow 3** (`delegated`): remote agent wallet | a scripted agent signs under B's grant |
| 9 | Verify page + `verify_asset` extension for `cawg.delegation` | all case logs (consent-a-tron style `out/cases`) pass or fail as expected |

**Decision (milestone 9):** the `cawg.delegation` extension of `verify_asset` lives in
did-com-o-tron (`server/crates/api/src/verify.rs`), because consent-a-tron is used read-only. It
calls consent-a-tron's `verify_asset` for consent and supersedes its participant checks when the
delegation chain holds. Upstreaming it goes with the `cawg.delegation` proposal (risk 2).
| 10 | Deploy test env at `did-tron.cognitive-proof.com` (including the consent library, now a sibling path dependency) | the hosted QR works with the hosted endpoint |
| 11 | Reference wallet: DIDComm v2 + CAWG Sign-off in `wallet.cognitive-proof.com` | flows 1–3 (+ consent) from a phone |
| 12 | Hardening: limits, replay, logs, trusted TSA | threat-model checklist done |
| 13 | Later: A signs as issuer from their own wallet; Credo-ts mobile module; `ica` mode; Present Proof fallback; KMS | — |

**Decision (Credo interop, before milestone 10):** interop is tested against Credo-ts (DIDComm v2
from its `main` / `0.8.0-alpha`; Bifold has no v2 yet), in `interop/credo`. Two findings so far:
the requester now resolves `did:peer:4` (Credo's default), and the *signed* messages carry their
`did:key` signature in a `proof` attachment rather than signing the envelope, because DIDComm v2.1
requires a signed message's signer to be its `from`.

A Credo module for the wallet side (`interop/credo/src/cawg`) runs every flow against the
requester. Direct, with and without consent: signed (the asset verifies, the consent credential
carries both proofs), declined, and refused (`email-mismatch`). Flow 2: the participant grants,
assets are signed under the grant with a notice each, and revoking from the wallet or from
did-com-o-tron stops further signing. Flow 3: a second Credo wallet as the remote agent signs under
the participant's grant (countersigning the delegation once), gives consent within it, and a wallet
that isn't the delegation's subject refuses. It needs nothing from Credo beyond its public
extension points: message classes and handlers, and outbound messages given as their complete v2
plaintext, so the `proof` is computed over exactly what is sent.

---

## 6. Risks and open questions

1. **Wallet support.** CAWG Sign-off is our own protocol. Extend our own web wallet first, then
   publish the spec to DIF / CAWG.
2. **No CAWG standard for "on behalf of".** `cawg.delegation` is a proposed label, like `cawg.consent`.
   Stock validators will show the agent as the named actor and ignore the delegation. Propose it
   alongside the consent assertion work
   ([cawg-consent-assertion#5](https://github.com/decentralized-identity/cawg-consent-assertion/pull/5)).
3. **Consent schema alignment.** consent-a-tron requires the *participant's* cert key for the
   participant proof. Delegated consent needs a profile where an agent proof + delegation evidence is
   accepted. delegate's README notes the two "have not been tested for interoperability". The
   `cawg-consent-test` schema and verifier need extending.
4. **c2pa-rs CAWG X.509 trust is not fully enforced.** We run our own chain checks on ingest and
   output.
5. **Blocking sign (flows 1 and 3).** `builder.sign` waits on the wallet. Use `consent` first so the
   wait is usually seconds; 300 s timeout; cap concurrent sessions; one instance with CPU always on.
6. **Custodial risk (flow 2).** did-com-o-tron's agent key can sign as B within scope. Mitigations:
   short windows, narrow scope, live revocation, per-asset `notice`, signing log, agent key in KMS
   before production, and TRQP authorization of did-com-o-tron as an agent.
7. **Trusted timestamps.** delegate couldn't get a TSA timestamp c2pa-rs trusts, and the cause is
   unknown. Without one, delegated authority at signing time is "undetermined". Investigate before
   milestone 12.
8. **Status at signing time.** Use live, time-aware TRQP/status checks (consent-a-tron's model), and
   record the check in `cawg.delegation`.
9. **Privacy.** Manifests are public: consent public terms, delegation scope and DIDs travel with the
   file. Private terms stay as a digest.
10. **Formats.** JPEG first (both prior repos; consent binding needs the pre-computed hash), then
    PNG/WebP.
