# did-com-o-tron

A C2PA signer that gets CAWG identity (and consent) assertions signed by people's wallets over
DIDComm v2. See [PLAN.md](PLAN.md) for the design and milestones, and
[docs/protocols/cawg-signoff-1.0.md](docs/protocols/cawg-signoff-1.0.md) for the protocol.
[docs/protocols/cawg-cert-enroll-1.0.md](docs/protocols/cawg-cert-enroll-1.0.md) drafts how a wallet
gets its CAWG certificate from a CA over DIDComm; [ca-example-cawg](https://github.com/Cognitive-Proof/ca-example-cawg)
is an example CA that implements it. [docs/protocols/cawg-identity-assertion-1.0.md](docs/protocols/cawg-identity-assertion-1.0.md)
says how a sign-off becomes the `cawg.identity` assertion (and `cawg.consent` / `cawg.delegation`)
in the manifest.
did-com-o-tron's own proposed assertion, `cawg.delegation`, is defined by
[schemas/cawg-delegation-assertion.schema.json](schemas/cawg-delegation-assertion.schema.json), which embeds a
[CawgDelegationCredential](schemas/cawg-delegation-credential.schema.json), in the same way consent-a-tron's
`cawg.consent` embeds a consent credential.

**Status: milestone 9.** You can upload an image, see its Content Credentials, re-sign it as an
edit by did-com-o-tron (the upload and any manifest it already had become the parent ingredient),
and download the result. You can also add a CAWG identity assertion (`cawg.x509.cose`) signed by a
**test wallet**, a local stand-in for the person's wallet. did-com-o-tron checks the wallet's
certificate chain itself, verifies its signature against the certificate, and the wallet checks
what it is signing.

**Milestone 3** adds the DIDComm v2 core: out-of-band invitations (QR code and link) with a fresh
pairwise `did:peer:2`, connections over HTTP (`return_route: all`) or WebSocket, Trust Ping 2.0, and
the service's long-lived `did:web` at `/.well-known/did.json`.

**Milestone 4** runs flow 1 over DIDComm ([CAWG Sign-off](docs/protocols/cawg-signoff-1.0.md)
`direct` mode). Under an uploaded image, **Request sign-off** creates an invitation. When the
person's wallet connects over a WebSocket, did-com-o-tron sends a `request` (purpose, asset hash,
thumbnail, the assertions to be covered, roles, accepted CAWG roots, a challenge). The wallet
answers with a `consent` carrying its X.509 chain and a proof (a signature over the message by a
`did:key`, in a `proof` attachment). did-com-o-tron checks the
challenge, that the `did:key` is the certificate's key, and the chain to the CAWG root, then signs:
c2pa-rs asks for the identity signature mid-signing, which goes to the wallet as a `sign-request`.
The wallet decodes it, checks it covers exactly what was announced plus the hard binding, and
returns the `signature`. did-com-o-tron verifies it against the certificate, validates the result
and sends an `ack`. The page follows each step live.

**Milestone 5** adds consent to flow 1. The request can carry a consent credential in
consent-a-tron's model: one of its templates (in `templates/`), the person's email or DID, and the public
and private terms. did-com-o-tron issues it with its own proof. The credential is bound to the hash
the signed image's C2PA hard binding will have, and the private terms appear only as a salted
digest. The wallet checks the issuer proof, that the subject is its certificate's email or DID, and the
digest against the agreement it was sent, then cosigns. did-com-o-tron checks that only the
participant proof was added, by the certificate's key, puts the credential in a `cawg.consent`
assertion that the identity assertion references, and runs consent-a-tron's `verify_asset` on the
result before accepting it.

Consent uses consent-a-tron's library (`cawg-consent-test`) from a sibling checkout at
`../consent-a-tron`, which must be present to build. The schemas and templates are copied into
`schemas/` and `templates/`. DIDComm v2 uses the `owt-agent` framework, which Cargo fetches from
[Open Wallet Tauri](https://github.com/Cognitive-Proof/didcomm-tauri-wallet). Consent credentials from the guild templates can't be withdrawn yet
(no consent status list).

**Milestone 6** adds flow 2: the person delegates to did-com-o-tron, which then signs many images
for them. Under **Delegations**, pick a production (a URI), the allowed uses and up to 31 days, and
create an invitation. The person's wallet gets a `delegate` request and answers with a signed
`grant`: a `CawgDelegationCredential` it issues from its `did:key` to did-com-o-tron's agent
certificate key, with a revocation entry in did-com-o-tron's status list, naming the DID that signs
that list (`did:web:<host>:status`, a key of its own, at `/status/did.json`). did-com-o-tron checks the
credential is exactly what it asked for, the key binding and the certificate's email or DID, adds the
agent's proof and returns it in `ack`. After that, **Sign under a delegation** signs an upload with
no one in the loop: did-com-o-tron checks the grant's window, its status bit and that the
production and uses are in scope, then signs the identity assertion with its agent certificate,
covering a `cawg.delegation` assertion (the credential, the status check and the use). Each signed
image is logged and the person's wallet gets a `notice`, straight away if it is connected or when it
next connects. Either side can revoke: from the page, or with a `revoke` the wallet signs. The status
list is served at `/status/delegations-1`. Grants and the signing log are kept in
`$DATA_DIR/grants.json` (Firestore once deployed).

**Milestone 7** adds consent under a delegation. When signing under a grant you can also give
consent on the person's behalf: did-com-o-tron issues the consent credential as in flow 1, with the
delegation as its `evidence`, and its agent adds the participant proof. The consent must be for the
person who granted the delegation and for the same domain as the grant (`identity`), and its uses (its permitted uses, plus AI training or a digital
replica if allowed) must all be in the grant; anything else is refused before signing. The
signed image is then checked for the whole chain, human → agent → consent: the person's CAWG
certificate (now carried in `cawg.delegation`) holds the key that issued the delegation, both
delegation proofs verify, the identity assertion is signed by the delegated agent, the use is in
scope, the grant is active, and the consent carries this delegation, is cosigned by the agent and
stays within scope. consent-a-tron's own checks (schema, proofs, binding) still run; its participant
check, which expects the person to have signed, is marked superseded. The page shows each check.

**Milestone 8** adds flow 3: a remote agent wallet signs under the person's delegation. Under
**Delegations**, choose **a remote agent wallet** and give its `did:key` (its CAWG certificate's
key); the person grants as before. The page then shows a second invitation, for the agent: its
wallet gets an `accept` request with the person's delegation and certificate, and countersigns the
delegation. Only then is the grant active. If the agent declines or doesn't accept within a day, it
never is, and the person's wallet is told. did-com-o-tron keeps the delegation and its status entry. To
sign an upload, tick **A remote agent signs for them** under **Request sign-off**, pick the
delegation and the uses, optionally add consent, and share the invitation with the agent. Its wallet
gets a `delegated` request with the delegation relayed; it checks the delegation names it, comes
from the person, is in date, carries both proofs and covers the use, cosigns any consent
for the person within the delegation, and signs the identity assertion with its own certificate.
did-com-o-tron checks the agent is the delegation's subject, the delegation came back
unchanged, and the grant's window, status and scope again right before signing,
then verifies the whole chain in the result and sends the person a `notice`. Grants to a remote
agent can't be used by did-com-o-tron's own agent, and the other way round.

**Milestone 9** adds the **Verify** page (the tab beside **Sign**, or `/#verify`). Drop any image:
did-com-o-tron reports its C2PA state, each CAWG identity, every consent credential (consent-a-tron's
`verify_asset`, with its participant checks superseded when a delegation chain holds) and the
delegation chain, one check per line. A delegation on did-com-o-tron's own status list is checked
live; other lists are reported as not checked. Paste a revealed private agreement to check it
against the credential's commitment. The same report is `POST /api/verify` and the `verify` command
line tool below.

## Run locally

Requires Rust 1.85+, Node 20+, and OpenSSL 3 (`brew install openssl@3`).

```bash
./scripts/make-pki.sh
```

```bash
cd web && npm install && npm run build && cd ..
```

```bash
cargo run -p api
```

Open http://localhost:8080. For live UI editing, run `npm run dev` in `web/` (port 5173), which
proxies `/api` to the server on port 8080.

Without a wallet, click **Create invitation** and run the test agent with the link (the page shows
the full command). With `--sign` it plays the person's wallet using the test PKI's participant
certificate (Pat Participant, `participant@example.com`), approves, and signs:

```bash
cargo run -p didcomm_agent --bin test-agent -- '<invitation-url>' --sign
```

If the request carries consent, the test agent cosigns it. For a delegation, use **Create
delegation invitation** and the same `--sign`: the test agent grants, then stays connected and
prints each `notice` (`--listen SECS` to stop after a while, `--revoke-after SECS` to revoke the
grant from the wallet). For flow 3, add `--as remote-agent` to play the agent wallet with the PKI's
remote agent certificate (Riley Remote Agent, `agent@example.com`), first with the agent's invitation
to accept the grant, then with each sign-off's; the page shows the command. Add
`--decline` to decline instead, or `--pki DIR` for another PKI directory. Without `--sign` it
only connects and pings: over HTTP, or over a WebSocket with `--ws` (`--listen SECS` prints what the
server pushes).

```bash
cargo test
```

The verifier's case logs, consent-a-tron style: `scripts/run-cases.sh` writes 24 signed assets to
`out/cases/<name>/` (flows 1–3, with and without consent, revoked and not, then each with one link
of the chain broken: consent or use outside the scope, consent for another domain, the wrong agent, a forged principal
certificate, a tampered delegation, a missing agent proof, a window over 31 days, onward delegation,
a status check outside the window, a status list signed by someone else, a delegation that doesn't
name who signs its list, consent without the delegation or not cosigned by the agent, and
flow 1 consent for the wrong participant). It runs `verify` on each and checks the expected code
and exit status, logging to `out/cases/<name>.log`, plus a revoked asset read offline and an
unsigned image.

```bash
./scripts/run-cases.sh
```

To verify one asset (exit 0 valid, 1 invalid, 2 error). It reads the delegation's status list from
`status-list.json` beside the asset, or `--status FILE`, and the DID document of who signs it from
`status-did.json` or `--status-did FILE`; `--offline` skips both; `--agreement FILE`
checks a revealed private agreement:

```bash
cargo run -q -p api --bin verify -- out/cases/flow3_consent/signed.jpg
```

The tests sign `fixtures/sample.jpg`, check that the result validates as **Trusted** against the
test root, and check that re-signing keeps the prior manifest as the parent ingredient. The
identity tests cover a trusted wallet-signed identity assertion and the cases that must fail: the
wallet refuses unannounced assertions, a signature that doesn't match the certificate, a chain
that doesn't lead to the CAWG root, and a malformed signature. The DIDComm tests cover `did:peer:2`
(including the DIF spec example), invitation URLs, ping over HTTP and WebSocket, server push,
refusing plaintext and a second wallet, and an end-to-end run against the real server: did.json,
the invitation, SSE status updates and both transports. The sign-off tests run flow 1 end to end
against the real server (the result is Trusted, with the participant's identity assertion, and the
SSE statuses arrive in order), plus a decline, a `consent` signed by a key that isn't the
certificate's, and a certificate from outside the CAWG root. The consent tests check the signed
asset with consent-a-tron's `verify_asset` (schema, both proofs, binding to the hard-binding hash,
participant = identity signer), and that did-com-o-tron refuses consent with tampered terms or for
an email that isn't the certificate's, and bad consent forms. `tests/principals.rs` does the same for
people known by a DID, with certificates from an issuing CA under the root. The delegation tests grant once and
sign three images under it (each Trusted, signed by the agent certificate, carrying
`cawg.delegation`, with both proofs valid and a live `notice` per image), and check that requests
for another production or an extra use are refused, that revoking from the page or from the wallet
sets the status bit and refuses further signing, that notices wait for a disconnected wallet, and
that bad grant forms are rejected. The delegated-consent tests sign with consent under a grant and
check the whole chain and consent-a-tron's checks, and refuse consent with a use outside the grant,
with AI training allowed, for someone else, or with no uses. The verify test checks the Verify
endpoint on an asset signed under a grant (valid, status checked live), the same asset after the
grant is revoked (invalid, `cawg.delegation.revoked`) and an unsigned image. Unit tests sign real assets with a
broken chain (consent beyond the scope, an identity not signed by the agent, a principal
certificate for another key, consent without the delegation as evidence or not cosigned by the
agent) and check that the verifier names exactly the broken link. The flow 3 tests have the
participant grant to the remote agent, which then signs two images (Trusted, identity by the agent's
certificate, the chain valid, a notice to the participant, the delegation unchanged) and gives consent within the grant; and they refuse another production or use, consent
beyond the grant, a grant used by the wrong agent or flow, another wallet answering for the agent,
and a revoked grant. A grant stays unusable while the agent hasn't accepted it, and for good if the
agent declines, another wallet answers, or it is revoked first. Others check that a repeated message
gets the same answer and no second effect, that an expired one is refused, and the
[protocol's vectors](docs/protocols/revision-3-vectors/README.md) for message proofs.

Wallets only accept a status list at an `https` URL, so the entry in a delegation is
`https://<host>/status/delegations-1` even when the server runs on `http://localhost:8080`: to test a
grant with a real wallet on one machine, map that host to `http` in the wallet's test setup.

Interop with another DIDComm v2 stack: `interop/credo` runs a Credo-ts wallet with a CAWG Sign-off
module through every flow against a running server (`npm run signoff` for the direct flow, with
`-- --with-consent` or `-- --decline`; `npm run delegation -- flow2` and `-- flow3`); see
[interop/credo/README.md](interop/credo/README.md). It speaks the protocol's earlier draft and no
longer works with this server, which speaks revision 3 only; the maintained Credo module is in the
`credo-cawg` repository.

## Configuration

| Env var | Default | |
|---|---|---|
| `PORT` | `8080` | |
| `PUBLIC_ORIGIN` | `http://localhost:$PORT` | Origin wallets reach the server at. Sets the `did:web` DID, the DIDComm endpoints (`/didcomm`, `/didcomm/ws`) and invitation links. Use `https://did-tron.cognitive-proof.com` for the test deployment. |
| `CAWG_CRL_PATH` | `$PKI_DIR/cawg-root.crl` | Complete issuer-signed DER CRLs, separated by `:`. Each CA in a chain needs its own: with an issuing CA under the root, both the root's and the issuing CA's. Replace each atomically before nextUpdate or 24 hours, whichever comes first. Missing or invalid evidence blocks certificate use. |
| `PKI_DIR` | `pki` | Test PKI from `scripts/make-pki.sh`. Individual files can be overridden with `PKI_<NAME>` (e.g. `PKI_CLAIM_SIGNER_KEY`). |
| `WEB_DIST` | `web/dist` | Built UI |
| `TSA_URL` | unset | Optional RFC 3161 time-stamp authority for the claim signature |
| `SESSION_TTL_SECS` | `3600` | Uploads are kept in memory only |
| `CONSENT_ROOT` | `.` | Directory with `templates/` and `schemas/` for consent. Consent verification also reads `pki/` there unless `PKI_*` variables are set. |
| `OWT_HOSTS` | unset | For local tests: reads a person's `did:web` from this machine, as `host=http://localhost:port`, separated by commas. Other `did:web` documents are read over https, from public addresses only. |
| `DATA_DIR` | `data` | Grants, the delegation status list and the signing log (`grants.json`). Git-ignored. |
| `STUB_WALLET` | on | Set to `0` to turn off the test wallet. It is also off when `participant.*` is missing from the PKI. |

For a test PKI created with the CRL-enabled generator, refresh the list
from its existing revocation database using OpenSSL 3 in the PKI directory.
Keep the database intact. Older PKIs need an issuer-provided CRL or a fresh
test PKI in a separate directory.

```sh
openssl ca -config crl.cnf -gencrl -out crl.pem &&
openssl crl -in crl.pem -outform DER -out cawg-root.crl.new &&
mv cawg-root.crl.new cawg-root.crl
```

The PKI is **test-only**. Its keys are git-ignored, and signed output is only trusted by validators
configured with the test roots. `service-ed25519.key` and `service-x25519.key` are the `did:web`
keys; without them the server makes throwaway keys at startup, so the DID document changes on
every restart. `service-status.key` signs the status list; without it a new key is made at startup,
which is fine for one instance, since lists are signed when they are fetched. `make-pki.sh` writes `pki/c2patool.toml`, which trusts both the
C2PA root (claim signer) and the CAWG root (identity signers):

```bash
c2patool --settings pki/c2patool.toml signed.jpg
```

Identity-signed assets are not time-stamped yet, even when `TSA_URL` is set.

## Layout

```
server/crates/signer   C2PA pipeline (inspect, sign as edit, wallet-signed CAWG identity, X.509 checks)
server/crates/didcomm_agent  sign-off sessions on the owt-agent framework (envelopes, DIDs, OOB 2.0,
                       connections, trust ping), CAWG Sign-off messages and proofs, the wallet side;
                       test-agent binary
server/crates/api      axum server: /api/sessions…, /signoff (flow 1 requester, consent), /api/grants…
                       and /sign-under-grant (flow 2), /api/verify, /status/{list}, /status/did.json,
                       /didcomm (+ /ws),
                       /.well-known/did.json, serves web/dist; verify.rs (one report: C2PA,
                       identity, consent, delegation), casekit.rs (the verifier's cases);
                       verify and make-cases binaries
web/                   Vite + React UI
interop/credo          Credo-ts (DIDComm v2) wallet with a CAWG Sign-off module, for interop runs
scripts/run-cases.sh   build out/cases and check the verifier reports each as expected
scripts/make-pki.sh    test PKI (claim signer, CAWG participant/agent certs, did:web service keys)
fixtures/              test images
schemas/, templates/   consent credential schemas and templates (from consent-a-tron)
```
