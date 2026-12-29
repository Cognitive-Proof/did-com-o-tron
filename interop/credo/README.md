# Credo-ts interop

> This speaks the earlier draft of the protocols, so it doesn't work with did-com-o-tron since that moved to
> draft revision 3. The maintained Credo modules are in the `credo-cawg` repository.

A [Credo-ts](https://github.com/openwallet-foundation/credo-ts) agent (DIDComm v2, `0.8.0-alpha`)
as a CAWG Sign-off wallet against did-com-o-tron. It plays the phone: no inbound endpoint, it
reaches the requester over a WebSocket and gets replies and pushes on the same socket.

```bash
npm install
```

With did-com-o-tron running on `http://localhost:8080`:

```bash
npm run signoff                               # direct sign-off; writes ../../out/credo-signoff-<session>.jpg
npm run signoff -- --with-consent             # plus an editorial consent for participant@example.com to cosign
npm run signoff -- --consent other@example.com   # the wallet refuses: email-mismatch
npm run signoff -- --decline                  # the wallet declines
npm run delegation -- flow2                   # grant to did-com-o-tron, sign under it, revoke both ways
npm run delegation -- flow3                   # grant to a remote agent (a second Credo wallet), which signs
npm run wallet -- '<invitation-url>'          # connect and trust-ping only
```

The scripts play the requester too: they upload `fixtures/sample.jpg` and call the HTTP API, then
run Credo wallets holding the test PKI's certificates: the participant (`pki/participant.*`) and,
for flow 3, the remote agent (`pki/remote-agent.*`). `signoff` exits 0 when the outcome is the one
asked for; `delegation` prints a line per check and exits 0 only if all pass:

- **flow2**: the delegation is issued by the participant's did:key, with the principal and scope
  asked for and proofs by the participant then the agent; three assets are signed under it, each
  with a notice naming the asset's manifest and hash; the participant revokes it (a `revoke` with
  a proof), after which signing under it is refused; a second grant revoked from did-com-o-tron
  reaches the wallet as a `revoke`.
- **flow3**: the delegation names the agent and carries only the participant's proof; the agent
  signs twice (Trusted, the delegation chain valid, the identity the agent's certificate, a notice
  to the participant, the stored delegation countersigned by the agent once); it signs with consent
  for the participant within the grant; a wallet that isn't the delegation's subject refuses.

## Certificate enrollment

`npm run enroll` gets CAWG certificates from [ca-example-cawg](../../../ca-example-cawg) (the NotSSL Example CA,
running on `http://localhost:4011`, or `CA_ORIGIN`), over CAWG Certificate Enrollment 1.0. The script also plays the
person, through the CA's HTTP API: it reads emailed codes from the outbox and confirms the fingerprint.

```bash
npm run enroll                    # both flows
npm run enroll -- email-code      # public invitation: a wrong code (retry allowed), then the right one
npm run enroll -- enrollment      # web enrollment: the email verified on the site, the fingerprint confirmed there
```

Each run makes a fresh Ed25519 key and email, checks the issued chain (pinned root, our key, `digitalSignature`,
the `documentSigning` EKU, not a CA, the email SAN) and acks it. `src/cawg/certEnroll.ts` has the messages, a module
that queues what the CA sends, the CSR and the chain check; the proof is `proof.ts` with the protocol's statement type.

`CREDO_LOG=Debug` shows Credo's own logs.

## The module

`src/cawg` is a Credo module for the wallet side of CAWG Sign-off 1.0
([spec](../../docs/protocols/cawg-signoff-1.0.md)): `direct`, `delegate` (as the principal) and
`delegated` (as a remote agent):

```ts
const cawg = new CawgSignoffModule({ key, chain, root, approve, observer })
const agent = new Agent({ ..., modules: { ..., cawgSignoff: cawg } })
await agent.initialize()
watchAgent(agent, cawg.service)
cawg.service.expectInvitation(connection.id, invitation.id)
const outcome = await cawg.service.nextResult()   // signed | granted | declined | refused | problem
const event = await cawg.service.nextEvent()       // notice | revoked, for grants this wallet issued
await cawg.service.revoke(agent.context, grantId, 'reason')   // resolves on did-com-o-tron's ack
```

`src/lib.ts` wraps this for the scripts (`startWallet`, `accept`, `result`, `event`, `revoke`).

| File | What it does |
|---|---|
| `CawgSignoffService.ts` | checks the `request` (mode, expiry, `pthid`, Ed25519, accepted root, challenge, consent), asks `approve`, sends `consent` with the `x5c` chain, the cosigned consent credential and a `proof`; checks the `sign-request` and signs it. `delegate`: checks the scope, window, agent and status entry, issues the delegation credential and sends `grant`; checks the delegation returned in `ack`; takes `notice` and `revoke`, and sends `revoke`. `delegated`: checks the relayed delegation (to this agent, from the principal, signed by them and at most this agent, in its window, no onward delegation, covers the use), countersigns it once, and checks consent is for the principal, carries the delegation as evidence and stays within its uses |
| `messages.ts` | message types; inbound classes (`request`, `sign-request`, `ack`, `notice`, `revoke`); `CawgOutboundMessage`, an outbound message given as its whole v2 plaintext |
| `proof.ts` | the `proof` attachment: a did:key JWS (detached) over the message's addressing and digests |
| `vc.ts` | `eddsa-jcs-2022` proofs (add and verify) and the `privateTermsDigest` |
| `sigStructure.ts` | decodes the COSE `Sig_structure` and checks what is signed |
| `codec.ts` | base64url, base58, JCS, SHA-256, Ed25519 and did:key |

Notes from building it:

- Credo keeps a v2 body on the inbound message instance (normalized to the v1 shape), so inbound
  classes need no decorators: fields are read as they arrive.
- The `proof` must cover the exact `from`, `to` and attachments that are sent, so outbound
  messages implement `toV2Plaintext()` and are addressed before Credo packs them (Credo keeps a
  `from` and `to` that are already set).
- A handler's reply is sent after the handler returns, so the wallet's own last word (`decline`,
  a problem report) settles the outcome on Credo's `DidCommMessageSent` event. A listener added
  from the module's `initialize` did not receive it; `agent.events` after `initialize()` does.
- Credo tries the requester's HTTP endpoint first and falls back to the WebSocket; with only a WS
  outbound transport configured, the HTTP attempt fails fast and is logged at debug level.
