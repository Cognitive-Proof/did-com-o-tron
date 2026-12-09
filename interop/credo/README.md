# Credo-ts interop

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
npm run wallet -- '<invitation-url>'          # connect and trust-ping only
```

The script plays the requester too: it uploads `fixtures/sample.jpg`, asks for a sign-off, then
runs the wallet as the participant (`pki/participant.*`). It exits 0 when the outcome is the one
asked for. `CREDO_LOG=Debug` shows Credo's own logs.

## The module

`src/cawg` is a Credo module for the wallet role of CAWG Sign-off 1.0, `direct` mode
([spec](../../docs/protocols/cawg-signoff-1.0.md)):

```ts
const cawg = new CawgSignoffModule({ key, chain, root, approve, observer })
const agent = new Agent({ ..., modules: { ..., cawgSignoff: cawg } })
await agent.initialize()
watchAgent(agent, cawg.service)
cawg.service.expectInvitation(connection.id, invitation.id)
const outcome = await cawg.service.nextResult()   // signed | declined | refused | problem
```

| File | What it does |
|---|---|
| `CawgSignoffService.ts` | checks the `request` (mode, expiry, `pthid`, Ed25519, accepted root, challenge, consent), asks `approve`, sends `consent` with the `x5c` chain, the cosigned consent credential and a `proof`; checks the `sign-request` and signs it |
| `messages.ts` | message types; inbound classes; `CawgOutboundMessage`, an outbound message given as its whole v2 plaintext |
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
