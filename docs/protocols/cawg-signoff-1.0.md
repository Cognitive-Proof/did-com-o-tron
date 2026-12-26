# CAWG Sign-off Protocol 1.0 (DIDComm v2)

**Status:** draft
**PIURI:** `https://cawg.io/protocols/cawg-signoff/1.0`
(provisional. If this matures, propose it to DIF / CAWG for an official namespace.)

## Purpose

To get a **CAWG identity assertion** (and optionally a **CAWG consent assertion**) for a media asset
signed through a DIDComm v2 wallet. The wallet can be:

- the person, signing an asset (**`direct`**, flow 1);
- the person, granting an agent a scoped right to sign for them (**`delegate`**, flows 2 and 3);
- an agent, signing an asset under that grant (**`delegated`**, flow 3);
- the person, showing who they are (**`identify`**), or signing consent credentials for a file that
  is finished later (**`cosign`**). did-com-o-tron doesn't send these two; consent-a-tron's Consent
  Registry does.

In flow 2 the agent is the requester itself, so no per-asset exchange is needed, only `notice`.

The identity assertions signed through this protocol are standard **`cawg.x509.cose`**. Consent travels in
`cawg.consent` (consent-a-tron's model). `delegate` has two forms:

| Form | For | The permission | In the file |
|---|---|---|---|
| credential (the default) | a person with a CAWG certificate | a `CawgDelegationCredential` | a proposed `cawg.delegation` assertion |
| [ZCAP](#zcap-delegation) | a person without one, through a delegation service | a ZCAP | evidence in the service's identity claims aggregation (ICA) credential |

**Implementation:** did-com-o-tron and Open Wallet Tauri implement the credential form. Nothing implements the ZCAP
form over DIDComm yet: the Utopia Delegation Service (`utopia-delegate`) takes ZCAPs on its web page only.

Why a dedicated protocol: the wallet can show exactly what is being signed (thumbnail, terms,
assertions), carry the bytes the wallet must sign, cosign consent credentials, and grant and revoke
scoped delegations. Present Proof 3.0 can do none of these.

Prior art: `direct` is the DIDComm version of consent-a-tron's `WalletSigner` + `X509CredentialHolder`
flow. `delegate` and `delegated` adapt delegate's scoped delegation and delegated consent.

## Roles

| Role | Who |
|---|---|
| `requester` | did-com-o-tron (test: `did:web:did-tron.cognitive-proof.com`, `https://did-tron.cognitive-proof.com/didcomm`) |
| `requester`, for a ZCAP | A delegation service: the CAWG identity claims aggregator that will issue credentials to the agent (test: `did:web:delegate.utopia-world.dev`) |
| `principal` | The person whose identity or consent is asserted (B) |
| `agent` | A key acting for the principal under a delegation: the requester's own agent key (flow 2) or a remote wallet (flow 3) |

## Modes

| Mode | Wallet role | Exchange after `request` | Result |
|---|---|---|---|
| `direct` | principal | `consent` → `sign-request` → `signature` → `ack` | Identity signed by the principal's cert; optional consent cosigned by the principal |
| `delegate` | principal | `grant` → `ack` | A delegation VC (proof set: principal + agent), or a ZCAP signed by the principal |
| `delegated` | agent | `consent` → `sign-request` → `signature` → `ack` | Identity signed by the agent's cert; `cawg.delegation`; optional consent cosigned by the agent with the delegation as evidence |
| `identify` | anyone | `consent` → `ack` | The requester knows the person's certificate or identity card, and that they hold its key |
| `cosign` | the one who asks for consent, or one who gives it | `consent` → `ack` | Consent credentials with the wallet's proof added |

Other messages: `notice` (requester → principal), `revoke` (grant, either party), `withdraw`
(consent, wallet → issuer; the requester does not send it), `decline`, and Report Problem 2.0.

## Message flows

```
direct / delegated                          delegate
requester              wallet               requester              principal
 │── request ─────────▶│                     │── request ──────────▶│
 │◀───────── consent ──│ signed, x5c,        │◀────────── grant ────│ signed, delegation VC
 │   (delegated: + delegation VC)            │── ack ──────────────▶│ countersigned VC
 │   builder.sign() starts                   │
 │── sign-request ────▶│                     │   … per asset (flow 2b / 3) …
 │◀─────── signature ──│                     │── notice ───────────▶│
 │── ack ─────────────▶│                     │◀────────── revoke ───│ (or ──▶)
```

Threading: `thid` = the `request` `id`. `pthid` on `request` = the OOB invitation `id` (ties the
exchange to the session). `notice`, `revoke` and `withdraw` start their own threads and name the
grant or credential by id.

## Messages

All messages are **authcrypt**ed between the connection's pairwise peer DIDs (`did:peer:2`; the
requester also accepts `did:peer:4`, Credo-ts's default). Messages marked *signed* also carry a
**proof**: a signature by a `did:key` (the certificate's key), so they can be shown to third parties
later and bind a long-lived key to the connection.

The proof is an attachment, not an envelope signature. DIDComm v2.1 requires a signed message's
signer to be its `from`, and discourages signing inside authcrypt; the `did:key` is not the
connection's DID. An attachment's signature "need not come from the author of the message", and
this works the same over DIDComm v1.

```jsonc
{
  "id": "proof",
  "media_type": "application/json",
  "data": {
    "json": {                                // the statement that is signed
      "type": "https://cawg.io/protocols/cawg-signoff/1.0/proof",
      "message": { "id", "type", "thid", "from", "to" },   // as in the message
      "body_sha256": "b64url(SHA-256(JCS(body)))",
      "attachments_sha256": { "<id>": "b64url(SHA-256(JCS(attachment.data)))" }  // every attachment but the proofs
    },
    "jws": "<b64url header>..<b64url signature>"   // compact JWS, detached payload
  }
}
```

The JWS header is `{ "alg": "EdDSA", "kid": "did:key:z6Mk…#z6Mk…" }` and the detached payload is
JCS(statement). The receiver recomputes the statement from the message (without the `proof`
attachment, and `principal-proof` in a ZCAP `grant`), requires it to equal `data.json`, requires `message.from` to be the authcrypt sender,
and verifies the signature with the `kid`'s key. A proof that doesn't hold is refused
(`…key-binding`). The statement and JWS together can be shown to a third party with the message.

### `request`
`type: https://cawg.io/protocols/cawg-signoff/1.0/request`

```jsonc
{
  "id": "6a1f…",
  "type": "https://cawg.io/protocols/cawg-signoff/1.0/request",
  "pthid": "<oob invitation id>",
  "expires_time": 1765300000,
  "body": {
    "mode": "direct",                      // "direct" | "delegate" | "delegated" | "identify" | "cosign"
    "purpose": "Confirm you are the photographer of this image",
    "requester_did": "did:web:did-tron.cognitive-proof.com",
    "challenge": "b64url(32 random bytes)",

    // direct, delegated
    "asset": {
      "format": "image/jpeg",
      "sha256": "b64url(...)",             // original upload
      "thumbnail": "#thumb",
      "active_manifest": "urn:c2pa:…"
    },
    "assertions": [                        // labels the identity assertion will reference
      { "label": "c2pa.actions.v2", "summary": "Opened and signed off by did-com-o-tron" },
      { "label": "cawg.consent",    "summary": "Consent: editorial use, worldwide, 1 year" },
      // with `content`: the wallet shows it and checks the assertion's bytes in `sign-request`
      { "label": "cawg.registry",   "summary": "Belongs to a film in the Utopia Film Registry",
        "content": { "registries": [{ "url": "https://film-registry.utopia-world.dev/f/arqwmiAVdD" }] } }
    ],
    "role": ["cawg.creator"],
    "x509": { "accepted_roots": ["b64url(sha256 of CAWG root DER)"], "alg": ["Ed25519"] },

    // optional, direct / delegated: consent credential to cosign
    "consent": "#consent",                 // attachment: VC with the issuer proof already applied

    // delegate: what is being granted; delegated: what the agent must hold
    // (credential form; for a ZCAP see "ZCAP delegation"). Both have every field but `principal`
    "delegation": {
      "agent": "did:key:z6Mk…agent",       // the agent certificate's key
      "principal": "mailto:b@example.com",                        // delegated only: whose grant
      "scope": {
        "domain": "asset",                 // or "identity"
        "production": "urn:example:production:summer-shoot",
        "uses": ["sign-off.photography", "consent.editorial"]
      },
      "valid_from": "2026-12-08T00:00:00Z",
      "valid_until": "2027-01-08T00:00:00Z",                      // ≤ 31 days
      "status": {                                                  // the entry the requester assigned
        "statusListCredential": "https://did-tron.cognitive-proof.com/status/delegations-1",
        "statusListIndex": "4821"
      }
    }
  },
  "attachments": [
    { "id": "thumb",   "media_type": "image/jpeg",       "data": { "base64": "…" } },
    { "id": "consent", "media_type": "application/vc",   "data": { "json": { /* consent VC */ } } },
    // with consent: the private agreement, so the wallet can show it and check the digest
    { "id": "agreement", "media_type": "application/json", "data": { "json": { "salt": "b64", "agreement": { } } } }
  ]
}
```

Rules:
- `challenge` is fresh and single-use.
- The **issuer** of the consent VC is the requester's Ed25519 key as a `did:key` (verifiers resolve
  `eddsa-jcs-2022` proofs by `did:key`). The requester's `did:web` lists it in `alsoKnownAs`.
- The `agreement` attachment carries the salt and private agreement behind `privateTermsDigest`.
  The wallet MUST show the agreement and refuse if `SHA-256(salt ‖ JCS(agreement))` doesn't match.
- In `direct` mode the wallet MUST refuse consent whose subject isn't `mailto:` its certificate's
  email (`…email-mismatch`).
- The **consent VC** follows consent-a-tron's schema (`https://cawg.io/consent/schemas/…`). It is
  bound to the asset's **expected C2PA hard-binding hash**, its subject is the principal (e.g.
  `mailto:`), and it already carries the issuer's `eddsa-jcs-2022` proof.
- The wallet MUST show the purpose, `requester_did` (as a claim, unless it is [proven](#requester-proof-proposed)),
  thumbnail, assertion summaries, roles, the consent's public terms, and (for `delegate`) the scope and period before
  asking for approval.
- Thumbnail ≤ 256 KB.
- An announced assertion MAY carry `content`: the assertion's content, as the JSON form of its CBOR. The requester MUST
  give `content` for `cawg.registry`, and the wallet MUST refuse (`…payload-mismatch`) a `request` that announces
  `cawg.registry` without it. The wallet shows what `content` says (for `cawg.registry`, each registry URL) in place of,
  or beside, the summary. See "Checked assertions" under `sign-request`. `content` is for CBOR assertions only:
  `cawg.consent` and `cawg.delegation` are JSON, so for those the wallet sees only the credential, not the bytes that the
  file will hold.

#### `identify` and `cosign`

Both have a `purpose`, `requester_did`, `challenge` and `x509` as above. They MUST NOT have
`assertions`, `role`, `consent` or `delegation`. `cosign` has an `asset`. `body` may also have:

```jsonc
"cards": [                                 // identity cards that may answer instead of a certificate
  { "issuer": "did:web:citizens.utopia-world.dev",
    "type": "https://citizens.utopia-world.dev/credentials/CitizenCard/v1" }
],
"signer_key": "did:key:z6Mk…"              // the key that must answer: the one that signed before
```

`signer_key` works in `direct` mode too. A wallet whose key is another refuses (`…untrusted-cert`).

A `cosign` request attaches the credentials as `credential-0`, `credential-1`, … (`application/vc`).
The wallet MUST refuse (`…consent-tampered`) unless each is a `CawgConsentCredential` issued by a
`did:key`, `validFrom` isn't in the future, all have the same `assetBinding`, and all are at the same
stage:

- **no `proof`:** the wallet signs as the one who asks for the consent. Its key MUST be the `issuer`,
  and it must be a certificate's key, since the same key signs the file later;
- **one valid `proof`, by the `issuer`:** the wallet signs as the one who consents. The subject is an
  `https` URL (the requester's opaque id for this person), the wallet's own `did:key`, or `mailto:`
  its certificate's email.

### `consent` (*signed*; `direct`, `delegated`)
`type: …/consent`

```jsonc
{
  "thid": "<request id>",
  "body": {
    "challenge": "<echo>",
    "signer_key": "did:key:z6Mk…"          // MUST equal the leaf cert's Ed25519 key
  },
  "attachments": [
    { "id": "x5c", "media_type": "application/pkix-cert", "data": { "json": ["b64(DER leaf)", "…"] } },
    // if request carried consent: the same VC with the signer's proof added (proof set)
    { "id": "consent",    "media_type": "application/vc", "data": { "json": { } } },
    // delegated only: the delegation VC that authorizes this agent, as relayed in `request`,
    // with the agent's proof added if it wasn't there yet
    { "id": "delegation", "media_type": "application/vc", "data": { "json": { } } }
  ]
}
```

For `identify` and `cosign` the body is the same, and the attachments are:

| `id` | When |
|---|---|
| `x5c` | the wallet answers with a certificate |
| `card` | `identify`, with an identity card: the card, bound to `signer_key`, showing the name only |
| `credential-0`, … | `cosign`: the same credentials, each with one `eddsa-jcs-2022` proof by `signer_key` added |

One who consents says who they are inside that proof, in `signerIdentity`:
`{ "type": "x509", "x5c": [...] }` or `{ "type": "credential", "credential": { the card } }`. It is
one of the proof's options, so the signature covers it. One who asks adds none: their certificate is
in the file's identity assertion. The requester checks the key binding and the chain (or the card's
proof) as below, that the credentials are otherwise unchanged, and answers with `ack`
(`status: "signed"`, without an identity assertion).

Requester checks:
1. **Key binding:** the `proof` verifies and its `kid` is `signer_key`, and `signer_key` = the leaf
   cert key.
2. The chain verifies to an accepted root, is in validity and is not revoked. We do our own checks
   and don't rely on c2pa-rs alone. **Not implemented:** did-com-o-tron checks the chain and the
   validity, but not yet the CA's CRL, so it accepts a revoked certificate.
3. **Consent:** the VC is unchanged except for the added proof, and the new proof verifies with
   `signer_key`.
   - `direct`: the cert's email = the consent subject (consent-a-tron rule).
   - `delegated`: the consent's subject is the principal and it names the delegation as `evidence`
     (the requester issued it that way, and checked consent uses ⊆ delegation uses before sending).
4. **Delegation** (`delegated`): `signer_key` = `credentialSubject.id`; the returned VC is the
   relayed one, unchanged, with its proofs kept and at most the agent's proof added; the proofs are
   the principal's, then the agent's; and, checked again right before signing, now is within the
   window, the status bit is clear (live) and the scope covers the request (exact domain/production,
   uses ⊆). A countersignature is stored for later requests.

In `delegated` mode the `request` also carries:
- `delegation`: `{ agent, principal, scope (the use needed for this asset), valid_from, valid_until,
  status }`, and the `delegation` attachment (the stored VC);
- `cawg.delegation` among the announced `assertions`.

The agent MUST refuse (`…delegation-invalid`, `…out-of-scope`) unless the VC names it as subject and
the request's principal, has no onward delegation, is signed by its issuer (and at most by itself),
is valid now, and its scope covers the requested use. If consent is attached, its subject must be
the principal, its evidence a delegation to this agent, and its uses within the scope. The `ack`
carries `grant_id`, and the principal gets a `notice` naming the agent.

The requester then builds the manifest and starts signing, as
[CAWG Identity Assertion Profile 1.0](cawg-identity-assertion-1.0.md) describes.

### `sign-request` (`direct`, `delegated`)
`type: …/sign-request`, with `expires_time` (default +300 s).
Body: `{ "alg": "Ed25519", "to_be_signed": "b64url(COSE Sig_structure)" }`.

Before signing, the wallet MUST decode `["Signature1", protected, external_aad, payload]` and check:
- `payload.sig_type == "cawg.x509.cose"`, and the protected header's `alg` is EdDSA (-8);
- the `referenced_assertions` labels are exactly those announced in `request.body.assertions`
  (which include `cawg.delegation` in `delegated` mode), plus the hard-binding assertion
  (`c2pa.hash.*`).
  The hard binding is always referenced, need not be announced, and must be present;
- no label is referenced twice;
- `payload.role` is exactly `request.body.role` (absent when that is empty);
- `payload` has no fields other than `referenced_assertions`, `sig_type` and `role` (no `expected_*`:
  the wallet could not show what they bind);
- if the wallet cosigned consent, `cawg.consent` is referenced;
- the `x5chain` in the protected header (if present) is the chain it sent.

It must refuse a `sign-request` that has no prior `consent` in the thread or that arrives after
`expires_time`. From hashes alone the wallet can't check what an assertion says, so for assertions
announced with `content` the requester sends their bytes as well.

#### Checked assertions

For every assertion announced with `content`, the `sign-request` carries an attachment with the
assertion's bytes, its `id` the label:

```jsonc
{ "id": "cawg.registry", "media_type": "application/x-jumbf-payload", "data": { "base64": "…" } }
```

The bytes are the payload of the assertion's JUMBF superbox, without the superbox's own 8-byte header:
exactly what the claim hashes for that assertion's hashed URI. For a CBOR assertion that is a
description box `jumd` (the CBOR type UUID `63626F72-0011-0010-8000-00AA00389B71`, toggles, the
NUL-terminated label and, when the assertion is salted, a `c2sh` salt box) followed by a `cbor`
content box. The wallet MUST:

1. hash the bytes with the reference's `alg` (SHA-256 when absent) and require the result to be the
   `hash` of the `referenced_assertions` entry for that label;
2. parse them: a `jumd` box whose UUID is the CBOR type and whose label is the announced label, then
   one `cbor` box and nothing after it;
3. decode the CBOR and require it to equal the announced `content` (maps compared without regard
   to key order).

If an attachment is missing, or any step fails, the wallet refuses with `…assertion-mismatch` and
signs nothing. The requester checks the same before it sends: it builds the bytes from the salt
c2pa-rs used and refuses to ask for a signature if they don't hash to the reference.

### `signature` (`direct`, `delegated`)
`type: …/signature`. Body: `{ "signature": "b64url(64-byte Ed25519 over to_be_signed)" }`. The
requester verifies it against the leaf key before handing it to c2pa-rs.

### `grant` (*signed*; `delegate`)
This is the credential form. For the other, see [ZCAP delegation](#zcap-delegation).

`type: …/grant`. Attachment: a W3C VC 2.0 **delegation credential** with an `eddsa-jcs-2022` proof by
the principal's `did:key`:

```jsonc
{
  "@context": ["https://www.w3.org/ns/credentials/v2", "https://cawg.io/delegation/v1"],
  "type": ["VerifiableCredential", "CawgDelegationCredential"],
  "id": "urn:uuid:…",
  "issuer": "did:key:z6Mk…principal",
  "validFrom": "2026-12-08T00:00:00Z",
  "validUntil": "2027-01-08T00:00:00Z",
  "credentialSubject": {
    "id": "did:key:z6Mk…agent",                             // the agent certificate's key
    "principal": "mailto:b@example.com",                    // must match the principal's cert email
    "scope": { "domain": "asset", "production": "urn:…", "uses": ["…"] },
    "onwardDelegation": false
  },
  "credentialStatus": {
    "id": "https://did-tron.cognitive-proof.com/status/delegations-1#4821",
    "type": "BitstringStatusListEntry", "statusPurpose": "revocation",
    "statusListCredential": "https://did-tron.cognitive-proof.com/status/delegations-1",
    "statusListIndex": "4821"
  },
  "evidence": [{ "type": "CawgSignoffRequest", "request": "<request id>", "challenge": "<echo>" }]
}
```

The `grant` message also carries the principal's `x5c` (same key-binding rule as `consent`), so the
grant can be tied to a verified identity.

The credential is fully determined by the `delegate` request: the wallet fills in only `id` (a fresh
`urn:uuid`), `issuer` (its `did:key`), `principal` (`mailto:` its certificate's email) and the
`evidence` (the request id and challenge). The wallet MUST refuse (`…delegation-invalid`) a request
whose window is longer than 31 days or already over, whose scope is malformed, or that carries an
`asset` or `consent`.

The requester checks the proof, that the credential is exactly the one it asked for (scope, window,
agent, status entry, evidence), the challenge, the key binding and the principal's email. It then adds the **agent's proof** (proof set) when it is the agent (flow 2). For a remote agent
(flow 3) the stored VC carries only the principal's proof: the requester relays it in each
`delegated` request, and the agent adds its proof in its first `consent`. The status list is
hosted by the requester as a `BitstringStatusListCredential` signed by its `did:key`. Only `ack`
returns the countersigned VC.

### `notice` (requester → principal)
`type: …/notice`. Body: `{ "grant_id", "asset_sha256", "manifest_label", "signed_at", "agent" }`.
Sent for every asset signed under a grant, so the principal can audit and revoke. It is
informational and needs no reply. For a ZCAP the body [differs](#after-the-grant).

### `revoke` (*signed*; either party)
`type: …/revoke`. Body: `{ "grant_id", "reason"? }`. From the principal it MUST carry a proof by the
grant's issuer `did:key` (for a ZCAP, by the key that signed the `grant` message), else `…key-binding`; the requester sets the status bit, keeps the signed
message and replies `ack` (`status: "revoked"`). From the requester it tells the principal the grant
was revoked on its side (the status bit is already set) and needs no reply. Assets already signed
are not withdrawn.

### `withdraw` (*signed*; wallet → consent VC issuer)
**Not implemented:** did-com-o-tron has no handler for it.

The wallet asks the requester that issued the W3C consent credential to revoke it.
The request starts a new thread. The wallet cannot set the status bit itself; only the issuer can.
There is no requester → wallet form: a requester that revokes a consent on its own just sets the bit,
and verifiers see it through the status list.

```json
{
  "id": "8ad93671-aa31-4f04-9aa6-2d020eb780cf",
  "type": "https://cawg.io/protocols/cawg-signoff/1.0/withdraw",
  "body": { "consent_id": "urn:uuid:b44bfa11-8ac4-4483-89dc-0dc007a12a79" }
}
```

The example omits routing and the required `proof` attachment. `consent_id` is the consent
VC's `id`. The wallet MAY include a string `reason` in the body.

1. The issuer MUST locate its own issuance record and verify the request proof against
   one of these keys:
   - the key that countersigned that VC (the principal's, or the agent's for a consent given
     under a delegation);
   - for a consent that carries `DelegationEvidence`, the delegation's `issuer` key (the
     principal), so a principal can withdraw a consent their agent gave.

   An agent's proof is accepted only if the agent also holds a currently valid delegation for that
   principal whose `scope.uses` includes `consent.withdraw`. The issuer rejects unknown
   credentials and unauthorized requests alike with `…key-binding`, so that the reply does not
   reveal which credentials exist. A delegation that fails its checks gets the applicable
   delegation error.
2. The issuer MUST use the recorded VC's `credentialStatus` entry with
   `statusPurpose: "revocation"`. If none exists, report `…revocation-unavailable`.
   The issuer sets the bit to 1 and publishes the updated signed status list.
3. Only after publication, reply on the request thread (`thid` = request `id`) with
   `ack` and body `{ "status": "revoked", "consent_id": "<VC id>" }`. An authorized
   retry for an already published revocation returns the same result. If publication
   fails, report `…revocation-failed`. A timeout leaves the result unknown: the wallet SHOULD
   retry with the same `consent_id`, which the rule above makes safe.

### `decline`
`type: …/decline`. Body: `{ "reason"? }`.

### `ack`
`type: …/ack`. Body: `{ "status": "signed" | "granted" | "revoked", "grant_id"?, "consent_id"?,
"delegation_url"?, "link_url"?, "manifest_label"?, "asset_sha256"?, "identity_label"? }`. For `granted`, `grant_id` is the
credential `id` and the `delegation` attachment is the countersigned delegation VC (for a ZCAP, `grant_id` is
its `id`, `delegation_url` is where the agent gets it, `link_url` is where the person [links the wallet](#linking-the-wallet), and nothing
is attached). `consent_id` is
set only on the `revoked` ack that answers a `withdraw`.

For `signed` in `direct` and `delegated` mode, the requester MUST attach the identity assertion the wallet's signature went into, as
it reads it back from the signed asset, and name its label in `identity_label`:

```jsonc
{ "id": "identity", "media_type": "application/cbor", "data": { "base64": "<CBOR cawg.identity>" } }
```

The wallet confirms it against the `sign-request` it signed
([identity assertion profile](cawg-identity-assertion-1.0.md), "Wallet confirmation"):
`signer_payload` is the payload of that `Sig_structure` (map key order aside); `signature` is a
tagged COSE_Sign1 with the same protected header, a nil (detached) payload, no unprotected headers
other than `sigTst` / `sigTst2`, and the 64 bytes the wallet returned; `pad1` (and `pad2`, if
present) are zeros. If the attachment is missing or any of this fails, the wallet records the
sign-off as unconfirmed and replies with `…assertion-mismatch`. The asset is already signed by then:
the requester logs the report.

### Errors (Report Problem 2.0)
`e.p.msg.cawg-signoff.expired`, `…invalid-challenge`, `…untrusted-cert`, `…key-binding`,
`…email-mismatch`, `…consent-tampered`, `…delegation-invalid`, `…delegation-revoked`,
`…revocation-unavailable`, `…revocation-failed`,
`…out-of-scope`, `…payload-mismatch`, `…assertion-mismatch`, `…unsupported-mode`, `…too-large`, `…timeout`.

`e.p.me.cawg-signoff.signing-failed`: the requester couldn't finish signing for a reason of its own, not because
of anything the wallet sent. Nothing was signed off.

## Requester proof (proposed)

**Implemented in did-com-o-tron (sends it) and Open Wallet (checks it).** Other requesters don't send it yet. Without it,
`requester_did` is only what the requester says it is: messages come from a pairwise `did:peer`,
so any requester can name somebody else's `did:web`.

The requester signs its `request` with a key of its `did:web`. The wallet checks that before it shows the domain as
verified.

### What the requester sends

One more attachment on the `request`, in every mode:

```jsonc
{
  "id": "requester-proof",
  "media_type": "application/json",
  "data": {
    "json": { /* the statement, as in a `proof` */ },
    "jws": "<b64url header>..<b64url signature>"   // header: { "alg": "EdDSA", "kid": "did:web:did-tron.cognitive-proof.com#key-1" }
  }
}
```

It has the form of a [`proof`](#messages), with two differences:

- the `kid` is a verification method of `requester_did`, not a `did:key`;
- `attachments_sha256` covers every attachment but `requester-proof` itself.

It has an `id` of its own because wallets refuse a `proof` whose `kid` isn't a `did:key`. A wallet that doesn't know
`requester-proof` can ignore it.

The key MUST be an Ed25519 key that the `did:web` document lists under `assertionMethod`, by reference or embedded.

### What the wallet checks

1. The statement, recomputed from the message, equals `data.json`. Its `from` is the authcrypt sender, and its `to` is the
   wallet's own DID on this connection.
2. The DID in `kid` is exactly `body.requester_did`, and is a `did:web`.
3. The document, fetched over HTTPS from the host in the DID, has that DID as its `id`, and lists the key under
   `assertionMethod`.
4. The signature verifies with that key.

| Result | The wallet |
|---|---|
| All hold | shows the host as verified. If the DID has a port or a path, it shows them too. It shows an internationalized name in its `xn--` form |
| There is no `requester-proof`, or the document can't be fetched | MUST NOT show the host as verified. It says that the requester hasn't proven who it is. For a ZCAP it MUST refuse (`…requester-unverified`) |
| Anything else fails | MUST refuse (`…requester-unverified`) |

`…requester-unverified` is a new problem code, `e.p.msg.cawg-signoff.requester-unverified`.

The result holds for this thread. The other messages of the thread need no proof of their own: they come from the same
authcrypt sender. For a ZCAP, `link_url` MUST be on the verified host.

### What it stops, and what it doesn't

- **Stops:** a site that names a `did:web` it doesn't control. It can't pass on a real requester's signed `request`
  either, because the statement names the DIDs of the connection it was made for.
- **Doesn't stop a passed-on invitation.** Somebody can start a session at a real requester and send its invitation to
  another person. The domain is then verified, and correct. The person has to recognize the asset, the purpose and the
  terms.
- **Doesn't stop a lookalike domain.** The proof shows which domain asks, not whether to trust it. That needs a list of
  known requesters, e.g. over TRQP.

### Decided

1. **A missing proof** gets the warning above for now. Once the requesters in use send the proof, wallets refuse a
   `request` without it in every mode, as they do for a ZCAP from the start.
2. **`revoke` from the requester** needs no `requester-proof`. It only takes a permission away, and the status list shows
   whether it is true.
3. **Version:** this is part of 1.0 while the attachment is optional. Requiring it in every mode is a breaking change, and
   needs a new version.

## ZCAP delegation

The ZCAP form of `delegate` lets a person **without a CAWG certificate** allow an agent to sign for them, from their
wallet. The permission is an authorization capability ([ZCAP](https://w3c-ccg.github.io/zcap-spec/v0.4.0/)) in the
profile of section 5 of CAWG's draft
[Delegated signing using ZCAP](https://github.com/decentralized-identity/cawg-certificate-policy/pull/15) ("the
profile"), Route A. CAWG hasn't adopted it.

What the wallet does, and what stays with the service:

| Wallet | Delegation service |
|---|---|
| Shows the agent, its kind, the role and the end date | Checks the card, ties the ZCAP's key to the person, and links the wallet to their account |
| Makes the ZCAP's key and signs the ZCAP | Checks the ZCAP and its status for every file |
| Shows who the person is | Issues the ICA credential for each file, with a trusted time stamp |
| Lists grants and revokes them | Hosts the status list |

The service can't be left out: validators trust its credentials, not a wallet, and the revocation check has to work
while the wallet is offline.

```
service                wallet                            service                agent
 │── request ─────────▶│                                  │◀── invocation ───────│  HTTPS, one per file;
 │◀─────────── grant ──│ signed twice: card, ZCAP key     │──── ICA credential ─▶│  not in this protocol
 │── ack ─────────────▶│ the wallet deletes the ZCAP key  │── notice ──▶ wallet
```

### ZCAP `request`

A `request` with `mode: "delegate"`, `purpose`, `requester_did`, `challenge` and `x509` as in every mode, `cards` and
optionally `signer_key` as in [`identify`](#identify-and-cosign), and:

```jsonc
"delegation": {
  "format": "zcap",                        // absent: the credential form
  "agent": "did:key:z6Mk…agent",           // Ed25519; only this key can use the ZCAP
  "delegate_type": "cawg.ai_agent",        // or "cawg.human", "cawg.organization"
  "delegate_name": "Example Editing Agent",
  "allowed_action": ["cawg.editor"],       // CAWG named actor roles
  "valid_until": "2027-01-05T09:00:00Z",
  "status": {                              // the entry the service assigned
    "statusListCredential": "https://delegate.utopia-world.dev/status/1",
    "statusListIndex": "48213"
  }
}
```

`delegation` has no other fields: no `scope`, `principal` or `valid_from`. The request has no `asset`, `assertions`,
`role` or `consent`.

The wallet MUST refuse (`…delegation-invalid`) a `format` it doesn't know, an `agent` that isn't an Ed25519 `did:key`, an
unknown `delegate_type` or role, a `valid_until` that is past or further away than the profile allows (7 days for
`cawg.ai_agent`, 90 for the others), and a name that is empty, over 80 characters, or has line breaks or invisible or
direction-changing characters.

Before asking for approval, the wallet MUST show the [verified domain](#requester-proof-proposed) of `requester_did`, the agent's name, kind and
`did:key`, what each role says about the person, and the end date. It MUST also say that:

- anyone with a file the agent signs can see the person's name and all of the above;
- nobody has checked the agent's name, unless the service says otherwise;
- revoking stops new signatures, and files already signed stay valid.

### ZCAP `grant`

On approval the wallet:

1. makes a new Ed25519 key, the **principal key**, for this ZCAP only. It MUST NOT use the card's or a certificate's key,
   or use the key again: the key's `did:key` is public in every file, and a lasting one would link them;
2. makes the ZCAP. The request determines all of it but `id`, the principal key and `created`:

   | ZCAP | Value |
   |---|---|
   | `@context` | as in the profile |
   | `id` | a fresh `urn:uuid` |
   | `invocationTarget` | the principal key's `did:key` |
   | `parentCapability` | `urn:zcap:root:` and the percent-encoded `invocationTarget` |
   | `controller` | `agent` |
   | `allowedAction` | `allowed_action` |
   | `expires` | `valid_until` |
   | `caveat` | a `CawgDelegatePolicy` with `delegateType` and `delegateName`, then a `CawgDelegationStatus` with `statusPurpose: "revocation"` and the `status` entry |
   | `proof` | `eddsa-jcs-2022` by the principal key, `proofPurpose: "capabilityDelegation"`, `capabilityChain` with only `parentCapability`, `created` now |

3. sends the `grant`:

```jsonc
{
  "type": "…/grant",
  "thid": "<request id>",
  "body": {
    "challenge": "<echo>",
    "signer_key": "did:key:z6Mk…card",       // the card's holder, or the leaf certificate's key
    "principal_key": "did:key:z6Mk…once"     // the ZCAP's invocationTarget
  },
  "attachments": [
    { "id": "delegation", "media_type": "application/json", "data": { "json": { /* the ZCAP */ } } },
    { "id": "card", "media_type": "application/vc", "data": { "json": { } } },   // as in `identify`; or `x5c`
    { "id": "proof", "…": "by signer_key" },
    { "id": "principal-proof", "…": "by principal_key" }
  ]
}
```

`proof` and `principal-proof` have the same form and sign the same statement. Both are needed:

- **`proof`** shows that the person on the card approved this ZCAP. The service keeps it, so that its word isn't the only
  evidence.
- **`principal-proof`** shows that this person holds the ZCAP's key. A ZCAP is public once a file is signed with it.
  Without this proof, anyone could send in somebody else's ZCAP with their own card, and have their name on it.

The service MUST check, before it stores anything, that:

1. the thread, `challenge` (single use) and `expires_time` hold;
2. `proof` verifies with `signer_key`, and that is the card's `credentialSubject.id`, or the leaf certificate's key;
3. the card is of an issuer and type in `cards`, its proof verifies, and it is valid and not revoked; or the chain passes
   the checks under [`consent`](#consent-signed-direct-delegated);
4. `principal-proof` verifies with `principal_key`, and that is the ZCAP's `invocationTarget` and not `signer_key`;
5. the ZCAP follows the profile, says exactly what the request asked for, and was `created` between the
   `request` and now (allowing for a small clock difference);
6. neither the ZCAP's `id` nor `principal_key` was used before.

It refuses with `…invalid-challenge`, `…key-binding` (2 and 4), `…untrusted-cert` (3) or `…delegation-invalid` (5 and 6).
Otherwise it ties the ZCAP to the person and sends `ack`: `status: "granted"`, `grant_id` and `delegation_url`, and
`link_url` if the wallet isn't [linked](#linking-the-wallet) yet.

For check 3 the service can use a verifier it trusts instead of its own code. In Utopia that is `POST /verify` of the
Utopia Verifier, which checks the card's proof, issuer and status. Anything but a full pass is a refusal, also when a status
list can't be reached. Checks 1, 2, 4, 5 and 6 are always the service's own.

The wallet MUST delete the principal key when it has the `ack`, a refusal, or no answer by `expires_time`. It keeps the
ZCAP and `signer_key`, to list and revoke the grant. If no `ack` came, it sends the same `grant` again rather than a new one,
and the service answers a repeat of a stored `grant` with the same `ack`.

The person gives the agent `delegation_url`. It is no secret: the ZCAP is useless without the agent's key.

### Linking the wallet

A card shows only the person's name here, and two people can have the same one. The service SHOULD therefore link each
`signer_key` once to an account that stays the same whatever wallet the person uses, so that they can see and revoke all
their grants in one place. In Utopia, that account is the pairwise `sub` that Utopia ID gives the service.

1. If a card answered and `signer_key` has no link, the `ack` of the `grant` has a `link_url`: an `https` page on the host of the service's
   `did:web`. The ZCAP is stored, but the service issues nothing for it yet.
2. The wallet MUST refuse a `link_url` on another host. It tells the person that the permission doesn't work until they
   finish, and opens the page in the browser.
3. The person signs in at the login provider with the **same card**. The provider gives the service the person's account
   identifier, and the `did:key` that presented the card (its **holder key**).
4. The service links that holder key to that account. Every grant by that key, waiting or later, now belongs to the
   account, and waiting ones start to work.

The service MUST link only the holder key that the login provider reports. It MUST NOT take a key from the URL, the page or
the browser's session. Then one key has signed both the `grant` and the sign-in, and a `link_url` sent to somebody
else is harmless: it links their key to their own account. The service MUST NOT move a linked key to another account.

Any sign-in with a card makes the link, so a person who used the service's web page with this card needs no `link_url`. After
that, the login provider isn't needed for a `grant` or a `revoke`. A new wallet, or a card with a new key, is linked once in
the same way, and the grants of both are listed together.

This is for cards. With a certificate no link is needed: its verified email address already identifies the person.

### After the `grant`

- **Signing.** For each file the agent sends the service an invocation of the ZCAP over HTTPS, and gets the `signature` of a
  `cawg.identity` assertion with `sig_type` `cawg.identity_claims_aggregation`. The profile and Route A define this, not
  Sign-off: there is no `delegated` request, and no `cawg.delegation` assertion.
- **`notice`.** The service never sees the asset, so the body is `{ "grant_id", "invocation_id", "hard_binding", "role",
  "signed_at", "agent" }`. `hard_binding` is the `c2pa.hash.*` entry (`url`, `hash`) of the invocation. It says that a
  credential was issued, not that the file was finished.
- **`revoke`.** As [above](#revoke-signed-either-party), with a `proof` by the `signer_key` of the `grant`: the principal
  key no longer exists. The service sets the status bit before it sends `ack`, and issues nothing for that ZCAP afterwards.
- **Lost wallet.** The service MUST offer another way to revoke that identifies the same person. With a
  [link](#linking-the-wallet), that is its web page: the person signs in with their card in any wallet, and sees and revokes
  all their grants.
- **Renewal.** A new `request` with the same terms and a later `valid_until`. The wallet asks for approval again and makes a
  new key and ZCAP. The old ZCAP runs until it ends, unless it is revoked.

### Needed in Utopia first

- **Utopia ID** has to report the holder key to the Delegation Service at sign-in. It knows the key already, but its ID
  tokens don't say it. Only this client should get it: the key is the same everywhere, so it would let other services track
  a person.
- **The Delegation Service** has to speak DIDComm, call the Utopia Verifier, and keep the links. It sees the card, with only
  the name shown. Today it doesn't see the card at all.

## Proposed `cawg.delegation` assertion

For the credential form only.

Schemas: [cawg-delegation-assertion.schema.json](../../schemas/cawg-delegation-assertion.schema.json)
(the assertion) and [cawg-delegation-credential.schema.json](../../schemas/cawg-delegation-credential.schema.json)
(the credential it embeds). The schemas check structure; the signatures, the 31-day window, the
scope and the status are checked by the verifier below.

```jsonc
{
  "delegation": { /* CawgDelegationCredential with the proof set */ },
  "principal_x5c": ["base64 DER", "…"],  // the principal's CAWG cert chain, as sent in `grant`
  "status_check": {
    "statusListCredential": "https://did-tron.cognitive-proof.com/status/delegations-1",
    "statusListIndex": "4821",
    "checked_at": "2026-12-09T14:03:11Z",
    "result": "active",
    "checked_by": "did:web:did-tron.cognitive-proof.com"
  },
  "use": { "domain": "identity", "production": "urn:…", "uses": ["editorial"] }  // what this asset is for
}
```

### Consent under a delegation

An agent may give consent on the principal's behalf. The consent credential is issued as usual (the
requester's issuer proof) with the delegation as its `evidence`, added before the issuer signs:

```jsonc
"evidence": [{ "type": "DelegationEvidence", "delegationCredential": { /* the countersigned delegation */ } }]
```

The agent adds the participant proof. Its subject is the principal (`mailto:`). Its uses are its
`permittedUses`, plus `aiTraining` and `digitalReplica` when it allows them, and they must all be in
the delegation's `scope.uses`. The requester refuses anything else (`…out-of-scope`,
`…email-mismatch`) before signing.

### Verifier: human → agent → consent

1. **Principal:** `principal_x5c` chains to the CAWG root; its key is the delegation's `issuer`; its
   email is `credentialSubject.principal`.
2. **Delegation:** the profile (type, context, no onward delegation, a window of at most 31 days) and
   the proof set: valid proofs by the issuer, then by `credentialSubject.id`.
3. **Agent:** the identity assertion that references `cawg.delegation` validates and its signer key
   is `credentialSubject.id`. `use` is within the scope. `status_check` is an `active` check inside
   the window (the signer's claim: without a trusted timestamp, authority *at signing time* is
   undetermined). The current status is checked live where the list is reachable.
4. **Consent** (each credential in `cawg.consent`): covered by the same identity assertion; its
   evidence is this delegation; its subject is the principal; a valid participant proof by the agent;
   its uses within the scope; given inside the window.

When the chain holds, consent-a-tron's participant checks (which expect the participant to have signed
the identity assertion) are superseded. did-com-o-tron reports these checks as
`cawg.delegation.*` and `cawg.delegation.consent.*`.

The codes, each reported pass or fail:

| Step | Codes |
|---|---|
| Principal | `cawg.delegation.principal_verified` |
| Delegation | `cawg.delegation.profile_valid`, `cawg.delegation.signatures_valid` |
| Agent | `cawg.delegation.agent_match`, `cawg.delegation.use_in_scope`, `cawg.delegation.in_window` |
| Status | `cawg.delegation.not_revoked` or `cawg.delegation.revoked` (the list was read), `cawg.delegation.status_unchecked` (it wasn't: reported, but doesn't fail the asset) |
| Consent | `cawg.delegation.consent.referenced`, `.delegation_evidence`, `.subject_is_principal`, `.agent_proof`, `.uses_in_scope`, `.in_window` |

The status list is a Bitstring Status List credential; a verifier only uses it if its `id` is the
delegation's `statusListCredential` and its proof verifies with its own `issuer`'s key (the issuer
isn't yet pinned to anyone: a list fetched from the URL is trusted as the URL's). did-com-o-tron's
`verify` tool and Verify page implement this; `scripts/run-cases.sh` checks one case per code.

## Appendix: later / not planned

- **`ica` mode:** the requester as CAWG Identity Claims Aggregator from a VP, for a person who signs their own file.
  This suits wallets without CAWG certs. It is deferred. For an agent that signs for them, see
  [ZCAP delegation](#zcap-delegation).
- **`cawg.did.cose`:** not a CAWG `sig_type` and not planned.

## Security considerations

- **Replay:** single-use `challenge`, `expires_time`, authcrypt, and signing of `consent`, `grant`,
  `revoke` and `withdraw`.
- **Key binding:** `did:key` = cert key in every signed message. Otherwise a connection could relay
  another person's signature or grant.
- **Consent spoofing:** the requester supplies the thumbnail and summaries. `asset.sha256` allows
  cross-checking. Who the requester is can only be verified from its [proof](#requester-proof-proposed).
- **Blind signing:** the wallet checks the structure of `to_be_signed`, and the contents of the
  assertions announced with `content`. For the others it sees only hashes and the requester's summary.
- **Delegation abuse:** exact domain/production, uses ⊆, at most one month, no onward delegation,
  live revocation, and a per-asset `notice`. For a ZCAP: named roles, at most 7 days for an AI agent, and no onward
  delegation.
- **Linking someone else's wallet:** the login provider reports which key presented the card, so a link can't be made for
  a key the person doesn't hold.
- **Someone else's ZCAP:** `principal-proof` stops a ZCAP copied from a file being tied to another person.
- **Dishonest delegation service:** the wallet, not the service's page, shows the terms and signs them, and `proof` lets the
  service show that the person approved. The files don't hold `proof`, because it comes with the card. Validators
  therefore still trust the service to have tied the ZCAP to the right person and to have checked revocation.
- **Custodial agent (flow 2):** the requester's agent key can sign as the principal within scope. Keep
  it in KMS, authorize it via TRQP, and log every use.
- **Privacy:** manifests are public. Consent private terms stay as a digest. Delegation scope and DIDs
  are visible.
