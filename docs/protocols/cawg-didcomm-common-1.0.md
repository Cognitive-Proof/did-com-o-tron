# CAWG DIDComm security and message conventions 1.0

**Status** Draft revision 3. This document defines shared rules and introduces no message family.

| Document | Scope |
|---|---|
| [Certificate Enrollment](cawg-cert-enroll-1.0.md) | Issue, renew and revoke participant and agent certificates |
| [Certificate Enrollment Manifest](cawg-cert-enrollment-manifest-1.0.md) | Describe an offer: evidence, public fields and terms |
| [Sign-off and X.509 Delegation](cawg-signoff-1.0.md) | Approve an asset, accept a grant and authorize consent |
| [Identity Assertion Assembly and Verification](cawg-identity-assertion-1.0.md) | Build and verify the X.509 manifest |
| [ZCAP Delegation](cawg-zcap-delegation-1.0.md) | Authorize an ICA service using the Sign-off message family |

## Migration

Revision 3 replaces the earlier 1.0 drafts and keeps their PIURIs. No wallet for those drafts
was released, so there is nothing to negotiate: implementations move to this revision together.
Refuse a message without a proof that this revision requires. Never fall back to an earlier draft.
Once a 1.0 wallet or service is released to others, any further incompatible change
requires a new PIURI with a new major version.

Earlier proofs cannot be upgraded by adding fields. Start new threads and issue new grants.
Never interpret an older grant without [attribution](cawg-zcap-delegation-1.0.md#attribution) as
permission to publish. Require fresh approval for a change of disclosure.
The attribution default applies only in the wallet before approval. The signed ZCAP grant
body always includes `attribution`. The authcrypted ack echoes it. The capability
proof inside `delegation` remains covered by the attachment digest in both modes.
The certificate-backed delegation VC uses its existing public form without this field.
Use the normative [wire tables and transitions](revision-3.md) alongside each profile.
The [verification fixture](revision-3-fixture.json) uses synthetic identities.

## Threads

Use fresh message IDs. Replies carry the opening message ID as `thid`. An initial message
without `thid` uses its own ID for thread state and omits `thid` from the statement.
Bind state to the authenticated peer pair, family and thread. Reject unexpected transitions,
expired messages and reused challenges before taking action. Consume a challenge atomically
with successful processing. An explicit retry rule in a profile applies before replay rejection.
A retry MUST NOT repeat issuance, approval, signing or revocation.

## Proof attachments

All messages are **authcrypt**ed between the connection's pairwise peer DIDs (`did:peer:2`; the
requester also accepts `did:peer:4`, Credo-ts's default).
The profile identifies the signing key for each proof. A connection DID and a certificate,
card or service key have distinct roles.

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
      "revision": 3,
      "message": { "id", "type", "thid", "pthid", "from", "to", "created_time", "expires_time" },   // as in the message
      "body_sha256": "b64url(SHA-256(JCS(body)))",
      "attachments_sha256": { "<id>": "b64url(SHA-256(JCS(attachment.data)))" }  // every attachment but the proofs
    },
    "jws": "<b64url header>..<b64url signature>"   // compact JWS, detached payload
  }
}
```


**This is an extension of DIDComm.** In DIDComm v2.1 a detached `jws` signs what is in `base64` or behind `links`. Here it signs the JCS form of the `json` beside it.
A general DIDComm library therefore can't verify this attachment, and may report it as invalid: take the attachment as it is and verify it as described here.
`json` keeps the statement readable, and every implementation has to canonicalize JSON for the other digests anyway. Never send the statement as `base64`, or both.

Use the family PIURI followed by `/proof` as the statement type. Require integer revision 3 in the statement. Require id, type, from, a single-element
to array, created_time and expires_time on every application message. Times are integer
Unix seconds UTC. For first processing require created_time <= now + 60 and now < expires_time.
The 60 seconds allow for a sender whose clock is fast. Expiry has no such allowance.
Include thid and pthid exactly when present, never null. Validate parent IDs against
the invitation or parent exchange. Apply the [deadlines](#deadlines) below.
Retain the original signed request alongside approval proofs for audit.
Preserve the wire values
of the listed message fields. Use unpadded base64url and a detached JWS over JCS(statement).
Require unique attachment IDs, exactly one of each required proof, and no unexpected proof IDs.
Both signers of a two-proof message MUST sign the same statement. Exclude only the IDs below
when computing `attachments_sha256`. Include every other attachment's complete `data` object.

| Message | Required and excluded IDs | Authorized keys in order |
|---|---|---|
| Enrollment challenge, preview | `ca-proof` | CA's authorized DID method |
| Enrollment response | `proof` | CSR key |
| Renewal response | `proof`, `prior-proof` | New CSR key, old leaf key |
| Enrollment approval, also for a renewal | `proof` | CSR key |
| Enrollment revoke | `proof` | From the applicant: the certificate's key. From the CA: an `assertionMethod` key of the [stored `ca_did`](cawg-cert-enroll-1.0.md#revoke-signed-either-party) |
| Sign-off request, including ZCAP and agent acceptance | `requester-proof` | Requester's authorized DID method |
| Sign-off consent, grant (VC), acceptance | `proof` | Wallet signer, principal or accepting agent respectively |
| Public ZCAP grant | `proof` | Card holder or leaf key, also the ZCAP principal |
| Pseudonymous ZCAP grant | `proof`, `principal-proof` | Card holder or leaf key, then fresh principal key |
| Sign-off revoke or withdraw | `proof` | Key authorized by the corresponding profile |

Recompute the statement, require equality to `data.json`, and match sender and recipient to
the authenticated connection. Verify each detached signature against the independently expected
key and algorithm. For Ed25519 use `EdDSA` and a verification method such as
`did:key:z6Mk…#z6Mk…`. Compare its controlling DID with a bare `did:key` field and require
the fragment to identify that key. For every did:key K = did:key:M, require protected
JWS kid exactly K#M. Reject bare K, a different fragment or an unprotected kid.
Body fields use K. This applies equally to prior-proof. A notification by a requester or a CA
uses the full `did:web` verification method as kid. Enrollment also permits ES256 for P-256. Reject failure
with the family's `…key-binding` or the more specific requester error below.

## Deadlines

The **operation deadline** is the `expires_time` of the message that opened the thread. Every
later message on the thread MUST have an `expires_time` no later than it. A thread opened to
complete another one, such as agent acceptance or a nested presentation, MUST NOT outlast
its parent. A step may have a shorter limit of its own, which ends only that step.

| Opening message | Longest lifetime | Shorter limits inside it |
|---|---|---|
| Sign-off `request` | 24 hours, or 7 days for `delegate` and `accept` | `sign-request`: 5 minutes by default |
| Enrollment `request` | 24 hours, or 7 days when `enrollment` is offered | `challenge`: 15 minutes, 10 for `email-code`. It limits receipt of the `response` only. `preview`: 24 hours, for receipt of the `approval` |
| `revoke`, `withdraw`, `notice` | 24 hours | none |

Refuse an opening message with a longer lifetime. Waiting for a person, for example to confirm a
fingerprint, runs to the operation deadline and not to the limit of an earlier step. At the operation
deadline the operation fails unless its effect was already committed.
[Recovery](revision-3.md#recovery) then applies.

## Status decisions

For new issuance relying on an existing certificate, grant acceptance and signing, require
**active** evidence for every relied-on credential and certificate. Recheck before committing.
Use current issuer-authorized CRLs or OCSP for non-root certificates, validating issuer,
signature, coverage and freshness. Apply local maximum age even if no next update is given.
For status lists require an authorized issuer, valid proof, exact credential URL, revocation
purpose, valid index and fresh data. See [W3C Bitstring Status List](https://www.w3.org/TR/vc-bitstring-status-list/).

| Result | Meaning | Decision |
|---|---|---|
| active | Current authorized evidence indicates good standing | Continue remaining checks |
| revoked | Authorized evidence indicates revocation | Refuse new use |
| unknown | Missing, stale, invalid, conflicting or unavailable evidence | Refuse new use and report status unavailable |

Verifiers MUST expose current status separately from file integrity and historical authority.
Missing status support is a release blocker for any operation requiring active evidence.
A conforming implementation MUST refuse when it cannot perform these checks.
Unknown never establishes authorization. Revocation requests themselves remain possible.

### Status authority

A status entry names who may sign its list in `statusListIssuer`. It is a `did:web` used only for
status, for example `did:web:example.org:status`, whose document is at
`https://example.org/status/did.json`. The same rules apply to delegation VCs, ZCAPs and consent
credentials:

1. The host, with any port, MUST be the one in the requester's `did:web`. The DID MUST differ from it, so it has a path.
2. Its document lists the status keys under `assertionMethod`. No key may appear in both that document and
   the requester's. Compare key bytes. A status key then cannot sign requests or
   revocation notices, and a requester key cannot sign status lists.
3. Before approving, the wallet resolves both documents over HTTPS, checks rules 1 and 2, and copies the entry
   unchanged into what it signs. For a consent credential the entry is already there. The wallet checks it before adding its proof.
4. To use a list, require its VC `issuer` to equal the signed `statusListIssuer`, and its proof to
   verify with an Ed25519 key that the current status document lists under `assertionMethod`.
   Never derive authority from the list URL.

To rotate a key, add the new one to the status document, sign every list again, then remove the old one.
Existing grants and consents stay valid. A list signed by a removed key gives **unknown**
until it is signed again. Changing the DID itself requires a new grant or consent.
A missing entry, a failed resolution or a mismatch also gives **unknown**.

## Requester proof

Every Sign-off `request` MUST carry `requester-proof`, including service requests in the ZCAP
profile. Enrollment uses its own CA trust rules. Verify before displaying an approval prompt
or releasing credentials. Older requesters without this proof need an upgrade.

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

It has the form of a [`proof`](#proof-attachments), with two differences:

- the `kid` is a verification method of `requester_did`, not a `did:key`;
- `attachments_sha256` covers every attachment but `requester-proof` itself.

The key MUST be an Ed25519 key that the `did:web` document lists under `assertionMethod`, by reference or embedded.
Every key listed there can speak for the requester. Keep [status keys](#status-authority) out of it.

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
| Missing proof, resolution failure or any failed check | MUST refuse (`…requester-unverified`) |


`…requester-unverified` is a new problem code, `e.p.msg.cawg-signoff.requester-unverified`.

Requester authentication applies only to this thread. All per-message proof rules still apply.
For ZCAP, `link_url` MUST be on the verified host.

### What it stops, and what it doesn't

- **Stops:** a site that names a `did:web` it doesn't control. It can't pass on a real requester's signed `request`
  either, because the statement names the DIDs of the connection it was made for.
- **Doesn't stop a passed-on invitation.** Somebody can start a session at a real requester and send its invitation to
  another person. The domain is then verified, and correct. The person has to recognize the asset, the purpose and the
  terms.
- **Doesn't stop a lookalike domain.** The proof shows which domain asks, not whether to trust it. That needs a list of
  known requesters, e.g. over TRQP.

## CA proof

Every Enrollment `challenge` MUST carry `ca-proof`, for every method including `renewal`. So MUST every `preview`, checked against
the `ca_did` of the challenge on that thread, since its body has none. It has the form of a
[requester proof](#requester-proof), with `body.ca_did` in place of `body.requester_did`, and
`attachments_sha256` covers every attachment but `ca-proof` itself. The wallet makes the same four checks
and shows the host in the same way. On a missing proof or a failed check it MUST refuse with
`e.p.msg.cawg-cert-enroll.ca-unverified`. Until the proof verifies, the wallet MUST NOT ask for a
code, present a credential or send a `response`, and until a preview's proof verifies it MUST NOT send an `approval`.

The statement names both connection DIDs, so a fake CA cannot pass on a real CA's challenge.
It can still sign with a domain of its own. See
[the wallet's checks](cawg-cert-enroll-1.0.md#ca-authentication) for what stops that.
