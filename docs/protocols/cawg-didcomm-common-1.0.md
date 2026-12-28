# CAWG DIDComm security and message conventions 1.0

**Status** Draft revision 3. This document defines shared rules and introduces no message family.

| Document | Scope |
|---|---|
| [Certificate Enrollment](cawg-cert-enroll-1.0.md) | Issue, renew and revoke participant and agent certificates |
| [Sign-off and X.509 Delegation](cawg-signoff-1.0.md) | Approve an asset, accept a grant and authorize consent |
| [Identity Assertion Assembly and Verification](cawg-identity-assertion-1.0.md) | Build and verify the X.509 manifest |
| [ZCAP Delegation](cawg-zcap-delegation-1.0.md) | Authorize an ICA service using the Sign-off message family |

## Migration

These are proposed requirements for the provisional 1.0 drafts. Existing implementations may
lack mandatory proofs, agent acceptance, assurance checks and status validation. Revision 3
is wire-incompatible with the earlier drafts. Keep existing PIURIs for coordinated draft
testing only. Peers MUST agree on this revision before exchanging messages, through deployment
configuration or an explicit capability agreement. Refuse incompatible peers. A published
earlier version requires a new PIURI before deployment. Never silently fall back.

Revision 3 changes signed statements, cosign evidence and delegation validation.
For ZCAP, negotiate the [signed status issuer](cawg-zcap-delegation-1.0.md#status-authority) and [explicit attribution](cawg-zcap-delegation-1.0.md#attribution)
before exchanging grants. Never interpret an older grant without attribution as
permission to publish. Require fresh approval for a change of disclosure.
The default applies only in the wallet before approval. The signed ZCAP grant
body always includes `attribution`. The authcrypted ack echoes it. The capability
proof inside `delegation` remains covered by the attachment digest in both modes.
The certificate-backed delegation VC uses its existing public form without this field.
Revision 2 proofs cannot be upgraded by adding fields. Start new threads after negotiation.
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


Use the family PIURI followed by `/proof` as the statement type. Require integer revision 3 in the statement. Require id, type, from, a single-element
to array, created_time and expires_time on every application message. Times are integer
Unix seconds UTC. Require created_time <= now < expires_time for first processing.
Include thid and pthid exactly when present, never null. Validate parent IDs against
the invitation or parent exchange. Replies cannot extend the applicable operation deadline.
Retain the original signed request alongside approval proofs for audit.
Preserve the wire values
of the listed message fields. Use unpadded base64url and a detached JWS over JCS(statement).
Require unique attachment IDs, exactly one of each required proof, and no unexpected proof IDs.
Both signers of a two-proof message MUST sign the same statement. Exclude only the IDs below
when computing `attachments_sha256`. Include every other attachment's complete `data` object.

| Message | Required and excluded IDs | Authorized keys in order |
|---|---|---|
| Enrollment response | `proof` | CSR key |
| Renewal response | `proof`, `prior-proof` | New CSR key, old leaf key |
| Enrollment revoke | `proof` | Applicant leaf or configured CA notification key, according to sender |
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
Body fields use K. This applies equally to prior-proof and notification keys. Enrollment also permits ES256 for P-256. Reject failure
with the family's `…key-binding` or the more specific requester error below.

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
