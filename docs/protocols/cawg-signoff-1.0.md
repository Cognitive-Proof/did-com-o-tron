# CAWG Sign-off and X.509 Delegation 1.0 (DIDComm v2)

**Draft revision 3.** See [common conventions and migration](cawg-didcomm-common-1.0.md). Examples omit some required envelope fields and proofs.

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

Direct and certificate-delegated file signatures use **`cawg.x509.cose`**.
Both ZCAP attribution modes use **`cawg.identity_claims_aggregation`**, even
when a certificate identifies the principal to the delegation service. Consent travels in
`cawg.consent` (consent-a-tron's model). `delegate` has two forms:

| Form | For | The permission | In the file |
|---|---|---|---|
| credential (the default) | a person with a CAWG certificate | a `CawgDelegationCredential` | a proposed `cawg.delegation` assertion |
| [ZCAP](cawg-zcap-delegation-1.0.md) | a certificate or W3C card holder using a delegation service | a ZCAP | evidence in the service's identity claims aggregation (ICA) credential |

CAWG certificates default to public attribution. The certificate-backed delegation
VC is always public in the file. Only ZCAP offers certificate holders an explicit
pseudonymous option. Before approving the credential
form, show the principal certificate, its email or DID, the agent and the scope that will be public.
For ZCAP follow the [attribution rules](cawg-zcap-delegation-1.0.md#attribution).
W3C card holders choose public or pseudonymous for each grant.

**Implementation:** nothing implements all of revision 3 yet. did-com-o-tron implements `direct`, `delegated` and the credential form
of `delegate` with agent acceptance, the status authority and the certificate status checks, against a CRL. It has no `withdraw` and doesn't send
asset evidence [with the request](#evidence-before-consent),
and keeps its [receipts](revision-3.md#recovery) in memory, as it does its connections: after a restart, wallets need new
invitations. As the [principal identifier](#principal-identifier) it accepts `mailto:`, `did:key`, and a `did:web` that the certificate
names. It refuses any other DID, so that whoever reads the file later can check the identifier without resolving anything.
did-com-o-tron doesn't implement the ZCAP form over DIDComm. The Utopia Delegation Service (`utopia-delegate`) takes ZCAPs on its web page only.

Why a dedicated protocol: the wallet can present the proposed sign-off (thumbnail, terms,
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
| `accept` | remote agent | `acceptance` → `ack` | Countersigned delegation before first use |
| `delegated` | agent | `consent` → `sign-request` → `signature` → `ack` | Identity signed by the agent's cert; `cawg.delegation`; optional consent cosigned by the agent with the delegation as evidence |
| `identify` | anyone | `consent` → `ack` | The requester knows the person's certificate or identity card, and that they hold its key |
| `cosign` | the one who asks for consent, or one who gives it | `consent` → `ack` | Consent credentials with the wallet's proof added |

Other messages: `notice` (requester → principal), `revoke` (grant, either party), `withdraw`
(consent, wallet → issuer; the requester does not send it), `decline`, and Report Problem 2.0.

## Principal identifier

A consent subject and a grant's `principal` name the person by one identifier, which their certificate has to support.

| The certificate | Identifier | Check |
|---|---|---|
| has an email (`rfc822Name` SAN) | `mailto:` and that email | The email is in the certificate, else `…email-mismatch`. A DID is refused here |
| has no email | a DID | The DID is bound to the certificate's key, as below |

When a [certificate has no email](cawg-cert-enroll-1.0.md#request), never put the person's private email in a consent or grant
instead. Both are public in the file.

**DID binding.** Any DID method that both sides support will do.

- `did:key`: the DID MUST be the one for the leaf's key. Nothing needs resolving.
- Any other method: resolve the DID and require the leaf's key under `assertionMethod` in its document. Compare
  key bytes. If the leaf has DIDs in `uniformResourceIdentifier` SANs, the identifier MUST be one of those, compared exactly.
- Use the bare DID, without path, query or fragment. Never use a connection's `did:peer`.
- Refuse a DID that isn't bound with `…did-mismatch`. Refuse an unsupported method or a failed resolution with `…did-unavailable`.

A DID document can change, so check the binding when a consent or grant is signed, when it is received, and again right
before each use of a grant. Once the document no longer lists the key, the grant can't be used, even if the certificate names the DID.

**What a later verifier can tell:**

| The identifier is | Evidence in the file |
|---|---|
| a `did:key` | the key itself |
| a DID that the certificate names | the CA checked the binding at issuance |
| any other DID | none. Resolve it now. If that fails or the key isn't listed, report the DID as unverified. The certificate and its key are still verified |

So a wallet SHOULD ask for a DID that can change to be [named in the certificate](cawg-cert-enroll-1.0.md#a-did-in-the-certificate),
or use the `did:key`. The policy doesn't allow a DID in the certificate yet: [#13](https://github.com/decentralized-identity/cawg-certificate-policy/pull/13) proposes it at LOA1 and [#20](https://github.com/decentralized-identity/cawg-certificate-policy/pull/20) at LOA2.

A DID shows control of a key. It doesn't prove a name, or a right to the domain in a `did:web`: show the certificate's
verified name beside it. It doesn't hide links between files either, because each carries the same certificate. For separate pseudonyms
use a separate certificate, key and DID for each.

A certificate can show a [professional name](cawg-cert-enroll-1.0.md#professional-name) in `pseudonym` instead of a legal name. Wherever the requester, the wallet or a verifier
shows that name to a person, it MUST say that it is a professional name, and MUST NOT present it as a legal one. As with any name, it is never matched.

## Message flows

```
direct / delegated                          delegate
requester              wallet               requester              principal
 │── request ─────────▶│                     │── request ──────────▶│
 │◀───────── consent ──│ signed, x5c,        │◀────────── grant ────│ signed, delegation VC
 │   (delegated: + delegation VC)            │   remote acceptance if flow 3
 │                                           │── ack ──────────────▶│ countersigned VC
 │   builder.sign() starts                   │
 │── sign-request ────▶│                     │   … per asset (flow 2b / 3) …
 │◀─────── signature ──│                     │── notice ───────────▶│
 │── ack ─────────────▶│                     │◀────────── revoke ───│ (or ──▶)
```

Threading: `thid` = the `request` `id`. Every `request` MUST carry the OOB invitation
`id` as `pthid`. Check it against the invitation for that connection, including the
agent's own invitation on an acceptance thread. `notice`, `revoke` and `withdraw` start their own threads and name the
grant or credential by id.

## Messages

Apply the [proof rules](cawg-didcomm-common-1.0.md#proof-attachments) and
[requester authentication](cawg-didcomm-common-1.0.md#requester-proof) to every exchange.
For requester-initiated revocation, verify `proof` with a current method of the requester DID recorded at grant
time. For principal revocation use the VC issuer or the original ZCAP grant’s `signer_key`, including for pseudonymous grants.

### `request`
`type: https://cawg.io/protocols/cawg-signoff/1.0/request`

```jsonc
{
  "id": "6a1f…",
  "type": "https://cawg.io/protocols/cawg-signoff/1.0/request",
  "pthid": "<oob invitation id>",
  "expires_time": 1765300000,
  "body": {
    "mode": "direct",                      // "direct" | "delegate" | "delegated" | "accept" | "identify" | "cosign"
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
      "principal": "mailto:b@example.com",                        // delegated or accept: whose grant (or a DID)
      "scope": {
        "domain": "asset",                 // or "identity"
        "production": "urn:example:production:summer-shoot",
        "uses": ["editorial", "archival"]  // see "Uses"
      },
      "valid_from": "2026-12-08T00:00:00Z",
      "valid_until": "2027-01-08T00:00:00Z",                      // ≤ 31 days
      "status": {                                                  // the entry the requester assigned
        "statusListCredential": "https://did-tron.cognitive-proof.com/status/delegations-1",
        "statusListIssuer": "did:web:did-tron.cognitive-proof.com:status",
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
- **Uses.** `scope.uses` and the `use` of an asset share one set of names, compared exactly: what the asset is for,
  as in a consent's `permittedUses` (`editorial`, `archival`), plus `aiTraining`, `digitalReplica` and
  `consent.withdraw`. Don't add a prefix such as `consent.`: the name would never match a consent.
- **Domain.** `scope.domain` says whose consent an agent may give: `identity` for the person's own name and likeness,
  `asset` for the rights in the asset. A consent's `consentDomain` MUST be equal to it. A grant has one domain, so for both the
  person gives two grants.
- In `direct` and `delegated` mode the **issuer** of the consent VC is the requester's Ed25519 key as a `did:key` (verifiers resolve
  `eddsa-jcs-2022` proofs by `did:key`). The requester's `did:web` lists it in `alsoKnownAs`. In `cosign` the issuer is the
  wallet that asks for the consent, see [`identify` and `cosign`](#identify-and-cosign).
- The `agreement` attachment carries the salt and private agreement behind `privateTermsDigest`.
  Require `alg: "sha256"`. Generate a fresh random 32-byte salt for each agreement.
  Encode salt and digest in canonical padded standard Base64. Decode the salt,
  concatenate its raw bytes with UTF-8 JCS(agreement) without a separator and
  hash with SHA-256. The wallet MUST show the agreement and refuse any malformed
  encoding, unsupported algorithm or digest mismatch. Apply this to every
  `agreement-N` independently. Keep the salt and agreement out of public outputs.
- In `direct` mode the wallet MUST refuse consent whose subject isn't its certificate's
  [principal identifier](#principal-identifier) (`…email-mismatch`, `…did-mismatch`). The requester has to know it before
  it issues the consent, for example from an earlier `identify`.
- The **consent VC** follows consent-a-tron's schema (`https://cawg.io/consent/schemas/…`). It is
  bound to the asset's **expected C2PA hard-binding hash**, its subject is the
  [principal identifier](#principal-identifier), and it already carries the issuer's `eddsa-jcs-2022` proof. Validate it
  by its [stage](#stages-of-a-consent-credential). If it can be withdrawn, its
  `credentialStatus` has a `statusListIssuer`, its `@context` includes `https://cawg.io/delegation/status/v3`,
  and the [status authority](cawg-didcomm-common-1.0.md#status-authority) rules apply. This holds for `cosign` too.
- The wallet MUST show the purpose, `requester_did` ([verified](cawg-didcomm-common-1.0.md#requester-proof)),
  and all applicable fields before approval. For file requests show the thumbnail,
  assertion summaries, roles and any public consent terms. For VC delegation show
  the agent, scope, period and public principal identity, including the email or DID. For ZCAP follow the
  [attribution prompt](cawg-zcap-delegation-1.0.md#attribution).
- Thumbnail ≤ 256 KB.
- An announced assertion MAY carry `content`: the assertion's content, as the JSON form of its CBOR. The requester MUST
  give `content` for `cawg.registry`, and the wallet MUST refuse (`…payload-mismatch`) a `request` that announces
  `cawg.registry` without it. The wallet shows what `content` says (for `cawg.registry`, each registry URL) in place of,
  or beside, the summary. See "Checked assertions" under `sign-request`. `content` is for CBOR assertions only:
  `cawg.consent` and `cawg.delegation` are JSON, so below the highest assurance level the wallet may see only the credential.

#### Asset digests

Both file digests use unpadded base64url of SHA-256 over the entire byte stream.
`asset.sha256` covers the original upload before modification. `asset_sha256`
in a signed ack and VC notice covers the completed signed file, including the
manifest. Compute both output fields from the same final bytes. Never substitute
the upload digest. A wallet verifying the file MUST compare this output digest.

`asset.binding` and credential `assetBinding` instead describe the format-specific
hard binding with its declared exclusions and algorithm. Their hash uses the
consent schema’s standard Base64. Each assertion reference hashes its JUMBF
superbox payload as described under [Checked assertions](#checked-assertions).
These four values serve distinct checks even when their algorithms coincide.

#### Stages of a consent credential

The [schema](../../schemas/cawg-consent-credential.schema.json) describes a finished credential, which for identity consent has at least two proofs. Before that
it is validated in two parts: the credential without its `proof` member against the schema, and the proofs by this table.

| Stage | `proof` | Where |
|---|---|---|
| Draft | none | The first `cosign` request |
| Issued | an array of exactly one, by the `issuer` | The `request` in `direct` and `delegated`, the first `cosign` reply, the second `cosign` request |
| Finished | the same one, and after it the participant's | The `consent` reply, the second `cosign` reply, and the file |

A finished credential MUST fit the whole schema. Refuse one at another stage than its place in the exchange calls for (`…consent-tampered`).

#### Evidence before consent

The `consent` reply already holds the person's finished consent. So whatever they need to see before they consent has to be in the `request`: a
`sign-request` comes too late for that.

- A `request` with a `consent` MAY carry `asset-layout` and the hard-binding payload, both or neither, in the form of
  [wallet assurance](#wallet-assurance). The `requester-proof` covers them.
- The wallet checks them as for **Verified asset**, and that the consent's `assetBinding` is that hard binding, before it adds its proof. On a mismatch it refuses
  (`…payload-mismatch`) and releases no proof.
- Without them the consent is given at **Preview**. If the person or the wallet's policy requires Verified asset for consent, the wallet
  MUST refuse the `request` (`…payload-mismatch`).
- The `sign-request` doesn't repeat what the `request` carried. Its hard-binding reference MUST be the hash of that payload. Refuse an attachment that is in both.
- The level of the consent and that of the file signature are separate. Display and record each. The highest level can't be reached for the consent, since the
  other assertions aren't final yet.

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
  `https` URL (the requester's opaque id for this person), the wallet's own `did:key`, or
  its certificate's [principal identifier](#principal-identifier). An `https` subject MUST be on the verified requester's host. It says nothing about
  who the person is, so a verifier takes that from `signerIdentity` in the proof.

For both cosign stages require `asset.binding` in the [consent schema](../../schemas/cawg-consent-credential.schema.json)
assetBinding format. Require exact bindingType, alg and equal decoded hash bytes in every
VC. This comparison alone gives only Preview. Display and record the
[wallet assurance level](#wallet-assurance) before adding any proof. At Preview explicitly
state that the binding to the displayed asset is unverified. For Verified asset include
`asset-layout` and the hard-binding payload in the signed request. Independently obtain
the original, apply the layout and rendering checks below and compare the recomputed
binding to every VC. Use the requester proof attachment digests for transport integrity
since no Sig_structure exists here. Refuse mismatches at every level. Refuse if policy
requires Verified asset and assertions because no final assertion references exist yet.
At later file signing recheck the binding against the actual hard binding before use.

The issuer here is a wallet, and the one who consents may have no connection with it. The requester that ran the `cosign` therefore keeps the issuance record and
controls the status list, and takes the [`withdraw`](#withdraw-signed-wallet--consent-vc-issuer).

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
1. **Key binding:** the `proof` verifies and its protected `kid` identifies `signer_key` by the common fragment rule.
   Match that key to the leaf or, for card answers, the verified card subject.
2. For certificate answers the chain meets local certificate policy and verifies to an accepted root, is in validity and is not revoked. We do our own checks
   and don't rely on c2pa-rs alone. Apply [status decisions](cawg-didcomm-common-1.0.md#status-decisions)
   at receipt and immediately before signing or committing. Refuse revoked certificates
   with `…untrusted-cert` and unknown status with `…status-unavailable`. Apply the same
   active-status requirement to card answers. The reference signer's single-issuer test
   profile reads a complete direct DER CRL of each issuer in the chain at each chain check. Require an
   authorized signature, matching issuer, thisUpdate no more than 24 hours old
   (reject at 24 hours) and nextUpdate strictly in the future. Missing, stale,
   malformed or unsupported evidence blocks use. See [configuration](../../README.md).
3. **Consent:** the VC is unchanged except for the added proof, and the new proof verifies with
   `signer_key`.
   - `direct`: the consent subject is the cert's [principal identifier](#principal-identifier) (for an email, the consent-a-tron rule).
   - `delegated`: the consent's subject is the principal and it names the delegation as `evidence`
     (the requester issued it that way, and checked consent uses ⊆ delegation uses before sending).
4. **Delegation** (`delegated`): `signer_key` = `credentialSubject.id`; the returned VC is the
   relayed one, unchanged, with both proofs intact; the proofs are
   the principal's, then the agent's; and, checked again right before signing, now is within the
   window, the status bit is clear (live) and the scope covers the request (exact domain/production,
   uses ⊆), an attached consent has the same domain, and a DID `principal` is still [bound](#principal-identifier) to the principal's certificate.

In `delegated` mode the `request` also carries:
- `delegation`: `{ agent, principal, scope (the use needed for this asset), valid_from, valid_until,
  status }`, and the `delegation` attachment (the stored VC);
- `cawg.delegation` among the announced `assertions`.

The agent MUST refuse (`…delegation-invalid`, `…out-of-scope`) unless the VC names it as subject and
the request's principal, has no onward delegation, is signed by its issuer (and by itself),
is valid now, and its scope covers the requested use. If consent is attached, its subject must be
the principal, its evidence a delegation to this agent, its `consentDomain` that of the scope, and its uses within the scope. The `ack`
carries `grant_id`, and the principal gets a `notice` naming the agent.

The requester then builds the manifest and starts signing, as
[CAWG Identity Assertion Profile 1.0](cawg-identity-assertion-1.0.md) describes.

### `sign-request` (`direct`, `delegated`)
`type: …/sign-request`, with `expires_time` (default +300 s, and never past the `request`'s).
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
- the `x5chain` in the protected header is the chain it sent.

It must refuse a `sign-request` that has no prior `consent` in the thread or that arrives after
`expires_time`. From hashes alone the wallet can't check what an assertion says, so for assertions
announced with `content` the requester sends their bytes as well.

#### Wallet assurance

For direct and delegated signing the wallet MUST display and record the highest level it
actually checked before releasing a signature. Show preview limitations at initial approval.
Never raise the level on the requester's word. If policy or the person requires a higher
level, refuse missing evidence. A mismatch always aborts (`…payload-mismatch`).

| Level | Evidence required |
|---|---|
| Preview | Show the supplied thumbnail and summaries as requester claims. The upload digest alone does not verify the preview or output. |
| Verified asset | Independently obtain and render the original, check `asset.sha256`, and verify the exact proposed asset layout and hard binding as below. |
| Verified asset and assertions | Also validate every other referenced assertion's bytes and meaning against what the person approved. |

This section is about the file signature. For a consent in the same exchange see [evidence before consent](#evidence-before-consent).

For verified levels the requester supplies `asset-layout` (binary candidate with reserved
manifest space) and the hard-binding assertion payload under its label, using the box
encoding below. The wallet MUST check the payload hash against the signed reference,
validate format-specific exclusions, recompute the binding over the candidate, match
the consent asset binding when present and verify the candidate preserves the approved
original outside permitted manifest changes. Render the candidate for approval. Unsupported
formats cannot qualify. The upload digest and assertion reference digest are distinct.

For the highest level supply each assertion payload under its unique label. Apply the CBOR
checks below or the corresponding JSON box and label checks, comparing the decoded VC
or delegation with the approved credential, proofs, use and status evidence. Present any
additional contents for approval. Summaries alone never qualify. Reject nonempty
`external_aad`, missing protected `x5chain`, or multiple hard bindings at every level.

For JSON references hash the complete superbox payload as in step 1 below.
Require exactly one jumd with JSON UUID `6A736F6E-0011-0010-8000-00AA00389B71`,
the exact label and any applicable salt, then one json box. Validate all lengths,
reject trailing bytes, invalid UTF-8 and duplicate JSON names. Validate the decoded
assertion against its profile, compare embedded credentials including proof arrays by
JCS equality with the approved versions, and independently check scope, use, binding
and status where applicable. Reject unsupported semantics at the highest level.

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
This is the credential form. For the other, see [ZCAP delegation](cawg-zcap-delegation-1.0.md).

`type: …/grant`. Attachment: a W3C VC 2.0 **delegation credential** with an `eddsa-jcs-2022` proof by
the principal's `did:key`:

```jsonc
{
  "@context": ["https://www.w3.org/ns/credentials/v2", "https://cawg.io/delegation/v1", "https://cawg.io/delegation/status/v3"],
  "type": ["VerifiableCredential", "CawgDelegationCredential"],
  "id": "urn:uuid:…",
  "issuer": "did:key:z6Mk…principal",
  "validFrom": "2026-12-08T00:00:00Z",
  "validUntil": "2027-01-08T00:00:00Z",
  "credentialSubject": {
    "id": "did:key:z6Mk…agent",                             // the agent certificate's key
    "principal": "mailto:b@example.com",                    // the principal identifier: the cert's email, or a DID
    "scope": { "domain": "asset", "production": "urn:example:production:summer-shoot", "uses": ["editorial", "archival"] },
    "onwardDelegation": false
  },
  "credentialStatus": {
    "id": "https://did-tron.cognitive-proof.com/status/delegations-1#4821",
    "type": "BitstringStatusListEntry", "statusPurpose": "revocation",
    "statusListCredential": "https://did-tron.cognitive-proof.com/status/delegations-1",
    "statusListIssuer": "did:web:did-tron.cognitive-proof.com:status",
    "statusListIndex": "4821"
  },
  "evidence": [{ "type": "CawgSignoffRequest", "request": "<request id>", "challenge": "<echo>" }]
}
```

The `grant` message also carries the principal's `x5c` (same key-binding rule as `consent`), so the
grant can be tied to a verified identity.

The credential is fully determined by the `delegate` request: the wallet fills in only `id` (a fresh
`urn:uuid`), `issuer` (its `did:key`), `principal` (its certificate's [principal identifier](#principal-identifier)) and the
`evidence` (the request id and challenge). The wallet MUST refuse (`…delegation-invalid`) a request
whose window is longer than 31 days or already over, whose scope is malformed, or that carries an
`asset` or `consent`. If the certificate has no email and several DIDs would do, the person picks one. The wallet
shows that it will be public.

The requester checks the proof, that the credential is exactly the one it asked for (scope, window,
agent, status entry, evidence), the challenge, the key binding and the [principal identifier](#principal-identifier).
The requester MUST verify the principal's chain, assurance and current status. In flow 2
it adds its agent proof locally. In flow 3 it MUST complete the following exchange first.
Until both proofs verify the grant is pending and cannot authorize consent or signing.

For a VC grant the body is `{challenge, signer_key}` as in consent, with the
principal key. Attach the VC as `delegation`, plus `x5c` and `proof`.
Use [durable receipts](revision-3.md#recovery) for both threads.

### Remote agent acceptance

1. On the agent connection start a new `request` with `mode: "accept"`, a fresh challenge,
   expiry, purpose, requester DID, X.509 policy and the original delegation parameters
   including principal. Attach the principal-signed VC as `delegation` and chain as
   `principal_x5c` using the `x5c` encoding. Omit asset and consent. Keep the principal
   thread open. The acceptance `request` cannot outlast the original one ([deadlines](cawg-didcomm-common-1.0.md#deadlines)).
2. The agent checks requester authentication, principal chain and [identifier](#principal-identifier), issuer proof,
   exact parameters, its own subject key, status, no onward delegation and a positive
   window of at most 31 days that has not ended. Future grants remain unusable until
   `validFrom`. Show the principal, scope and dates and require approval.
3. Return a signed `…/acceptance` with body `{challenge, grant_id, signer_key}` echoing the
   challenge, VC ID and agent DID key. Attach `x5c`, `proof` and the unchanged VC with
   exactly one agent proof appended as `delegation`.
4. The requester checks the agent chain, status, leaf and proof against the named agent,
   thread, challenge, grant ID, expiry, unchanged VC and both credential proofs. Recheck
   principal and grant status, and a DID's binding, before activation. A decline, timeout or failed check ends
   both threads without activation. Report failure to the principal. On success store the
   countersigned VC and send `granted` with that VC on both threads.

Only after activation may the requester issue consent embedding this exact VC. Reject any
later substitution or new proof. The same rule applies to locally countersigned grants.

### Status authority

The requester hosts the list and puts its status DID in `delegation.status.statusListIssuer`. The
principal wallet applies the [status authority](cawg-didcomm-common-1.0.md#status-authority) rules and
copies the value to `credentialStatus.statusListIssuer` before signing. Both credential
proofs cover it. Apply [status decisions](cawg-didcomm-common-1.0.md#status-decisions)
to the grant and to both participant and agent chains before each use.
Existing grants without a `statusListIssuer` require reissuance for new use. Use the
[credential schema](../../schemas/cawg-delegation-credential.schema.json)
and append the [revision 3 context](../../schemas/status-list-issuer-v3.jsonld)
after the delegation context. Resolve the extension from this pinned local copy during
draft testing.

### `notice` (requester → principal)
`type: …/notice`. Body: `{ "grant_id", "asset_sha256", "manifest_label", "signed_at", "agent" }`.
Sent for every asset signed under a grant, so the principal can audit and revoke. It is
informational and needs no reply. For a ZCAP the body [differs](cawg-zcap-delegation-1.0.md#after-the-grant).

### `revoke` (*signed*; either party)
`type: …/revoke`. Body: `{ "grant_id", "reason"? }`. From the principal it MUST carry a proof by the
grant's issuer `did:key` (for a ZCAP, by the original `signer_key` in both attribution modes), else `…key-binding`; the requester sets the status bit, keeps the signed
message and replies `ack` (`status: "revoked"`, `grant_id` copied from the request). From the requester it tells the principal the grant
was revoked on its side (the status bit is already set) and needs no reply. Assets already signed
are not withdrawn.

For both grant formats store the verified requester DID and original request ID with
the grant. A requester notification MUST include `request_id` in the body and a
`proof` by a currently authorized Ed25519 assertionMethod of that stored DID.
Apply requester proof resolution to the stored DID, excluding only `proof`.
Require matching grant, request ID and authenticated requester connection. Refresh
the DID document before accepting a rotated key. Reject removed keys, resolution
failure or mismatches with `…key-binding`. Rotation never changes the status authority.
Check authoritative status independently. A notification alone cannot establish
current status. A principal request omits request_id.

### `withdraw` (*signed*; wallet → consent VC issuer)
**Not implemented:** did-com-o-tron has no handler for it.

The wallet asks the requester that issued the W3C consent credential, or that ran the `cosign` for it, to revoke it. Below, "the issuer" is that requester.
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

   Check this first. The issuer rejects an unknown `consent_id`, a failed proof and a proof by any
   other key alike with `…key-binding`, so that the reply does not reveal which credentials exist.

   An agent's proof is accepted only if the agent also holds a currently valid delegation that includes `consent.withdraw` in
   `scope.uses` and has the same `issuer` key, `principal`, agent key, `scope.domain` and `scope.production` as the one in the
   consent's `DelegationEvidence`. That can be the same delegation or a later one. One for another production or domain doesn't count,
   even from the same principal (`…out-of-scope`). Nothing here limits the principal, who can always withdraw. Only after the proof has verified with the
   agent key recorded for that VC may the issuer answer with the applicable delegation error:
   that agent already knows the credential.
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
"attribution"?, "delegation_url"?, "link_url"?, "manifest_label"?, "asset_sha256"?, "identity_label"? }`. For `granted`, `grant_id` is the
credential `id` and the `delegation` attachment is the countersigned delegation VC (for a ZCAP, `grant_id` is
its `id`, `attribution` MUST echo the grant for ZCAP only, `delegation_url` is where the agent gets it, `link_url` is where the person [links the wallet](cawg-zcap-delegation-1.0.md#linking-the-wallet), and nothing
is attached). `consent_id` is
required only on the `revoked` ack that answers a `withdraw`. A revoked ack
MUST contain exactly the matching request identifier (`grant_id` for revoke,
`consent_id` for withdraw) and status. Reject a mismatch even on the correct thread.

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

The ack confirms assertion contents only. See [wallet confirmation](cawg-identity-assertion-1.0.md#wallet-confirmation) for file inclusion.

### Errors (Report Problem 2.0)
`e.p.msg.cawg-signoff.expired`, `…invalid-challenge`, `…requester-unverified`, `…untrusted-cert`, `…key-binding`,
`…email-mismatch`, `…did-mismatch`, `…did-unavailable`, `…consent-tampered`, `…delegation-invalid`, `…delegation-revoked`,
`…status-unavailable`, `…revocation-unavailable`, `…revocation-failed`,
`…out-of-scope`, `…payload-mismatch`, `…assertion-mismatch`, `…unsupported-mode`, `…too-large`, `…timeout`.

`e.p.me.cawg-signoff.signing-failed`: the requester couldn't finish signing for a reason of its own, not because
of anything the wallet sent. Nothing was signed off.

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
  // what this asset is for: the grant's domain and production, and a subset of its uses
  "use": { "domain": "asset", "production": "urn:example:production:summer-shoot", "uses": ["editorial"] }
}
```

### Consent under a delegation

An agent may give consent on the principal's behalf. The consent credential is issued as usual (the
requester's issuer proof) with the delegation as its `evidence`, added before the issuer signs:

```jsonc
"evidence": [{ "type": "DelegationEvidence", "delegationCredential": { /* the countersigned delegation */ } }]
```

The agent adds the participant proof. Its subject is exactly the delegation's `principal`. Its `consentDomain` is exactly the delegation's `scope.domain`. Its uses are its
`permittedUses`, plus `aiTraining` and `digitalReplica` when it allows them, and they must all be in
the delegation's `scope.uses`. The requester refuses anything else (`…out-of-scope`,
`…email-mismatch`, `…did-mismatch`) before signing.

### Verifier: human → agent → consent

1. **Principal:** `principal_x5c` chains to the CAWG root; its key is the delegation's `issuer`; `credentialSubject.principal`
   is its email, or, when it has none, a DID checked as in [what a later verifier can tell](#principal-identifier).
2. **Delegation:** the profile (type, context, no onward delegation, a window of at most 31 days) and
   the proof set: valid proofs by the issuer, then by `credentialSubject.id`.
3. **Agent:** the identity assertion that references `cawg.delegation` validates and its signer key
   is `credentialSubject.id`. `use` is within the scope. `status_check` is an `active` check inside
   the window (the signer's claim: without a trusted timestamp, authority *at signing time* is
   undetermined). The current status is checked live where the list is reachable.
4. **Consent** (each credential in `cawg.consent`): covered by the same identity assertion; its
   evidence is this delegation; its subject is the principal; a valid participant proof by the agent;
   its `consentDomain` that of the scope; its uses within the scope; given inside the window.

When the chain holds, consent-a-tron's participant checks (which expect the participant to have signed
the identity assertion) are superseded. did-com-o-tron reports these checks as
`cawg.delegation.*` and `cawg.delegation.consent.*`.

The codes, each reported pass or fail:

| Step | Codes |
|---|---|
| Principal | `cawg.delegation.principal_verified`, `cawg.delegation.principal_did_unverified` (the DID's binding couldn't be shown: reported, but doesn't fail the asset) |
| Delegation | `cawg.delegation.profile_valid`, `cawg.delegation.signatures_valid` |
| Agent | `cawg.delegation.agent_match`, `cawg.delegation.use_in_scope`, `cawg.delegation.in_window` |
| Status | `cawg.delegation.not_revoked` or `cawg.delegation.revoked` (the list was read), `cawg.delegation.status_unchecked` (it wasn't: reported, but doesn't fail the asset) |
| Consent | `cawg.delegation.consent.referenced`, `.delegation_evidence`, `.subject_is_principal`, `.agent_proof`, `.domain_in_scope`, `.uses_in_scope`, `.in_window` |


Verify the status list against the signed [status authority](#status-authority). Report unknown as
`cawg.delegation.status_unchecked` and leave current authority undetermined.
The earlier implementation trusted the list URL alone. Its passing cases do not
establish conformance to these revised checks.

## Appendix: later / not planned

- **`ica` mode:** the requester as CAWG Identity Claims Aggregator from a VP, for a person who signs their own file.
  This suits wallets without CAWG certs. It is deferred. For an agent that signs for them, see
  [ZCAP delegation](cawg-zcap-delegation-1.0.md).
- **`cawg.did.cose`:** not a CAWG `sig_type` and not planned.

## Security considerations

- **Replay:** single-use `challenge`, `expires_time`, authcrypt, and signing of `consent`, `grant`,
  `revoke` and `withdraw`.
- **Key binding.** Apply the [proof table](cawg-didcomm-common-1.0.md#proof-attachments).
  For ZCAP, bind `signer_key` to the card holder or certificate leaf. Only
  pseudonymous grants require a separate principal key and proof attachment.
- **Consent spoofing:** the requester supplies the thumbnail and summaries. `asset.sha256` allows
  cross-checking. Who the requester is can only be verified from its [proof](cawg-didcomm-common-1.0.md#requester-proof).
- **Blind signing:** the wallet checks the structure of `to_be_signed`, and the contents of the
  assertions announced with `content`. At preview level other assertions may have only hashes and summaries.
- **Identifier spoofing:** anyone can write any DID into a request or a document. Only the [binding check](#principal-identifier) ties
  it to the certificate. Resolving a DID contacts its host, which learns that it is being used.
- **Delegation abuse:** Both forms require live status checks, no onward delegation and
  a per-use `notice`. VC grants require exact domain and production, a subset of
  permitted uses and at most 31 days. ZCAP grants require named roles and allow
  at most 7 days for AI agents or 90 days for humans and organizations.
- **Custodial agent (flow 2):** the requester's agent key can sign as the principal within scope. Keep
  it in KMS, authorize it via TRQP, and log every use.
- **Privacy:** manifests are public. Consent private terms stay as a digest. Certificate delegation VCs expose scope, DIDs and the principal's email or DID. For ZCAP apply the [public evidence rules](cawg-zcap-delegation-1.0.md#public-evidence).
