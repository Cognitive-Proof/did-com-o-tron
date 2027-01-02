# CAWG Identity Assertion Assembly and Verification 1.0

**Status:** draft
**Applies to:** the requester in [CAWG Sign-off 1.0](cawg-signoff-1.0.md), using a certificate from
[CAWG Certificate Enrollment 1.0](cawg-cert-enroll-1.0.md).
**Implementation:** `server/crates/signer` (`Engine::sign_edit_with_assertions`, `sig_structure.rs`,
`wallet.rs`), on c2pa-rs 0.92 (`IdentityAssertionBuilder`, `X509CredentialHolder`).

**Draft revision 3.** See [common conventions and migration](cawg-didcomm-common-1.0.md). Examples omit some required envelope fields and proofs.

## Purpose

Enrollment and Sign-off move messages between wallets, the CA and the requester. This one says
what the requester **writes into the C2PA manifest** once a sign-off has succeeded: which assertions,
in what order, with which contents, and how the wallet's signature becomes a `cawg.identity`
assertion that a CAWG validator accepts.

It is a profile of the CAWG Identity Assertion specification (`cawg.x509.cose` signatures), not a new
assertion type. Where this document and the CAWG spec differ, the CAWG spec wins, and this document
is a bug.

This X.509 path always exposes the signer chain. A delegated file also
exposes the principal chain through `cawg.delegation`. Report the agent as
signer and the verified principal separately. A certificate presented privately
to a ZCAP service does not select this path. Apply the [ICA evidence rules](cawg-zcap-delegation-1.0.md#public-evidence)
to ZCAP files, including public certificate grants.

## Inputs

What the requester has when it starts building the manifest, and where each piece comes from:

| Input | From | Used for |
|---|---|---|
| Asset bytes and format | the upload | the parent ingredient and the hard binding |
| Announced assertion labels | `request.body.assertions` (Sign-off) | `referenced_assertions` |
| Roles | `request.body.role` | `signer_payload.role` |
| Signer chain (`x5c`) | `consent` (Sign-off) | the COSE `x5chain` header |
| Signer key | `consent.body.signer_key` = the leaf certificate's Ed25519 key | checking the wallet's signature |
| Cosigned consent VC | `consent` attachment `consent` | the `cawg.consent` assertion |
| Delegation VC and status check | `consent` attachment `delegation`, the status list | the `cawg.delegation` assertion (`delegated` mode, flow 2) |
| Claim signer | the requester's own C2PA signing key and chain (`pki/`) | the claim signature |

For local flow 2 substitute the active countersigned grant, local agent key and chain
for wallet consent inputs. Perform equivalent checks locally without DIDComm signing messages.

The requester MUST NOT start building until the Sign-off `consent` checks have passed (key binding,
chain to an accepted root, consent and delegation checks). The chain is checked again here, against
the CAWG root, before the wallet is asked to sign.

## Assertions written

All in the new (active) manifest, with `BuilderIntent::Edit` and the upload as the `parentOf`
ingredient:

| Label | Kind | Written by | Referenced by `cawg.identity` |
|---|---|---|---|
| `c2pa.actions.v2` | CBOR | c2pa-rs (Edit intent: `c2pa.opened` on the parent) | yes, by default |
| `c2pa.hash.data` (or the format's `c2pa.hash.*`) | CBOR | c2pa-rs | yes, always |
| `c2pa.ingredient.v3` | CBOR | c2pa-rs | no |
| `cawg.consent` | JSON, `created: true` | requester, from the cosigned VC | yes, when consent was given |
| `cawg.delegation` | JSON, `created: true` | requester ([schema](../../schemas/cawg-delegation-assertion.schema.json)) | yes, in `delegated` mode and flow 2 |
| `cawg.registry` | CBOR | requester, equal to the `content` announced in the `request` | yes, when the asset belongs to a registry |
| `cawg.identity` | CBOR | c2pa-rs, with the wallet's signature | (itself) |

Rules:
- The identity assertion references **exactly** the labels announced in the Sign-off `request`,
  plus the hard binding. Nothing else may be added after the wallet has seen the list: the wallet
  refuses a `sign-request` whose references differ (Sign-off, `sign-request`).
- `cawg.consent` and `cawg.delegation` are `created` assertions: they are made by this signer for
  this asset, not carried over from the parent.
- `cawg.registry` is always announced with `content`, and its bytes go to the wallet in the `sign-request`
  ([checked assertions](cawg-signoff-1.0.md#checked-assertions)). Any other CBOR assertion announced with `content` follows the same rule.
- **`cawg.consent`** is an object with one member, `credentials`: an array of one or more finished consent credentials, `{ "credentials": [ { … } ] }`.
  Never a bare credential. After a `direct` or `delegated` exchange it has exactly the one from the `consent` reply. Credentials from a `cosign` are in the order
  of their `credential-N`. None appears twice.
- **`cawg.delegation`** is the object in its [schema](../../schemas/cawg-delegation-assertion.schema.json), with the credential in `delegation`.
- Each embedded credential equals the approved one, its proofs included, by JCS. Once an assertion's hash is taken, its bytes don't change: no
  re-serialization, not even of key order or whitespace.

## The `cawg.identity` assertion

One per signer. Label `cawg.identity`; a second identity in the same manifest gets
`cawg.identity__1`, and so on. Its content is a CBOR map:

```cbor-diag
{
  "signer_payload": {
    "referenced_assertions": [
      { "url": "self#jumbf=c2pa.assertions/c2pa.actions.v2", "hash": h'…' },
      { "url": "self#jumbf=c2pa.assertions/c2pa.hash.data",  "hash": h'…' },
      { "url": "self#jumbf=c2pa.assertions/cawg.consent",    "hash": h'…' }
    ],
    "sig_type": "cawg.x509.cose",
    "role": ["cawg.creator"]
  },
  "signature": h'…',        / tagged COSE_Sign1 (below) /
  "pad1": h'0000…',         / zeros, see "Size reservation" /
  "pad2": h''               / optional /
}
```

### `signer_payload`

| Field | Value |
|---|---|
| `referenced_assertions` | hashed URIs (`url`, `hash`) of the announced labels and the hard binding, each exactly once in any order. Validate membership independently of order. Preserve the original array order when verifying signatures and confirming the signed payload. No `alg`: the claim's algorithm (SHA-256) applies. Hashes are over the assertion's JUMBF box as the claim hashes it. |
| `sig_type` | `cawg.x509.cose`. Nothing else is produced by this profile. |
| `role` | the Sign-off `request.body.role` values, e.g. `cawg.creator`, `cawg.editor`. Omitted when empty. |
| `expected_partial_claim`, `expected_claim_generator`, `expected_countersigners` | not set. A validator MUST NOT expect them from this signer. |

### `signature` (`cawg.x509.cose`)

A COSE_Sign1 (tag 18) with a **detached** payload: the signed payload is the CBOR encoding of
`signer_payload`, which the assertion already carries, so the COSE payload field is `nil`:

| Part | Value |
|---|---|
| protected header | `alg` = EdDSA (-8), `x5chain` (33) = the wallet's chain from `consent`, DER, leaf first |
| unprotected header | empty in the current implementation, or validated timestamp headers as described below |
| payload | `nil` (detached; the signed bytes are CBOR(`signer_payload`)) |
| signature | the 64-byte Ed25519 signature from the wallet's Sign-off `signature` message |

The bytes the wallet signs are the COSE `Sig_structure`:

```
["Signature1", protected, h'' /external_aad/, CBOR(signer_payload)]
```

This is exactly Sign-off `sign-request.body.to_be_signed`. The wallet decodes it and checks it
(`sig_structure::check`): `sig_type`, `alg` EdDSA, the references (announced labels plus the hard
binding, each once), `role` equal to the requested roles, no other `signer_payload` fields, and the
`x5chain`. The requester never asks the wallet to sign anything else.

The signer's certificate is a CAWG `participant` (or, for flow 2, `agent`) certificate from the
enrollment protocol: Ed25519 key, `digitalSignature`, `documentSigning` EKU, and for participants an `rfc822Name` SAN,
a DID as a `uniformResourceIdentifier` SAN, both or neither. Its key MUST equal the `signer_key` (`did:key`) bound in the Sign-off `consent`.

Before building and again before committing, enforce the [shared status rules](cawg-didcomm-common-1.0.md#status-decisions)
for every relied-on credential and non-root certificate. For delegation require the
[status authority](cawg-didcomm-common-1.0.md#status-authority). Missing evidence
blocks new signing. Historical verification remains a separate decision.

## Build order

c2pa-rs drives this through a credential holder whose raw signer is the wallet
(`WalletRawSigner`). In order:

1. Build every other assertion (actions, ingredient, `cawg.consent`, `cawg.delegation`, `cawg.registry`).
2. **Reserve** space for `cawg.identity` in the manifest and lay out the JUMBF, so the asset's byte
   ranges are fixed.
3. Compute the hard binding (`c2pa.hash.*`) over the asset with the manifest excluded.
4. Hash the referenced assertions and build `signer_payload`, then the protected header and the
   `Sig_structure`.
5. Send `to_be_signed` to the wallet (Sign-off `sign-request`) and wait, up to `expires_time`.
6. Check the returned signature: exactly 64 bytes, and it verifies over `to_be_signed` with the
   **leaf certificate's** key. Anything else aborts the build (`…payload-mismatch`); nothing is
   written.
7. Assemble the COSE_Sign1 and the identity assertion, and pad it to the reserved size (below).
8. Hash `cawg.identity` into the claim's `created_assertions`, and sign the claim with the
   requester's own key (ES256, the claim signer).

The identity assertion covers the asset (through the hard binding) and the referenced assertions.
The claim signature covers the identity assertion. The two signers are different keys with
different meanings: the wallet attests who stands behind the content; the claim signer attests
that did-com-o-tron produced the manifest.

### Size reservation

The JUMBF layout and the hard binding are fixed in step 2-3, before the signature exists, so the
identity assertion must not change size afterwards. c2pa-rs reserves a size, then fills the
difference with `pad1` (zero bytes), using `pad2` when one pad field cannot absorb a CBOR
length-prefix change. Validators ignore the pads beyond checking that they are all zeros.
Implementations that build the assertion without c2pa-rs MUST do the same.

## Requester checks before writing

In addition to the Sign-off checks on `consent`:

1. The chain verifies against the CAWG root and is in validity (`x509::verify_chain`).
2. The Ed25519 key in the leaf is the key used to check the wallet's signature.
3. The wallet's signature verifies (step 6). c2pa-rs never sees an unchecked signature.
4. `referenced_assertions` is the announced set plus the hard binding (the same rule the wallet
   applies, checked again on our side).
5. The credential in `credentials` of `cawg.consent` equals the cosigned VC from `consent` by JCS, and there is no other; the
   delegation written in `cawg.delegation` is the countersigned one, with a `status_check` taken
   right before signing.

On any failure the requester sends Report Problem (`e.p.msg.cawg-signoff.*`) and writes no manifest.

## Wallet confirmation

The wallet signs bytes; it never sees the manifest. So the requester returns the finished assertion:
after writing the asset, it reads `cawg.identity` back and sends it, CBOR, as the `identity`
attachment of the `signed` `ack` (Sign-off, `ack`). did-com-o-tron rebuilds the CBOR from c2pa-rs's
detailed reading of the manifest (`Engine::identity_assertions_cbor`), so map key order may differ
from the stored bytes; the wallet compares maps by content.

The wallet checks, against the `Sig_structure` it signed and the signature it returned
(`sig_structure::confirm`):

1. the assertion has only `signer_payload`, `signature`, `pad1` and optionally `pad2`;
2. `signer_payload` is the `Sig_structure` payload;
3. `signature` is a tagged COSE_Sign1 whose protected header is the signed one, whose payload is nil,
   whose unprotected header holds at most time-stamps (`sigTst`, `sigTst2`), and whose signature is
   the wallet's;
4. the pads are all zeros.

Record **assertion confirmed** when these checks pass. A requester can return an assertion
without delivering the corresponding file. The ack alone establishes neither inclusion nor
the correctness of the manifest label, asset digest or unexamined references.

Record **file verified** only after independently obtaining the finished asset, validating
the [final file digest](cawg-signoff-1.0.md#asset-digests), active claim signature and asset binding, locating the named assertion in that claim
and repeating the comparison on the extracted assertion. Check the referenced hashes,
approved content and any independently verified layout against the final file. Record
the [approval level](cawg-signoff-1.0.md#wallet-assurance) separately. A valid file
does not retroactively verify a preview. Report discrepancies as `…assertion-mismatch`.

A wallet keeps a record of each confirmed sign-off (manifest label, asset hash, identity label,
roles, references) so the person can see what they signed.

## Verifier view

A validator reading the manifest (did-com-o-tron's Verify page, `Engine::inspect`, does these):

0. Validate the active claim, its signature and the actual asset hard binding using C2PA.
1. Find every `cawg.identity` / `cawg.identity__n` in the active manifest.
2. Dispatch each assertion by `sig_type`. For `cawg.identity_claims_aggregation`
   use an ICA verifier or report unsupported. Do not apply the X.509 steps to it.
   For `cawg.x509.cose` verify the COSE_Sign1 with the detached payload set to
   CBOR(`signer_payload`), under the `x5chain` leaf key.
3. Each referenced hashed URI resolves to an assertion in the same manifest and its hash matches;
   one of them is a hard binding.
4. The chain is checked against the CAWG trust list. c2pa-rs reports
   `cawg.identity.well-formed` and, when trusted, `cawg.x509.credential.trusted`; did-com-o-tron
   also runs its own chain check and shows the leaf's email SANs. For a leaf without one, show the verified
   subject and any DID in the SAN ([principal identifier](cawg-signoff-1.0.md#principal-identifier)).
5. Only then are `cawg.consent` and `cawg.delegation` read, and only if this identity assertion
   references them (Sign-off, "Verifier: human → agent → consent").

## Time and authority

A verifier MUST report integrity, current status and historical authority separately.
Apply [status decisions](cawg-didcomm-common-1.0.md#status-decisions) to certificates
and delegations. For historical reliance require an RFC 3161 `sigTst2` covering the
identity signature, validate its imprint, TSA chain, policy and time, and check the
certificate paths, delegation window and historical revocation evidence at that time.
A timestamp establishes existence by that time. It cannot establish an exact signing
instant or prove a grant was active throughout an uncertain interval. If evidence is
insufficient report historical authority as **undetermined**. A claimed `checked_at`,
current live status or a claim timestamp alone cannot substitute for these checks.
If historical assurance is requested, reserve timestamp space before signing and abort
publication if the required evidence cannot be obtained.

## Examples

| Sign-off mode | Referenced (besides `c2pa.hash.*`) | Signer cert |
|---|---|---|
| `direct`, no consent | `c2pa.actions.v2` | principal, `participant` |
| `direct`, with consent | `c2pa.actions.v2`, `cawg.consent` | principal, `participant` |
| `direct`, asset in a registry | `c2pa.actions.v2`, `cawg.registry` | principal, `participant` |
| flow 2 (requester's agent key) | `c2pa.actions.v2`, `cawg.delegation`, optionally `cawg.consent` | requester, `agent` |
| `delegated` (flow 3) | `c2pa.actions.v2`, `cawg.delegation`, optionally `cawg.consent` | remote agent, `participant` |

## Worked example

Built with the local test wallet (Pat Participant, `participant@example.com`), `direct` mode,
role `cawg.creator`, from `fixtures/sample.jpg`:

```bash
cargo run -p didcomm_agent --bin test-agent -- '<invitation-url>' --sign
```

What ended up in the manifest:

| Part | Observed |
|---|---|
| `referenced_assertions` | `c2pa.actions.v2`, `c2pa.hash.data` (`url` + `hash`) |
| `sig_type`, `role` | `cawg.x509.cose`, `["cawg.creator"]` |
| `signature` | tag 18; protected `{1: -8 (EdDSA), 33: [leaf, CAWG root]}`, 1025 bytes; unprotected `{}`; payload `nil`; 64-byte signature |
| `pad1`, `pad2` | 711 and 7 zero bytes |
| Validation | manifest Trusted; `cawg.identity` trusted; chain to the CAWG root |

## Open issues

- **Time-stamps.** `IdentityAssertionSigner` takes no TSA, so neither the identity signature nor the
  claim has a trusted time when an identity assertion is present. Without one, a verifier cannot
  tell whether the certificate (or the delegation) was valid *at signing time*. After the certificate
  expires or is revoked, historical authority is undetermined. [Renewal](cawg-cert-enroll-1.0.md#the-old-certificate) leaves the old
  certificate unrevoked, which only postpones this to its expiry. Adding an RFC 3161
  `sigTst2` to the COSE unprotected header is the next step.
- **Multiple signers.** The profile allows `cawg.identity__n`, but Sign-off runs one wallet per
  manifest today. Several wallets would need one `request` per signer and a shared reservation.
- **Other `sig_type`s.** `cawg.identity_claims_aggregation` (VC-based) is out of scope: this profile is for signers with
  X.509 certificates. Sign-off's [ZCAP delegation](cawg-zcap-delegation-1.0.md) leads to such assertions, but a
  delegation service signs them.
- **`expected_*` fields.** Binding the identity to the partial claim would stop an identity
  assertion being lifted into another manifest with the same referenced assertions. Not used yet
  because the wallet could not show or check it.
