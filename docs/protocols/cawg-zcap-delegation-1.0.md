# CAWG ZCAP Delegation Profile 1.0

**Draft revision 3.** See [common conventions and migration](cawg-didcomm-common-1.0.md). Examples omit some required envelope fields and proofs.

This proposed profile uses [Sign-off](cawg-signoff-1.0.md) threading, messages, errors and
PIURI. The delegation service is the requester. The X.509 agent acceptance exchange does
not apply. What is built so far is under [Needed in Utopia first](#needed-in-utopia-first).

The ZCAP form of `delegate` lets a person with a CAWG certificate or a W3C identity credential (card) allow an agent to sign for them, from their
wallet. The permission is an authorization capability ([ZCAP](https://w3c-ccg.github.io/zcap-spec/v0.4.0/)) in the
profile of section 5 of CAWG's draft
[Delegated signing using ZCAP](https://github.com/decentralized-identity/cawg-certificate-policy/pull/15) ("the
profile"), Route A. CAWG hasn't adopted it. The attribution rules below are a local revision 3
proposal. A service that cannot represent the selected disclosure in its ICA
profile MUST refuse before accepting a grant. Never silently substitute another mode.

What the wallet does, and what stays with the service:

| Wallet | Delegation service |
|---|---|
| Shows the agent, its kind, the role and the end date | Checks the identity evidence and links card holders to their account |
| Selects attribution and signs the ZCAP | Checks the ZCAP and its status for every file |
| Shows who the person is | Issues the ICA credential for each file, with a trusted time stamp |
| Lists grants and revokes them | Hosts the status list |

The service can't be left out: validators trust its credentials, not a wallet, and the revocation check has to work
while the wallet is offline.

```
service                wallet                            service                agent
 │── request ─────────▶│                                  │◀── invocation ───────│  HTTPS, one per file;
 │◀─────────── grant ──│ proofs depend on attribution     │──── ICA credential ─▶│  not in this protocol
 │── ack ─────────────▶│ retain the receipt  │── notice ──▶ wallet
```

### ZCAP `request`

A `request` with `mode: "delegate"`, `purpose`, `requester_did`, `challenge` and `x509` as in every mode, `cards` and
optionally `signer_key` as in [`identify`](cawg-signoff-1.0.md#identify-and-cosign), and:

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
    "statusListIssuer": "did:web:delegate.utopia-world.dev:status",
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

### Status authority

This revision extends Route A. Require the [status entry](../../schemas/revision-3.schema.json)
(`$defs/status`) in the signed request, and apply the
[status authority](cawg-didcomm-common-1.0.md#status-authority) rules, with the delegation service as requester. Copy all
three fields unchanged into the signed `CawgDelegationStatus` caveat. The service MUST
compare the caveat to the request before acceptance.

The service MUST allocate a new status entry for every request, including a renewal, so that revoking one grant never
revokes another. Once it has accepted a grant, it MUST NOT assign that grant's entry again, even after the grant ends:
files keep pointing to it. It MAY reuse the entry of a request that led to no grant, once the request can't be accepted
any more and its receipts are gone.

At activation, invocation and when checking a file's current status, resolve the status document again
and apply the [common status rules](cawg-didcomm-common-1.0.md#status-decisions).
File verifiers obtain the requester DID from a trusted mapping for the verified
ICA issuer, and require the caveat's `statusListIssuer` to be on that host.
Never derive authority from an untrusted capability: verify the principal signature over the caveat first.
A missing mapping gives unknown status and blocks new use. Keep historical results separate.

### Attribution

The wallet selects attribution after the person selects the identity evidence.
The requester MUST NOT choose it. Every ZCAP grant MUST carry the explicit signed
`body.attribution` value, even when using the certificate default.

| Evidence | Wallet choice | Public principal | Grant proof attachments |
|---|---|---|---|
| CAWG certificate | Default to `public` | Leaf key and certificate chain, including the certified identity | `proof` |
| W3C card | Explicit `public` | Holder key and the card itself, showing only the name | `proof` |
| W3C card | Explicit `pseudonymous` | Fresh key for this grant | `proof`, `principal-proof` |
| CAWG certificate via ZCAP | Explicit opt-in to `pseudonymous` | Fresh key for this grant | `proof`, `principal-proof` |

For a card, present both choices without a preselection on every grant, including
renewal. No choice means no grant. Never infer publication consent from account
linking, a previous grant or an agent preference. A certificate default still
requires approval. The separate certificate-backed delegation VC embeds the
principal chain and is always public.

A public card grant publishes the card, as [card evidence](#card-evidence) in every file signed under the grant. Before
approval the wallet MUST say so, and show:

- the name, the card's issuer, and everything else the published card discloses, including its holder key, dates and
  status entry;
- that anyone with a file can read and copy it, and that revoking the grant or the card doesn't remove it from files.

The person's approval is the [disclosure caveat](#disclosure-caveat) in the ZCAP, which names this card by its digest.

Show the verified requester domain, agent name, kind and DID, roles, end date
and the exact public identity fields before approval. For pseudonymous grants
prepare the fresh key for this preview and discard it if the person cancels.
In pseudonymous mode both wallet and service MUST reject fields that disclose
the private principal, including an agent DID equal to the holder or leaf key.
Explain that agent names
are unverified unless independently checked. Public keys reused across grants
allow correlation. Pseudonymous files still reveal the agent, scope and grant,
and files under the same grant can be linked. The service knows the identity in
both modes. Revocation stops new uses and cannot retract published information.

### ZCAP `grant`

On approval the wallet:

1. sets `signer_key` to the verified Ed25519 leaf or card holder key. For
   `public`, set `principal_key = signer_key`. For `pseudonymous`, use the fresh
   Ed25519 principal key shown at approval, distinct from identity and agent keys. Never reuse it or substitute a long-lived key. Refuse if
   the selected key cannot sign the required proofs.
2. makes the ZCAP. The request determines all of it but `id`, the principal key, `created` and the disclosure caveat:

   | ZCAP | Value |
   |---|---|
   | `@context` | exactly the [array below](#capability-context) |
   | `id` | a fresh `urn:uuid` |
   | `invocationTarget` | the principal key's `did:key` |
   | `parentCapability` | `urn:zcap:root:` and the percent-encoded `invocationTarget` |
   | `controller` | `agent` |
   | `allowedAction` | `allowed_action` |
   | `expires` | `valid_until` |
   | `caveat` | a `CawgDelegatePolicy` with `delegateType` and `delegateName`, a `CawgDelegationStatus` with `statusPurpose: "revocation"` and the `status` entry, then the [`CawgDelegationDisclosure`](#disclosure-caveat) |
   | `proof` | `eddsa-jcs-2022` by the principal key, `proofPurpose: "capabilityDelegation"`, `capabilityChain` with only `parentCapability`, `created` now |

3. sends the `grant`. This example shows a pseudonymous card grant.

#### Capability context

The ZCAP, and its proof's own `@context`, MUST have exactly these five entries in this order: the three of the
profile's example, then the revision 3 extensions for status and [disclosure](../../schemas/delegation-disclosure-v3.jsonld).

```json
[
  "https://w3id.org/zcap/v1",
  "https://w3id.org/security/data-integrity/v2",
  "https://cawg.io/identity/1.5/delegation/context/",
  "https://cawg.io/delegation/status/v3",
  "https://cawg.io/delegation/disclosure/v3"
]
```

The service refuses any other array with `…delegation-invalid`.

An invocation, and its proof's own `@context`, MUST have exactly the array of the ZCAP that it uses: these five, or the
four of a ZCAP [without a disclosure caveat](#grants-without-a-disclosure-caveat). Otherwise it is refused, and in a file
the delegation is invalid.

#### Disclosure caveat

The ZCAP says what may be published about the person, so that anyone with a file can check that they agreed to it. It
MUST have exactly one of these, as in the [schema](../../schemas/revision-3.schema.json) (`$defs/disclosure`):

```jsonc
// public
{ "type": "CawgDelegationDisclosure", "delegationService": "did:web:delegate.utopia-world.dev",
  "attribution": "public",
  "evidenceType": "card",                  // or "x5c"
  "evidenceDigest": "<SHA-256, base64url without padding>" }

// pseudonymous
{ "type": "CawgDelegationDisclosure", "delegationService": "did:web:delegate.utopia-world.dev",
  "attribution": "pseudonymous" }
```

`delegationService` is the `requester_did` of the request, and the only service that may issue credentials under this
ZCAP. Another one on the same host, or one that shares the status authority, may not.

`evidenceDigest` is over the JCS of what the grant attaches and the files will have: the `card` with its proof, or the
whole `x5c` array, every certificate in order. The wallet derives the card first, shows the person what will be published,
and only then signs the ZCAP with its digest.

`attribution` MUST equal `body.attribution`. A pseudonymous caveat MUST NOT have evidence fields: a digest would link the
grant to the person for anyone who has seen or can guess the card or certificate.

#### Example

```jsonc
{
  "type": "…/grant",
  "thid": "<request id>",
  "body": {
    "challenge": "<echo>",
    "attribution": "pseudonymous",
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

For a public certificate grant use the following body, attach `x5c` instead of
`card`, and omit `principal-proof`. For a public card grant use the holder key
in both fields and attach `card` instead of `x5c`.

```json
{
  "challenge": "<echo>",
  "attribution": "public",
  "signer_key": "did:key:z6Mk…leaf",
  "principal_key": "did:key:z6Mk…leaf"
}
```

The ZCAP itself always carries its capabilityDelegation proof. Separately,
the DIDComm `proof` binds the choice, keys, identity evidence and ZCAP to this
thread. Only pseudonymous grants require a second attachment `principal-proof`
over that same statement to demonstrate possession of the fresh key.

Before accepting a new grant, the service MUST check that:

1. the thread, `challenge` (single use) and `expires_time` hold;
2. `proof` verifies with `signer_key`, and that is the card's `credentialSubject.id`, or the leaf certificate's key;
3. the card is of an issuer and type in `cards`, its proof verifies, and it is valid and not revoked; or the chain passes
   the checks under [`consent`](cawg-signoff-1.0.md#consent-signed-direct-delegated). In both modes
   a card keeps to the [rules for cards](#rules-for-cards), so that the service too learns no more than the name;
4. `principal_key` equals the ZCAP invocationTarget and verifies the ZCAP proof.
   Require a known attribution value. For public require key equality and forbid
   `principal-proof`. For pseudonymous require a fresh key distinct from signer and agent and verify
   `principal-proof` with the fresh key. Enforce any requested `signer_key`;
5. the ZCAP follows the profile, says exactly what the request asked for, has the
   [disclosure caveat](#disclosure-caveat) that fits this service, `attribution` and the attached card or certificate, and was `created` between the
   `request` and now, with 60 seconds allowed on each side for clock differences;
6. the ZCAP ID is fresh. For a pseudonymous grant reject any principal key
   previously seen by the service as an identity, agent or principal key. Never
   accept a prior pseudonymous key as a later identity, principal or agent key.
   Public identity keys may recur in public grants. Apply these checks after
   exact retry lookup and atomically with registration.

It refuses with `…expired` or `…invalid-challenge` (1), `…key-binding` (2 and 4), `…untrusted-cert` (3) or
`…delegation-invalid` (5 and 6). When the status of the card, a certificate or the grant is
[unknown](cawg-didcomm-common-1.0.md#status-decisions), it refuses with `…status-unavailable` instead.
Otherwise it ties the ZCAP to the person and sends `ack`: `status: "granted"`, `grant_id`, `delegation_url` and the accepted `attribution`.
Include `link_url` only for an unlinked card holder.

For check 3 the service can use a verifier it trusts instead of its own code. In Utopia that is `POST /verify` of the
Utopia Verifier, which checks the card's proof, issuer and status. Anything but a full pass is a refusal. If the only
failure is that a status list can't be reached or trusted, the code is `…status-unavailable`. Checks 1, 2, 4, 5 and 6 are always the service's own.

The wallet checks the ack against its stored attribution and grant ID. Treat a
mismatch as an unresolved outcome and reconcile with the service. Never delete a
card or certificate key during cleanup. Only for pseudonymous grants, the wallet
MUST delete the fresh private key when it has the `ack`, a refusal, or no answer by `expires_time`. It keeps the
ZCAP and `signer_key`, to list and revoke the grant. If no `ack` came, it sends the same `grant` again rather than a new one,
and the service answers a repeat of a stored `grant` with the same `ack`.

The person gives the agent `delegation_url`. It is no secret: the ZCAP is useless without the agent's key.


### Delivery and retries

The wallet MUST persist the complete signed grant before sending it. Retransmit the identical
plaintext in fresh authcrypt envelopes. The service MUST atomically persist the grant and ack
before replying and retain the receipt through at least 24 hours after request expiry.
After authenticating the peer, look up the connection, thread and message ID **before**
checking challenge reuse, expiration or key uniqueness. For an exact JCS plaintext match return
the stored ack without reactivating a revoked grant or issuing another link. Reject changed
content under the same ID. Apply all normal checks on a cache miss, including expiry.
Stop automatic retries at the retention deadline. A missing ack means the outcome is unknown.
Check the service's grant record before initiating a replacement. A receipt confirms original
acceptance only. Check current status separately before every invocation.

### Linking the wallet

A card discloses the verified name to the service in either mode, and two people can have the same one. The service MUST therefore link each card
once to an account that stays the same whatever wallet the person uses, so that they can see and revoke all
their grants in one place. In Utopia, that account is the pairwise `sub` that Utopia ID gives the service.

What is linked is the card together with its holder key, not the key alone: a wallet may use one key for the cards of two
people. The card is known by its **status entry**, `statusListCredential`, `#` and `statusListIndex`, which is
different for every card of an issuer and is always disclosed.

1. If a card answered and has no link, the `ack` of the `grant` has a `link_url`: an `https` page on the host of the service's
   `did:web`. The ZCAP is stored, but the service issues nothing for it yet.
2. The wallet MUST refuse a `link_url` on another host. It tells the person that the permission doesn't work until they
   finish, and opens the page in the browser.
3. The person signs in at the login provider with the **same card**. The provider gives the service the person's account
   identifier, the `did:key` that presented the card (its **holder key**), and the card's status entry.
4. The service links that card and holder key to that account. Every grant given with both, waiting or later, now belongs to
   the account, subject to the activation checks below. Grants with another card under the same key do not.

A card that replaces another is a new card, and is linked by signing in with it. The login provider recognizes the
person by what the issuer says of them, in Utopia the citizen number, so it gives the same account, which keeps the grants of both.

Linking changes ownership only. Before activating each waiting grant and before
each invocation, verify the stored grant, ZCAP signature and mode-specific proofs, holder/account match
(for cards), agent, scope, validity window, credential or certificate chain and
[active status](cawg-didcomm-common-1.0.md#status-decisions) of the grant and
identity evidence. Serialize activation and issuance with revocation. Recheck at
commit. Expired and revoked grants are terminal even after a later login. Unknown
status blocks activation and use until fresh checks pass. Apply the same checks
immediately for already linked holders and certificate grants.

These later checks are about a grant that was accepted in time. Verify the stored signatures again, but not what only
mattered on receipt: the `expires_time` and `created_time` of the messages, the single use of the challenge, the
freshness of keys and IDs, and how recently the ZCAP was `created`. From then on only the ZCAP's own dates,
the dates of the card or certificates, and current status limit its use.

The link is only as good as the sign-in, so:

- the login provider MUST report a card and holder key only if that key signed a fresh challenge of the provider's in this same
  sign-in, and the card it presented is good;
- the service MUST check that the provider's answer is authentic, is meant for this service, and belongs to the sign-in
  that this browser started. With OpenID Connect those are the issuer, `aud`, `state`, `nonce` and PKCE. The card and key may come
  from the UserInfo endpoint, if its `sub` is that of the ID token.

The service MUST link only the card and holder key that the login provider reports. It MUST NOT take them from the URL, the page or
the browser's session. Then one key has signed both the `grant` and the sign-in, and a `link_url` sent to somebody
else is harmless: it links their card to their own account. The service MUST NOT move a linked card to another account.

Any sign-in with a card makes the link, so a person who used the service's web page with this card needs no `link_url`. After
that, the login provider isn't needed for a `grant` or a `revoke`. A new card, such as one in a new wallet, is linked once in
the same way, and the grants of both are listed together.

This is for cards. With a certificate no link is needed: a grant belongs to the certificate's key. The same email address in
another certificate MUST NOT by itself give access to earlier grants, because addresses change hands. See
[lost wallets](#after-the-grant).

### Public evidence

For every file the service MUST bind the stored attribution, original signed ZCAP
and agent invocation to the same signed ICA credential. The service checks the
invocation signer against the controller and the action against the grant. It
binds the supplied hard binding without seeing the asset. The file verifier
validates the ICA signature, capability and invocation, repeats those checks
and compares the invocation binding with the verified file binding. Report the
principal and agent separately. The service attests to the selected disclosure, and for a
public grant the file also holds the evidence for it.
The private DIDComm approval is unavailable to file verifiers.

- **Public certificate** — include the approved `x5c` chain, as
  `{ "type": ["CawgPrincipalCertificateEvidence"], "x5c": [ … ] }` in `evidence`. Verify the chain
  at the trusted time of signing, and match the whole array to the disclosure caveat and the leaf's key to the ZCAP invocationTarget,
  before reporting the certified identity. The identity in `verifiedIdentities` has to be the one that the
  [rules for identities](#the-identity) take from the certificate.
- **Public card** — include the exact approved name from the verified card and holder DID matching
  invocationTarget as claims attested by the ICA service, and the card as [card evidence](#card-evidence).
  The card proves whose key it is, and the ZCAP proves that the key authorized this agent, so the
  verifier doesn't rely on the service for either.
- **Pseudonymous** — identify the principal only by invocationTarget. Omit the
  principal’s name, email, certificate, card, holder DID, account identifiers and any link
  to the underlying identity from all public outputs, including URLs and status
  metadata. Use opaque grant and status identifiers.

Keep the DIDComm plaintext, proof attachments and account linkage private in
both modes. Serve only the signed capability at `delegation_url`. The service MUST NOT issue
a credential whose evidence doesn't fit the disclosure caveat. Verifiers apply the
[outcomes](#outcomes) below. If the ICA format mandates a real name,
pseudonymous issuance is unavailable. Never fill it with the private identity.

### Card evidence

Without the card, only the service says that the principal key is this person's. A service that is dishonest or
compromised could make a key, sign a ZCAP with it and attest any name. With the card, a verifier can check each step:

| Statement | Signed by |
|---|---|
| This key belongs to this person | the card's issuer, in the card |
| This agent may sign in this role until this date, and this card may be published | that key, in the ZCAP |
| The agent uses that permission for this file | the agent, in the invocation |

For every file signed under a public card grant, the service MUST add the `card` attachment of the accepted grant to the
ICA credential's `evidence`, beside the delegation evidence:

```jsonc
"evidence": [
  { "type": ["CawgDelegationEvidence"], "invocation": { /* with the ZCAP */ } },
  { "type": ["CawgPrincipalCardEvidence"], "card": { /* the card, exactly as the wallet sent it */ } }
]
```

#### Rules for cards

These hold for the card in every grant, also a pseudonymous one, where only the service sees it. The card MUST:

- have a proof with selective disclosure, such as a derived `ecdsa-sd-2023` proof, unless it has no claims but the name.
  Never send or embed a base proof: whoever has it can disclose the other claims;
- be valid by the [schema](../../schemas/card-evidence.schema.json) of its type, which lists every member at every level.
  So it discloses only the name, the holder key as `credentialSubject.id`, and what its issuer makes mandatory, and has
  one subject, one status entry and one proof. The wallet MUST NOT send more, and the service
  MUST refuse more with `…untrusted-cert`;
- be exactly as the wallet sent it: nobody removes a member to make it fit;
- be at most 8 KiB as JCS, so that the agent can reserve space for the signature.

Every card type that is used this way needs a schema, and a fixed rule for the name, which becomes `name` in
`verifiedIdentities` with no other change:

| Card type | Schema | Name | `provider` |
|---|---|---|---|
| Citizen Card, `https://citizens.utopia-world.dev/credentials/CitizenCard/v1` | `$defs/citizenCard` | `given_name`, a space, `family_name` | `https://citizens.utopia-world.dev`, Utopia Citizenship Office |
| `NameCard`, in the test vectors only | `$defs/nameCard` | `name` | `https://cards.example`, Example Card Office |

Besides the name, both always disclose `issuer`, `validFrom`, `validUntil`, `credentialStatus` and `credentialSubject.id`.
The service refuses a type without a schema and a rule. A verifier that doesn't have them can't check the card.

The service MUST NOT add card evidence to any other credential. For a pseudonymous grant that would reveal the person,
and the card's holder key wouldn't match the ZCAP. If it has no usable card for a public card grant, it issues nothing.

Anyone can copy a card out of a file, so a card alone MUST NOT be taken as proof that its holder is present. Require a
fresh proof by the holder key as well.

#### Checking card evidence

The verifier first checks the ICA credential, ZCAP, invocation and time stamp as above. Then, with its own code or a
verifier it trusts other than the ICA issuer, it checks that:

1. there is exactly one `CawgPrincipalCardEvidence`, the card keeps to the rules above, and its digest is the
   `evidenceDigest` that the person signed in the ZCAP;
2. the card's `issuer` and type are ones the verifier itself trusts to identify people. The ICA credential, the grant
   and the card can't establish that;
3. the card's proof verifies with a key its issuer authorizes for assertions;
4. `credentialSubject.id` is the ZCAP's `invocationTarget` and the ICA credential's subject;
5. the name made from the card is exactly the `name` in `verifiedIdentities`, and the `provider` there is the one for the card's type;
6. the trusted time of signing is not before the card's `validFrom`, and is before its `validUntil`;
7. the card was [not revoked when the file was signed](#revoked-before-signing).

#### Revoked before signing

The service checks status before it issues anything, but a verifier that relies on that alone trusts the service again.
Someone with a stolen card key and a compromised service could go on making files after the card was revoked. So the
verifier asks the issuer, and compares the date of revocation with the trusted time of signing. Nothing that the service puts in the
file counts: it could choose a list from before the revocation.

Get the issuer's latest list. It has to be authentic, and current now by the
[status decisions](cawg-didcomm-common-1.0.md#status-decisions). For a certificate, it is a complete CRL for its issuer: not
a delta CRL, and not limited to some certificates or reasons. Once the certificate has ended, the CRL also has to be one
that keeps ended ones since before that (`expiredCertsOnCRL`), or from before the end. For a card, it is the status list, which
alone says whether the card is revoked. Only if it is, get the card's [revocation date](#revocation-date) too.

| The issuer's latest list says | The check |
|---|---|
| not revoked, in a list from after the time of signing | passes |
| not revoked, in a list from that time or before | passes for now |
| revoked, or the key compromised since, at or before the time of signing | fails |
| revoked after it, and nothing about a compromised key, or compromised only since after it | passes |
| revoked after it because the key was compromised, without since when | can't be done |
| revoked, without a date | can't be done |
| revoked, in a list from the time of signing or before, with a date after it | can't be done: the two contradict each other |
| nothing: it can't be fetched, or isn't current or complete | can't be done |

If more than one row fits, a row that fails comes first, then one that can't be done. In a CRL the dates are `revocationDate` and `invalidityDate`, and the reason is `keyCompromise`.

A list from before the file was signed can't show a revocation in between, so the check passes only **for now**: see
[outcomes](#outcomes).

**The time of a list** is when its issuer last looked. For a CRL that is `thisUpdate`. For a status list it is the earlier of `validFrom` and the `created` of its
proof, since a list can be signed long before it becomes valid and then knows nothing of what happened in between. A status list whose proof has no `created`
passes at most for now. An issuer MUST NOT set any of these times later than the moment it read its records. Issuers SHOULD publish a revocation at once, and renew their lists often: until they do, new files stay
provisional.

#### Revocation date

A W3C status list says that a card is revoked, and not since when. For each card it revokes, the issuer therefore
publishes a second credential, at the URL of the status list followed by `/dates/` and the card's `statusListIndex`. It has
this form, in the [schema](../../schemas/card-evidence.schema.json) `$defs/revocationDate`:

```jsonc
{
  "@context": ["https://www.w3.org/ns/credentials/v2", "https://cawg.io/delegation/revocation-date/v3"],
  "id": "https://citizens.utopia-world.dev/status/1/dates/9",
  "type": ["VerifiableCredential", "RevocationDateCredential"],
  "issuer": "did:web:citizens.utopia-world.dev",   // the issuer of the cards
  "validFrom": "2027-01-14T11:00:00Z",             // when it was signed
  "credentialSubject": {
    "id": "https://citizens.utopia-world.dev/status/1",
    "type": "RevocationDate",
    "statusListIndex": "9",
    "revokedAt": "2027-01-14T11:00:00Z",
    "keyCompromised": true,                        // only if the key was stolen
    "compromisedSince": "2027-01-12T00:00:00Z"     // only if that is known
  },
  "proof": { }
}
```

- The issuer signs it once, when it revokes the card. It MUST publish it no later than the status list that shows the
  revocation, and keep it for as long as files may be checked. It has no `validUntil`, as a revocation is for good.
- `revokedAt` is when the revocation was published, and never an earlier time. If the key was stolen before that, `keyCompromised`
  is `true`, with `compromisedSince` if it is known. An issuer that learns this later signs the document again, with the
  same `revokedAt`, and publishes only the new one.
- The verifier MUST get it from the issuer each time, and never from the file or the service: an earlier one may say
  nothing about a stolen key. It checks the proof by the card's issuer, that `validFrom` is not in the future, and that `id`,
  `credentialSubject.id` and `statusListIndex` are those of the card's status entry.
- If there is no such document (404), the revoked card has no date. If it can't be fetched or doesn't verify, the check
  can't be done either.
- It is public, and says when that index was revoked. It MUST NOT say whose card that is, or why beyond this.
- Asking for it tells the issuer which revoked card somebody is checking. The status list alone doesn't, and for a card that isn't
  revoked the verifier asks for nothing else.

#### Outcomes

**First the delegation.** Check the ICA credential and its issuer, the ZCAP, the invocation and the time stamp. If any of
them is wrong, the delegation is invalid. If one can't be confirmed, such as an ICA issuer that the verifier doesn't trust or
a missing time stamp, it is unconfirmed. Report that, and none of the outcomes below.

**Then the person.** What they signed in the ZCAP decides what the ICA credential must have:

The credential MUST keep to its [schema](#the-identity), which allows one identity and no other claims about the person.
If the ZCAP has a disclosure caveat, its `delegationService` MUST be the requester DID that the verifier's
[trusted mapping](#status-authority) has for the ICA issuer. In Utopia the two DIDs are the same. A ZCAP without the caveat names no
service, and its status authority MUST be on the ICA issuer's host, as before.

| Disclosure caveat | Must have | Must not have | If so |
|---|---|---|---|
| `public` | one evidence of the kind it names, with its digest, and the name | evidence of the other kind | go on to the checks |
| `pseudonymous` | the pseudonym | a name, card, certificate or any other identity | **Not named** |
| none, and the ZCAP has the [earlier context](#grants-without-a-disclosure-caveat) | | a card or certificate | **Asserted** with a name, **Not named** without |

Anything else, including more than one caveat or identity, or another service, is **Invalid**.

**Then the checks,** for `public`: those for a [card](#checking-card-evidence), or for a certificate its chain, its purpose
(`documentSigning`, which every [enrollment profile](cawg-cert-enroll-1.0.md#profiles) has; `emailProtection` alone isn't enough), dates, key, identity and [revocation](#revoked-before-signing). Do every check that can be done, in any order:

1. if any check fails, the outcome is **Invalid**, whatever else can't be checked;
2. otherwise, if any check can't be done, it is **Undetermined**;
3. otherwise, if the revocation check passed only for now, it is **Provisionally confirmed**;
4. otherwise it is **Confirmed**.

A check can't be done when something it needs can't be obtained: a DID document, the key that the proof names, a context,
a card type's schema, or whether it was revoked before signing. An issuer or root that the verifier doesn't trust counts as
such a check too. It is no reason to skip the others.

- **Confirmed:** show the name, as confirmed by the issuer of the card or certificate. It means that the issuer attested this name
  for this key, and that the key allowed the agent to sign. It doesn't mean that the name is true: that depends on how the issuer
  checks it. Utopia's Citizen Card, for one, is self-declared.
- **Provisionally confirmed:** the same, with the time of the list, and that a later revocation may not show yet. Don't
  keep this outcome: check again when there should be a newer list.
- **Asserted:** show the name, as stated by the delegation service only.
- **Undetermined:** as Asserted, with the reason, such as "the card was revoked, perhaps before this was signed".
- **Not named:** say that the person isn't named.
- **Invalid:** the delegation doesn't hold.

The verifier MUST show the difference between Confirmed, Provisionally confirmed and Asserted where it shows the name, not only in details. The
caveat can't replace this label: a compromised service can't leave the card out of a grant that the person signed, but it
can make a key and a ZCAP of its own without a caveat, and state any name. A verifier's policy MAY refuse Asserted names.

Show a card or certificate that is revoked now [separately](cawg-didcomm-common-1.0.md#status-decisions), with the time of
signing, whatever the outcome.

#### The identity

Everything in the ICA credential is public, so it says no more than the person agreed to. It MUST be valid by the
[schema](../../schemas/delegated-ica.schema.json) for its kind, which lists every member but those of the
invocation. `verifiedIdentities` has one entry, with these members and no others, so no `username`, `uri` or `address`:

| Kind | `type` | `name` | `provider` |
|---|---|---|---|
| a card, `$defs/card` | `cawg.document_verification` | by the rule for the card's type | as in the [table of card types](#rules-for-cards) |
| a certificate, `$defs/certificate` | `dev.utopia-world.certificate` | by the rule below | the delegation service |
| `pseudonymous`, `$defs/pseudonymous` | `dev.utopia-world.pseudonym` | none | the delegation service |
| no disclosure caveat, `$defs/earlier` | the first, or the last without a name | as the service states it | as the service states it |

Each also has `verifiedAt`. When the delegation service is the `provider`, its `id` is `https://` and the host of `delegationService`.
For a confirmed name, the verifier shows who confirmed it from the card or certificate, not from `provider`.

The name of a certificate, by its [profile](cawg-cert-enroll-1.0.md):

1. its one common name, if it has one: an email address, a DID or a verified name;
2. without a common name, and with an empty subject: the one DID among its `uniformResourceIdentifier` names. This is for a DID of over
   64 characters;
3. otherwise it has none. The service refuses it for a public grant, and for a verifier the name check can't be done.

An `agent` certificate identifies a service and not a person, so it can't give a grant, and for a verifier the name check
fails. It is known by its `uniformResourceIdentifier`, an `https` origin.

#### Grants without a disclosure caveat

Two kinds of ZCAP have only the first four entries of the [context](#capability-context) and no disclosure caveat:

- **Given on a service's web page,** with a key made for it. No card names that key, so only the service can say whose it
  was. They stay possible outside this protocol, and their names are Asserted. Card evidence for them would need a
  proof by the card's holder key over the ZCAP's digest, which this revision doesn't define.
- **Given in a wallet before this change.** They don't say what the person agreed to publish. The service MUST stop
  issuing credentials under them, in both modes, and the person gives a new permission. Files signed earlier keep their proofs.

**Files signed before this change, with a card or certificate in them,** were allowed by an earlier draft of this revision. They are now **Invalid**: nothing that
the person signed says that they agreed to publish it. That is intended, and there is no way to convert such a file. Keeping its proofs, as above, doesn't change the outcome.

The two look the same, so the service decides by its own record of how it got the grant, never by the ZCAP. A grant with no
such record counts as given in a wallet. Verifiers can't tell them apart and don't need to: the outcome is the same.

A wallet MUST NOT make such a ZCAP, and the service MUST NOT accept one in a `grant`. Verifiers accept them only as the
table of outcomes says.

### After the `grant`

- **Signing.** For each file the agent sends the service an invocation of the ZCAP over HTTPS, and gets the `signature` of a
  `cawg.identity` assertion with `sig_type` `cawg.identity_claims_aggregation`. The profile and Route A define this, not
  Sign-off: there is no `delegated` request, and no `cawg.delegation` assertion.
- **`notice`.** The service never sees the asset, so the body is `{ "grant_id", "invocation_id", "hard_binding", "role",
  "signed_at", "agent" }`. `hard_binding` is the `c2pa.hash.*` entry (`url`, `hash`) of the invocation. It says that a
  credential was issued, not that the file was finished.
- **`revoke`.** For requester notifications use the stored requester DID rule. For principal requests follow [Sign-off](cawg-signoff-1.0.md#revoke-signed-either-party), with a `proof` by the `signer_key` of the `grant` in either mode. The service sets the status bit before it sends `ack`, and issues nothing for that ZCAP afterwards.
- **Lost wallet, with a card.** The service MUST offer another way to revoke that identifies the same person. With a
  [link](#linking-the-wallet), that is its web page: the person signs in with their card in any wallet, and sees and revokes
  all their grants.
- **Lost wallet or key, with a certificate.** The person has the certificate authority revoke the certificate. The service
  checks it before each invocation, so every grant by it stops working. The service MAY also let the person
  link an account when they give a grant, and revoke there later. It MUST NOT accept a new certificate with the same
  email address as proof that this is the same person.
- **Expired certificate.** Nothing more is issued under its grants. Its key can still sign a `revoke`, which needs no valid
  certificate. Without the key, nothing is left to revoke in practice: the grant can't be used, and ends within 90 days.
- **Renewal.** A new `request` with the same terms, a later `valid_until` and a [new status entry](#status-authority). Repeat attribution selection and approval, issue a fresh ZCAP and generate a new key only for pseudonymous grants. The old grant keeps its original attribution and remains subject to expiry, revocation and status checks.

### Needed in Utopia first

Built: the Delegation Service speaks DIDComm, has the Utopia Verifier check cards, and links them. Utopia ID reports the
holder key, to this client only, because a key could let other services track a person. Still needed:

- **Linking by card:** the service links the holder key alone today. Utopia ID has to report the card's status entry too, also
  to this client only, and the service has to link both.
- **For card evidence:** the wallet has to show the card and sign the disclosure caveat. The Delegation Service has to
  require it, refuse a card that discloses more than the name, and embed the card. The Utopia Verifier has to check the
  card against its own trusted issuers, keep to the [credential's schema](#the-identity), and show the [outcomes](#outcomes). Both refuse unknown caveats and contexts today, so they have
  to change before wallets do.
- **Status entries:** the Delegation Service gives the entry of an ended grant to a new one, 30 days after the end. It has to
  keep those [out of use](#status-authority).
- **Revocation dates:** the Citizenship Office has to publish [when it revoked each card](#revocation-date). The certificate authority has to keep ended certificates on its CRL, with `expiredCertsOnCRL`.

### Open questions on card evidence

- `CawgPrincipalCardEvidence`, `CawgPrincipalCertificateEvidence`, `CawgDelegationDisclosure` and the identity types that start with
  `dev.utopia-world` are names of this proposal. CAWG has to define them.
- A Citizen Card that shows the name takes about 1.2 KiB, well under the 8 KiB limit. The space that agents reserve for the whole
  signature still has to be tried.
- The card's issuer has to keep its old public keys available. Otherwise files change from Confirmed to Undetermined
  when it changes its key.
- The revocation date is this proposal's own. W3C's status list has none, and other card issuers would have to adopt them.
  Until then, revoking one of their cards makes the files signed under it Undetermined.

## Trust and privacy

- **Linking someone else's wallet:** the login provider reports which card was presented, and by which key, so a link can't be
  made for a card the person doesn't hold.
- **Copied grants.** Require the identity signature and mode-specific possession
  checks for each fresh challenge.
- **Service trust.** The service sees both identities and could disclose their
  relationship. Pseudonymity limits public disclosure and does not protect
  against a dishonest service or identifying information elsewhere in the asset.
- **What card evidence protects against.** A dishonest or compromised service, or login provider, can't produce a Confirmed
  name for a permission the person didn't sign, or for a card they didn't agree to publish. It has seen the card, so it
  could still publish it elsewhere. It still can produce an Asserted one, ignore a revocation, or refuse to
  issue. Whoever holds the card issuer's key can still produce a Confirmed name. So can whoever holds the person's holder
  key, until the card is revoked.
- **What card evidence discloses.** It is lasting, transferable proof by the issuer of the person's name. The holder key,
  status entry and proof are the same or comparable wherever the card was shown, so files can be linked to those
  uses. The status entry also lets anyone follow whether the card is revoked. Someone who doesn't want this chooses `pseudonymous`.
